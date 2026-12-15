"""Port forwarding and host-isolation manager for mimic decoys.

Every advertised mimic port is redirected to a private runtime listener.
Using a distinct backend even for high ports prevents a wildcard-bound host
daemon from answering on the virtual IP when the mimic stops or cannot bind.
Legacy helpers for deterministic privileged-port remapping remain available
for callers and migrations; live mimics use OS-assigned backend ports.

macOS: pfctl rdr rules loaded into the ``com.apple/squirrelops`` anchor.
Linux: iptables DNAT rules in a ``SQUIRRELOPS_MIMIC`` chain.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
from collections.abc import Iterable, Sequence
from enum import Enum
from functools import wraps
from typing import Any

from squirrelops_home_sensor.network.host_policy import HostPolicy
from squirrelops_home_sensor.privileged.helper import (
    HelperOutcomeUnknownError,
    PrivilegedOperations,
)

logger = logging.getLogger("squirrelops_home_sensor.network")

PRIVILEGED_PORT_THRESHOLD = 1024
PORT_OFFSET = 10000


class SyncOutcome(Enum):
    """What a full anchor load did to the live packet filter."""

    APPLIED = "applied"
    REJECTED = "rejected"  # The helper answered; the previous rules stay live.
    UNKNOWN = "unknown"  # The helper did not answer; either set may be live.


# Backoff between reconciling reloads after a failed restore. Each attempt
# waits for the helper's queue, so the early retries are short and the later
# ones give a slow scan cycle room to finish.
DEFAULT_RESYNC_DELAYS: tuple[float, ...] = (5.0, 15.0, 45.0, 120.0, 300.0, 300.0)


def _serialized_mutation(method: Any) -> Any:
    """Run each complete PF state transition under one lock."""

    @wraps(method)
    async def wrapped(self: PortForwardManager, *args: Any, **kwargs: Any) -> Any:
        async with self._mutation_lock:
            return await method(self, *args, **kwargs)

    return wrapped


def remap_port(port: int) -> int:
    """Legacy mapping for older callers. Live mimics use OS-assigned ports.

    Ports below 1024 are remapped to port + 10000.
    Ports 1024+ are returned unchanged.
    """
    if port < PRIVILEGED_PORT_THRESHOLD:
        return port + PORT_OFFSET
    return port


def needs_remap(port: int) -> bool:
    """Check if a port requires remapping to avoid privilege issues."""
    return port < PRIVILEGED_PORT_THRESHOLD


# The privileged helper supports directly allowing chosen ports on a protected
# virtual IP, and its own tests cover that path. This sensor never uses it.
#
# Every advertised port is redirected to an isolated runtime listener instead.
# Directly allowing a virtual-IP port would let a wildcard-bound host daemon
# answer on the decoy address whenever the mimic listener stopped or failed to
# bind, which is exactly the impersonation the mimic exists to avoid. The
# default-deny rule is what makes that safe.
#
# Named rather than inlined so the emptiness reads as a decision. Populating it
# reopens that hole, and nothing about an empty list literal said so.
NO_DIRECT_PORTS: tuple[int, ...] = ()


class PortForwardManager:
    """Manages port forwarding rules for mimic decoys.

    Tracks port remappings per decoy and syncs all rules atomically
    to the system's packet filter (pfctl on macOS, iptables on Linux).

    Parameters
    ----------
    privileged_ops:
        Platform-specific privileged operations implementation.
    interface:
        Network interface for forwarding rules (default "en0").
    """

    def __init__(
        self,
        privileged_ops: PrivilegedOperations,
        interface: str = "en0",
        resync_delays: Sequence[float] = DEFAULT_RESYNC_DELAYS,
    ) -> None:
        self._priv_ops = privileged_ops
        self._interface = interface
        self._rules: dict[int, list[dict]] = {}  # decoy_id -> list of rules
        self._protected_endpoints: dict[int, dict] = {}
        self._mutation_lock = asyncio.Lock()
        self._resync_delays = tuple(resync_delays)
        self._resync_task: asyncio.Task[None] | None = None

    @property
    def resync_pending(self) -> bool:
        """Whether a reconciling reload is scheduled after a failed restore."""
        return self._resync_task is not None and not self._resync_task.done()

    async def wait_for_pending_resync(self) -> None:
        """Wait for a scheduled reconcile to finish, if one is pending."""
        task = self._resync_task
        if task is None:
            return
        try:
            await task
        except asyncio.CancelledError:
            current = asyncio.current_task()
            if current is not None and current.cancelling():
                raise

    @_serialized_mutation
    async def add_forwards(
        self,
        decoy_id: int,
        bind_ip: str,
        port_remaps: dict[int, int],
        exposed_ports: Iterable[int] | None = None,
        *,
        policy: HostPolicy = HostPolicy(),
    ) -> bool:
        """Add forwarding and host-isolation rules for a decoy.

        Parameters
        ----------
        decoy_id:
            Database ID for tracking.
        bind_ip:
            The virtual IP address.
        port_remaps:
            Dict of ``{advertised_port: private_bind_port}`` for every port.
        exposed_ports:
            Every TCP port intentionally advertised by the mimic. If omitted,
            the advertised sides of ``port_remaps`` are used for compatibility
            with older callers.

        The protected endpoint metadata is as important as the redirects.
        An IP alias shares the host network stack, so without a default-deny
        filter every unrelated daemon bound to ``0.0.0.0`` is reachable on the
        decoy IP and a port scan mirrors the real host.
        """
        advertised = set(exposed_ports) if exposed_ports is not None else set(port_remaps)
        if not advertised:
            logger.error(
                "Refusing to configure unisolated virtual IP %s for decoy %d: "
                "no exposed ports were supplied",
                bind_ip,
                decoy_id,
            )
            return False
        if any(not isinstance(port, int) or not 1 <= port <= 65535 for port in advertised):
            raise ValueError("exposed_ports must contain TCP ports in the range 1..65535")
        if set(port_remaps) != advertised:
            raise ValueError(
                "every exposed port must have exactly one private redirect"
            )
        # Validate the address here, not only in the privileged helper. Ports
        # already fail fast; letting an address fail late meant a malformed
        # value crossed the privilege boundary and came back as a generic
        # "Failed to set up port forwards via helper".
        try:
            ipaddress.IPv4Address(bind_ip)
        except (ipaddress.AddressValueError, ValueError) as exc:
            raise ValueError(
                f"bind_ip must be an IPv4 address, got {bind_ip!r}"
            ) from exc

        backend_ports = list(port_remaps.values())
        for from_port, to_port in port_remaps.items():
            if not isinstance(from_port, int) or not 1 <= from_port <= 65535:
                raise ValueError("port_remaps keys must be TCP ports in the range 1..65535")
            if not isinstance(to_port, int) or not 1 <= to_port <= 65535:
                raise ValueError("port_remaps values must be TCP ports in the range 1..65535")
            if from_port == to_port:
                raise ValueError(
                    "mimic backend ports must differ from advertised ports"
                )
        if len(set(backend_ports)) != len(backend_ports):
            raise ValueError("mimic backend ports must be unique")
        if advertised.intersection(backend_ports):
            raise ValueError(
                "mimic backend ports must not overlap any advertised port"
            )

        rules = [
            {
                "from_ip": bind_ip,
                "from_port": from_port,
                "to_ip": bind_ip,
                "to_port": to_port,
            }
            for from_port, to_port in port_remaps.items()
        ]

        previous_rules = self._rules.get(decoy_id)
        previous_endpoint = self._protected_endpoints.get(decoy_id)
        self._rules[decoy_id] = rules
        self._protected_endpoints[decoy_id] = {
            "ip": bind_ip,
            "direct_ports": list(NO_DIRECT_PORTS),
            **policy.fields(),
        }

        outcome = await self._sync_outcome()
        if outcome is SyncOutcome.APPLIED:
            return True

        if previous_rules is None:
            self._rules.pop(decoy_id, None)
        else:
            self._rules[decoy_id] = previous_rules
        if previous_endpoint is None:
            self._protected_endpoints.pop(decoy_id, None)
        else:
            self._protected_endpoints[decoy_id] = previous_endpoint
        await self._restore_after_failed_load(
            outcome, context=f"after rejecting decoy {decoy_id}",
        )
        return False

    @_serialized_mutation
    async def transfer_owner(self, old: int, new: int, address: str) -> None:
        """Rekey one host without touching the verified kernel mapping."""
        if (
            self._protected_endpoints.get(old, {}).get("ip") != address
            or old not in self._rules
            or new in self._protected_endpoints
            or new in self._rules
        ):
            raise ValueError("Unexpected forwarding owner during service promotion")
        self._protected_endpoints[new] = self._protected_endpoints.pop(old)
        self._rules[new] = self._rules.pop(old)

    @_serialized_mutation
    async def republish(self) -> bool:
        """Reload all private listeners after a verified alias withdrawal."""
        return await self._sync_rules()

    @_serialized_mutation
    async def quarantine_endpoints(self, endpoints: dict[int, str]) -> bool:
        """Atomically default-deny persisted aliases during startup recovery.

        A crashed process can leave several aliases live. Installing one
        mimic's normal rules at a time would replace the PF anchor and briefly
        expose every alias not processed yet. This seeds deny-all protection
        for the complete persisted set in one atomic ruleset; normal
        ``add_forwards`` calls then replace each entry as its listener resumes.
        """
        if not endpoints:
            return True

        for decoy_id, bind_ip in endpoints.items():
            self._rules[decoy_id] = []
            self._protected_endpoints[decoy_id] = {
                "ip": bind_ip,
                "direct_ports": list(NO_DIRECT_PORTS),
            }

        if await self._sync_rules():
            return True

        # Never flush or "restore" from an empty in-memory state here. A new
        # process does not know the anchor rules left by its predecessor, and
        # the helper applies replacements atomically. The old rules or the new
        # deny-all rules may still be live; retaining the requested endpoints
        # in memory keeps all later cleanup conservative.
        logger.critical(
            "Startup quarantine could not be confirmed; retaining protected "
            "endpoint state without modifying PF again"
        )
        return False

    @_serialized_mutation
    async def remove_forwards(self, decoy_id: int) -> bool:
        """Remove port forward rules for a decoy and sync to system."""
        if decoy_id not in self._rules:
            return True

        previous_rules = self._rules.pop(decoy_id)
        previous_endpoint = self._protected_endpoints.pop(decoy_id, None)
        outcome = await self._sync_outcome()
        if outcome is SyncOutcome.APPLIED:
            return True

        self._rules[decoy_id] = previous_rules
        if previous_endpoint is not None:
            self._protected_endpoints[decoy_id] = previous_endpoint
        await self._restore_after_failed_load(
            outcome, context=f"after retaining decoy {decoy_id}",
        )
        return False

    @_serialized_mutation
    async def clear_all(self) -> bool:
        """Clear all port forwarding rules from system and internal state."""
        try:
            if not await self._priv_ops.clear_port_forwards():
                return False
            self._rules.clear()
            self._protected_endpoints.clear()
            self._cancel_pending_resync()
            return True
        except Exception:
            logger.exception("Failed to clear port forwards")
            return False

    async def _sync_rules(self) -> bool:
        """Sync all accumulated rules atomically to the system."""
        return await self._sync_outcome() is SyncOutcome.APPLIED

    async def _sync_outcome(self) -> SyncOutcome:
        """Load the complete in-memory ruleset and say what happened to it.

        A successful load is the full truth, so it also retires any pending
        reconcile: there is nothing left to restore.
        """
        all_rules: list[dict] = []
        for rules in self._rules.values():
            all_rules.extend(rules)
        protected_by_ip: dict[str, dict] = {}
        for endpoint in self._protected_endpoints.values():
            protected_by_ip.setdefault(endpoint["ip"], endpoint)

        try:
            if not all_rules and not self._protected_endpoints:
                applied = await self._priv_ops.clear_port_forwards()
            else:
                applied = await self._priv_ops.setup_port_forwards(
                    rules=all_rules,
                    protected_endpoints=list(protected_by_ip.values()),
                    interface=self._interface,
                )
        except HelperOutcomeUnknownError as exc:
            outcome = await self._resolve_unknown_outcome(exc)
            if outcome is SyncOutcome.APPLIED:
                self._cancel_pending_resync()
            return outcome
        except Exception:
            logger.exception("Failed to sync port forward rules")
            return SyncOutcome.REJECTED
        if not applied:
            return SyncOutcome.REJECTED
        self._cancel_pending_resync()
        return SyncOutcome.APPLIED

    async def _resolve_unknown_outcome(
        self,
        exc: HelperOutcomeUnknownError,
    ) -> SyncOutcome:
        """Ask the helper what became of a load that timed out.

        The query waits its turn behind the load itself, so it answers once
        the outcome is settled. A matching generation means the load landed
        after the sensor gave up and the caller keeps its state; an older
        generation means the helper is alive and never applied it, so the
        previous rules are still live. No answer leaves the outcome unknown.
        """
        sent = exc.generation
        if sent is None:
            return SyncOutcome.UNKNOWN
        try:
            live = await self._priv_ops.port_forward_generation()
        except Exception:
            logger.exception("Could not read the live port-forward generation")
            return SyncOutcome.UNKNOWN
        if live is None:
            return SyncOutcome.UNKNOWN
        if live == sent:
            logger.info(
                "Packet-filter load %s landed after the helper timeout; "
                "keeping the requested state",
                sent.get("sequence"),
            )
            return SyncOutcome.APPLIED
        logger.warning(
            "Packet-filter load %s was never applied; the helper answered "
            "with generation %s live",
            sent.get("sequence"),
            live.get("sequence"),
        )
        return SyncOutcome.REJECTED

    async def _restore_after_failed_load(
        self,
        outcome: SyncOutcome,
        *,
        context: str,
    ) -> None:
        """Bring the live anchor back to the restored in-memory state.

        After a rejection the previous rules are still live, so one reload
        normally confirms them. After a timeout the helper may still apply
        the failed request later; a second blind load now would race it, so
        the reload is deferred until the helper answers again. Either way a
        failed restore is retried, not logged once and forgotten.
        """
        if outcome is SyncOutcome.UNKNOWN:
            logger.error(
                "Packet-filter state is unknown %s because the helper did not "
                "answer; the previous rules are not reloaded now. A "
                "reconciling reload is scheduled.",
                context,
            )
            self._schedule_resync(context)
            return
        if await self._sync_outcome() is SyncOutcome.APPLIED:
            return
        logger.error(
            "Failed to restore packet-filter state %s; a reconciling reload "
            "is scheduled",
            context,
        )
        self._schedule_resync(context)

    def _schedule_resync(self, context: str) -> None:
        if self.resync_pending:
            return
        self._resync_task = asyncio.create_task(
            self._resync_until_applied(context),
            name="port-forward-resync",
        )

    def _cancel_pending_resync(self) -> None:
        task = self._resync_task
        self._resync_task = None
        if task is None or task.done() or task is asyncio.current_task():
            return
        task.cancel()

    async def _resync_until_applied(self, context: str) -> None:
        attempts = len(self._resync_delays)
        for attempt, delay in enumerate(self._resync_delays, start=1):
            await asyncio.sleep(delay)
            async with self._mutation_lock:
                outcome = await self._sync_outcome()
            if outcome is SyncOutcome.APPLIED:
                logger.info(
                    "Packet-filter state reconciled %s on retry %d of %d",
                    context,
                    attempt,
                    attempts,
                )
                return
            logger.warning(
                "Packet-filter reconcile %s failed on retry %d of %d (%s)",
                context,
                attempt,
                attempts,
                outcome.value,
            )
        logger.critical(
            "Packet-filter state could not be reconciled %s after %d attempts; "
            "live rules may differ from the sensor's view until the next "
            "successful change",
            context,
            attempts,
        )

    def policy_changed(self, decoy_id: int, policy: HostPolicy) -> bool:
        endpoint = self._protected_endpoints.get(decoy_id, {})
        return endpoint.get("policy") != policy.fields().get("policy")

    @property
    def active_rule_count(self) -> int:
        """Total number of active port forward rules across all decoys."""
        return sum(len(rules) for rules in self._rules.values())

    @property
    def protected_endpoint_count(self) -> int:
        """Number of virtual IPs isolated from the host's listening surface."""
        return len({
            endpoint["ip"]
            for endpoint in self._protected_endpoints.values()
        })
