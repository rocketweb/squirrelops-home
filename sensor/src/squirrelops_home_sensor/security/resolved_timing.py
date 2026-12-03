"""When systemd-resolved sends its LLMNR lookups, so the sensor's can match.

Follows systemd v255, the version Ubuntu 24.04 ships. resolved keeps one
LLMNR scope per relevant link and address family, and a lookup runs one
transaction on each. A transaction waits a random jitter below 100 ms, then
sends, and resends each time the scope's resend timeout passes, three sends
in all. Every one of those timers runs on sd-event, which moves a timer's
wake-up onto a grid that is the same for every process on the host and fixed
for the life of the boot (``sleep_between()`` and ``initialize_perturb()`` in
``sd-event.c``). Within a wake, each due timer is dispatched in its own loop
iteration with a fresh timestamp, and the next timeout counts from that
timestamp.

So all of resolved's LLMNR traffic sits on that grid, and the transactions of
one lookup fall into step with each other. A sensor that sends at any other
moment is distinguishable by packet timestamps alone. This module computes
the host's grid and replays resolved's timers for one lookup; the sensor
sends its own link's share of the result.
"""

from __future__ import annotations

import asyncio
import logging
import re
import secrets
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from squirrelops_home_sensor.subprocess_security import trusted_executable

logger = logging.getLogger("squirrelops_home_sensor.security")

USEC_PER_MSEC = 1_000
USEC_PER_SEC = 1_000_000
USEC_PER_MINUTE = 60 * USEC_PER_SEC

# sd-event's coarsest-first wake grids, each anchored at the perturbation.
_GRIDS_USEC = (USEC_PER_MINUTE, 10 * USEC_PER_SEC, USEC_PER_SEC, 250 * USEC_PER_MSEC)

# More transactions than this change nothing the sensor sends; the cap only
# bounds the replay.
MAX_TRANSACTIONS = 64

# SD_RESOLVED_LLMNR_IPV4 and SD_RESOLVED_LLMNR_IPV6 in resolved-def.h.
_SCOPE_LLMNR_IPV4 = 1 << 1
_SCOPE_LLMNR_IPV6 = 1 << 2

# The legacy flags sysfs shows; IFF_LOWER_UP and IFF_DORMANT are not among
# them, so carrier and dormancy come from the carrier and operstate files.
_IFF_UP = 0x1
_IFF_LOOPBACK = 0x8
_IFF_MULTICAST = 0x1000

_BUSCTL_TIMEOUT_SECONDS = 2.0
_SCOPES_MASK_RE = re.compile(r"t (\d+)")


# -- The host's wake grid -------------------------------------------------------


def event_loop_perturb(proc_root: Path = Path("/proc"), etc_root: Path = Path("/etc")) -> int:
    """sd-event's per-boot offset into each minute, in microseconds.

    ``initialize_perturb()``: the two halves of the boot ID XORed, modulo a
    minute, falling back to the machine ID, then to 0. The halves are read in
    host byte order, as ``sd_id128_t.qwords`` is.
    """
    for path in (proc_root / "sys" / "kernel" / "random" / "boot_id", etc_root / "machine-id"):
        try:
            raw = uuid.UUID(path.read_text("ascii").strip()).bytes
        except (OSError, ValueError):
            continue
        low = int.from_bytes(raw[:8], sys.byteorder)
        high = int.from_bytes(raw[8:], sys.byteorder)
        return (low ^ high) % USEC_PER_MINUTE
    return 0


def sleep_between(perturb: int, a: int, b: int) -> int:
    """When sd-event wakes for timers due between ``a`` and ``b``.

    A port of ``sleep_between()``: the same spot in each minute if one falls
    in ``[a, b)``, else in each 10 s, then 1 s, then 250 ms, else ``b``.
    Times are microseconds on CLOCK_BOOTTIME.
    """
    if a > b:
        raise ValueError("a must not be after b")
    if a <= 0:
        return 0
    if b <= a + 1:
        return a
    for grid in _GRIDS_USEC:
        c = (b // grid) * grid + perturb % grid
        if c >= b:
            if c < grid:
                return b
            c -= grid
        if c >= a:
            return c
    return b


_BOOTTIME = getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC)


def boottime_ns() -> int:
    """Now on CLOCK_BOOTTIME, the clock resolved's timers use, in nanoseconds.

    Platforms without it (macOS, where this only runs in tests) use the
    monotonic clock; only the grid's phase depends on the choice.
    """
    return time.clock_gettime_ns(_BOOTTIME)


def boottime_usec() -> int:
    """Now on CLOCK_BOOTTIME, in microseconds."""
    return boottime_ns() // 1_000


# -- One lookup's transactions ---------------------------------------------------


@dataclass(frozen=True)
class LlmnrLoopTiming:
    """resolved's LLMNR timers, and how long its event loop takes to act.

    The first four are systemd constants. ``resend_timeout_usec`` is the
    scope's timeout once settled: it starts at 100 ms, doubles on each lost
    query up to 1 s, and drops again after an answer, so a host that has just
    had an LLMNR answer resends faster for a lookup or two. The latencies are
    fitted to lab captures of a host running 25 LLMNR transactions per lookup:
    from a grid point to the first send of that wake, and from each send to
    the next dispatched in the same wake.
    """

    jitter_usec: int
    resend_timeout_usec: int
    accuracy_usec: int
    attempts: int
    first_send_usec: tuple[int, int]
    next_send_usec: tuple[int, int]

    def __post_init__(self) -> None:
        if min(self.jitter_usec, self.resend_timeout_usec, self.accuracy_usec, self.attempts) < 1:
            raise ValueError("LLMNR loop timings must be positive")
        for low, high in (self.first_send_usec, self.next_send_usec):
            if not 0 <= low <= high:
                raise ValueError("a latency range runs from low to high")

    @property
    def longest_usec(self) -> int:
        """The latest a send can fall after the lookup starts."""
        per_wake = self.first_send_usec[1] + MAX_TRANSACTIONS * self.next_send_usec[1]
        # Each send can slip a whole grid step past its due time.
        return (
            self.jitter_usec
            + (self.attempts - 1) * self.resend_timeout_usec
            + self.attempts * (self.accuracy_usec + per_wake)
        )


SYSTEMD_V255_LLMNR = LlmnrLoopTiming(
    jitter_usec=100 * USEC_PER_MSEC,  # LLMNR_JITTER_INTERVAL_USEC
    resend_timeout_usec=USEC_PER_SEC,  # MULTICAST_RESEND_TIMEOUT_MAX_USEC
    accuracy_usec=250 * USEC_PER_MSEC,  # DEFAULT_ACCURACY_USEC
    attempts=3,  # LLMNR_TRANSACTION_ATTEMPTS_MAX
    # Fitted to resolved's own sends on a lab host, measured against the grid
    # point: the first send of a wake, then each later one in the same wake.
    first_send_usec=(100, 500),
    next_send_usec=(20, 55),
)


def _between(rng: secrets.SystemRandom, span: tuple[int, int]) -> int:
    return rng.randint(span[0], span[1])


def replay_llmnr_lookup(
    timing: LlmnrLoopTiming,
    *,
    perturb: int,
    start: int,
    transactions: int,
    rng: secrets.SystemRandom | None = None,
) -> list[list[int]]:
    """The send times of each transaction of one lookup, as resolved runs it.

    ``start`` is when the lookup begins, in microseconds on CLOCK_BOOTTIME.
    Returns one list of send times per transaction, in the same clock. Every
    transaction runs to its last attempt, as on a link where nothing answers;
    the caller stops sending once one is answered.
    """
    if not 1 <= transactions <= MAX_TRANSACTIONS:
        raise ValueError("transactions out of range")
    rng = rng or secrets.SystemRandom()
    # random_u64_range(LLMNR_JITTER_INTERVAL_USEC): [0, jitter).
    deadlines = [start + rng.randrange(timing.jitter_usec) for _ in range(transactions)]
    sends: list[list[int]] = [[] for _ in range(transactions)]
    live = set(range(transactions))
    clock = start
    while live:
        due_at = min(deadlines[i] for i in live)
        wake = max(sleep_between(perturb, due_at, due_at + timing.accuracy_usec), clock)
        now = wake + _between(rng, timing.first_send_usec)
        while True:
            due = [i for i in live if deadlines[i] <= now]
            if not due:
                break
            # process_timer() marks timers pending earliest first, and the
            # loop dispatches one per iteration.
            index = min(due, key=lambda i: (deadlines[i], i))
            if len(sends[index]) < timing.attempts:
                sends[index].append(now)
                deadlines[index] = now + timing.resend_timeout_usec
            else:
                live.discard(index)
            now += _between(rng, timing.next_send_usec)
        clock = now
    return sends


# -- How the host's programs ask resolved ----------------------------------------

# Where glibc's dynamic loader finds NSS modules, directly or one multiarch
# directory down (``/usr/lib/x86_64-linux-gnu``).
_NSS_LIBRARY_DIRS = ("lib", "lib64", "usr/lib", "usr/lib64")
_NSS_ACTION_RE = re.compile(r"\[[^\]]*\]")


def _nss_module_installed(root: Path, module: str) -> bool:
    library = f"libnss_{module}.so.2"
    for directory in _NSS_LIBRARY_DIRS:
        base = root / directory
        if (base / library).exists() or any(base.glob(f"*/{library}")):
            return True
    return False


def llmnr_answer_ends_both_families(root: Path = Path("/")) -> bool:
    """Whether one answer ends a lookup's LLMNR resends in both families.

    resolved asks A over IPv4 and AAAA over IPv6, and an answered query stops
    its own transactions only. Through nss-resolve, a lookup is one query
    carrying both questions, so the first answer in either family ends both.
    Through glibc's ``dns`` module, it reaches resolved's stub as two queries,
    A and AAAA, so an answer over IPv4 leaves the IPv6 resends running.

    The ``hosts:`` line decides, in its order. glibc skips a module that is
    not installed, so nss-resolve counts only where its library is present.
    Without the line, glibc's default sends lookups to ``dns``. ``root`` is
    the host's filesystem root.
    """
    try:
        lines = (root / "etc" / "nsswitch.conf").read_text("utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return False
    for line in lines:
        key, _, sources = line.partition("#")[0].partition(":")
        if key.strip() != "hosts":
            continue
        for module in _NSS_ACTION_RE.sub(" ", sources).split():
            if module == "dns":
                return False
            if module == "resolve" and _nss_module_installed(root, "resolve"):
                return True
        return False
    return False


# -- What resolved runs on this host ---------------------------------------------


@dataclass(frozen=True)
class ResolvedLlmnrHost:
    """What a lookup on this host looks like to resolved's event loop.

    ``transactions`` counts the host's LLMNR scopes, one transaction each per
    lookup. ``link_ipv4`` and ``link_ipv6`` say whether the sensor's own link
    has an LLMNR scope in that family: resolved sends nothing there otherwise.
    """

    perturb: int
    transactions: int
    link_ipv4: bool
    link_ipv6: bool


def _bus_label(text: str) -> str:
    """``bus_label_escape()``: object path labels for resolved's links."""
    out = []
    for position, char in enumerate(text):
        if char.isascii() and (char.isalpha() or (char.isdigit() and position > 0)):
            out.append(char)
        else:
            out.append(f"_{ord(char):02x}")
    return "".join(out)


def _candidate_links(sys_root: Path) -> list[tuple[int, str]]:
    """Links that can carry LLMNR at all, as ``link_relevant()`` first checks.

    resolved also needs a usable address and its own LLMNR setting; it
    reports the result as the link's scopes, which the caller asks for.
    """
    links: list[tuple[int, str]] = []
    try:
        entries = sorted((sys_root / "class" / "net").iterdir())
    except OSError:
        return links
    for entry in entries:
        try:
            flags = int((entry / "flags").read_text("ascii").strip(), 16)
            index = int((entry / "ifindex").read_text("ascii").strip())
            operstate = (entry / "operstate").read_text("ascii").strip()
            # Reading carrier fails on a link that is down.
            carrier = (entry / "carrier").read_text("ascii").strip() == "1"
        except (OSError, ValueError):
            continue
        if flags & _IFF_LOOPBACK or flags & (_IFF_UP | _IFF_MULTICAST) != (
            _IFF_UP | _IFF_MULTICAST
        ):
            continue
        # netif_has_carrier(): up, or unknown with the lower layer up; never
        # dormant.
        if not carrier or operstate not in ("up", "unknown"):
            continue
        links.append((index, entry.name))
    return links


async def _scopes_mask(busctl: str, index: int) -> int | None:
    process = await asyncio.create_subprocess_exec(
        busctl,
        "--system",
        "get-property",
        "org.freedesktop.resolve1",
        f"/org/freedesktop/resolve1/link/{_bus_label(str(index))}",
        "org.freedesktop.resolve1.Link",
        "ScopesMask",
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "SYSTEMD_PAGER": ""},
    )
    try:
        out, _ = await asyncio.wait_for(process.communicate(), _BUSCTL_TIMEOUT_SECONDS)
    except TimeoutError:
        process.kill()
        await process.wait()
        return None
    if process.returncode != 0:
        return None
    match = _SCOPES_MASK_RE.fullmatch(out.decode("ascii", "replace").strip())
    return int(match.group(1)) if match else None


async def read_resolved_llmnr_host(
    interface_index: int | None,
    *,
    proc_root: Path = Path("/proc"),
    etc_root: Path = Path("/etc"),
    sys_root: Path = Path("/sys"),
) -> ResolvedLlmnrHost | None:
    """Ask resolved which links it runs LLMNR on, and read the host's grid.

    Returns None if resolved cannot be asked; the caller then times the
    lookup on the grid with only its own transactions.
    """
    try:
        busctl = trusted_executable("busctl")
    except (OSError, ValueError) as exc:
        logger.warning("Cannot ask resolved for its LLMNR links: %s", type(exc).__name__)
        return None
    transactions = 0
    link_ipv4 = link_ipv6 = False
    for index, _name in _candidate_links(sys_root):
        try:
            mask = await _scopes_mask(busctl, index)
        except OSError as exc:
            logger.warning("Cannot ask resolved for its LLMNR links: %s", type(exc).__name__)
            return None
        if mask is None:
            continue
        transactions += bool(mask & _SCOPE_LLMNR_IPV4) + bool(mask & _SCOPE_LLMNR_IPV6)
        if index == interface_index:
            link_ipv4 = bool(mask & _SCOPE_LLMNR_IPV4)
            link_ipv6 = bool(mask & _SCOPE_LLMNR_IPV6)
    return ResolvedLlmnrHost(
        perturb=event_loop_perturb(proc_root, etc_root),
        transactions=min(transactions, MAX_TRANSACTIONS),
        link_ipv4=link_ipv4,
        link_ipv6=link_ipv6,
    )
