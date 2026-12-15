"""Dev server decoy: a Next.js 16 development server behind an Express custom server.

Serves the app through the ClownPeanuts Emulator's Node transport, as captured
from the real stack: Express answers ``/api/health`` and serves ``public/.env``
with ``express.static``; everything else reaches Next, whose ``/`` page throws
(the development 500 page) and whose other paths are its 404 page. Detects
when planted credentials appear in incoming requests.
"""

from __future__ import annotations

import asyncio
import json
import logging
import secrets
import time
from collections.abc import Callable
from datetime import UTC, datetime

from clownpeanuts.services.http.emulator import Emulator
from clownpeanuts.services.http.express import ExpressApp, Route, StaticFile, send_headers
from clownpeanuts.services.http.nextjs import NextApp, new_request_id
from squirrelops_home_sensor.decoys.credentials import GeneratedCredential
from squirrelops_home_sensor.decoys.profile import DecoyProfile
from squirrelops_home_sensor.decoys.types.base import BaseDecoy, DecoyConnectionEvent

logger = logging.getLogger(__name__)

# The requests ``_build_routes`` samples: the throwing page, the health route,
# the planted file, and a path no route serves.
_SAMPLE_PATHS = ("/", "/api/health", "/.env", "/nope")

class DevServerDecoy(BaseDecoy):
    """Express/Next.js development server decoy.

    Uses ClownPeanuts Emulator for the HTTP server. The Emulator runs a
    ThreadingHTTPServer in a background thread, so we use asyncio.to_thread
    for start/stop operations.

    Args:
        decoy_id: Unique identifier for this decoy instance.
        name: Human-readable name for display.
        port: TCP port to listen on (0 = OS-assigned).
        bind_address: IP address to bind to.
        planted_credentials: List of credentials to serve and detect.
    """

    def __init__(
        self,
        decoy_id: int,
        name: str,
        port: int,
        bind_address: str = "127.0.0.1",
        planted_credentials: list[GeneratedCredential] | None = None,
        *,
        profile: DecoyProfile,
    ) -> None:
        super().__init__(
            decoy_id=decoy_id,
            name=name,
            port=port,
            bind_address=bind_address,
            decoy_type="dev_server",
        )
        if profile.decoy_type != "dev_server":
            raise ValueError("profile was compiled for a different decoy type")
        if profile.project_root is None:
            raise ValueError("dev server profile lacks a project directory")
        self._profile = profile
        self._planted_credentials = planted_credentials or []
        self._emulator: Emulator | None = None
        self._running = False
        # When the imitated Node process started, on the monotonic clock. Set
        # at each start; /api/health reports process.uptime() from it.
        self._process_started_ns: int | None = None

        # Build the credential lookup set for fast detection
        self._credential_values: set[str] = {
            c.credential_value for c in self._planted_credentials
        }

        # The served .env and the file time its Last-Modified and ETag state.
        self._env_content, self._env_modified = self._build_env_file()

    def _build_env_file(self) -> tuple[str, datetime]:
        """The planted ``.env`` and when it was last written.

        The orchestrator draws and stores the time with the bait row, so a
        served ``.env`` without one is a wiring error, not something to guess.
        Without any planted ``.env`` (ad hoc use) the placeholder is dated now.
        """
        for cred in self._planted_credentials:
            if cred.credential_type == "env_file":
                if cred.modified_at is None:
                    raise ValueError("the planted .env has no file time")
                return cred.credential_value, cred.modified_at
        now = datetime.now(UTC)
        return "# No environment configuration\n", now.replace(
            microsecond=now.microsecond - now.microsecond % 1000
        )

    def _build_app(
        self,
        request_id: Callable[[], str] = new_request_id,
        uptime: Callable[[], float] | None = None,
    ) -> ExpressApp:
        """The Express app this decoy presents, at the profile's versions.

        ``uptime`` is what the health route reports as ``process.uptime()``;
        by default the seconds since this decoy's imitated process started.
        """
        profile = self._profile
        current_uptime = uptime or self._uptime

        def health() -> tuple[list[tuple[str, str]], bytes]:
            # res.json: JSON.stringify with no spacing, sent as application/json.
            # Python's float repr and V8's Number#toString both give the
            # shortest round-trip form for these magnitudes.
            body = json.dumps(
                {
                    "status": "ok",
                    "uptime": current_uptime(),
                    "version": profile.app_version,
                    "environment": "development",
                },
                separators=(",", ":"),
            ).encode("utf-8")
            return send_headers("application/json", body), body

        health_headers, health_body = health()
        root = profile.project_root or ""
        next_app = NextApp(
            version=profile.framework_version or "",
            root=root,
            public_files=(".env",),
            request_id=request_id,
        )
        return ExpressApp(
            routes=[
                Route(
                    path="/api/health",
                    method="GET",
                    status=200,
                    headers=health_headers,
                    body=health_body,
                    render=health,
                ),
            ],
            version=profile.server_version,
            static=StaticFile(
                name=".env",
                body=self._env_content.encode("utf-8"),
                modified=self._env_modified,
                root=root,
            ),
            fallback=next_app.respond,
        )

    def _build_routes(self) -> list[dict]:
        """What the decoy answers to a few plain requests, for snapshots and entropy checks.

        The per-request id Next writes into each page is fixed here so the
        output is stable; the server draws a fresh one for every request.
        """
        app = self._build_app(request_id=lambda: "_" * 21, uptime=lambda: 12.5)
        routes = []
        for path in _SAMPLE_PATHS:
            response = app.respond("GET", path, {})
            body = response.body if response.stream is None else b"".join(response.stream)
            routes.append(
                {
                    "path": path,
                    "method": "GET",
                    "status": response.status,
                    "headers": dict(response.headers),
                    "body": body.decode("utf-8"),
                }
            )
        return routes

    def _check_credential_in_request(
        self,
        headers: dict[str, str],
        body: str | None,
    ) -> str | None:
        """Check if any planted credential appears in the request.

        Scans Authorization headers and request body for planted credential
        values. Returns the first matching credential value, or None.
        """
        # Check Authorization header
        auth = "\n".join(
            value
            for key, value in headers.items()
            if key.casefold() == "authorization"
        )
        for cred_val in self._credential_values:
            if cred_val in auth:
                return cred_val

        # Check body
        if body:
            for cred_val in self._credential_values:
                if cred_val in body:
                    return cred_val

        if self.marker_index:
            return self.marker_index.match(auth.splitlines(), body)
        return None

    def _on_request(
        self,
        client_address: tuple[str, int],
        method: str,
        path: str,
        headers: dict[str, str],
        body: str | None,
    ) -> None:
        """Callback invoked by the Emulator for each request.

        Creates a DecoyConnectionEvent and notifies the orchestrator
        via _notify_connection.
        """
        credential_used = self._check_credential_in_request(headers, body)

        event = DecoyConnectionEvent(
            source_ip=client_address[0],
            source_port=client_address[1],
            dest_port=self.port,
            protocol="tcp",
            timestamp=datetime.now(UTC),
            request_path=path,
            credential_used=credential_used,
        )
        self._notify_connection(event)

    def _uptime(self) -> float:
        """``process.uptime()``: seconds, at nanosecond resolution, since start."""
        started = self._process_started_ns
        if started is None:
            return 0.0
        return (time.monotonic_ns() - started) / 1e9

    async def start(self) -> None:
        """Start the dev server decoy via ClownPeanuts Emulator."""
        # The imitated Node process starts before Express listens: the dev
        # server compiles first. Drawn per start so restarts do not repeat.
        boot_ns = 1_500_000_000 + secrets.randbelow(4_500_000_000)
        self._process_started_ns = time.monotonic_ns() - boot_ns
        self._emulator = Emulator(
            bind_address=self.bind_address,
            port=self.port,
            on_request=self._on_request,
            app=self._build_app(),
        )
        await asyncio.to_thread(self._emulator.start)

        # Update port if OS-assigned
        if self.port == 0 and self._emulator is not None:
            self.port = self._emulator.port

        self._running = True
        logger.info("Dev server decoy '%s' started on %s:%d", self.name, self.bind_address, self.port)

    async def stop(self) -> None:
        """Stop the dev server decoy."""
        if self._emulator is not None:
            await asyncio.to_thread(self._emulator.stop)
            self._emulator = None
        self._running = False
        logger.info("Dev server decoy '%s' stopped", self.name)

    async def health_check(self) -> bool:
        """Return True if the emulator is running and responsive."""
        if not self._running or self._emulator is None:
            return False
        return self._emulator.is_alive()

    @property
    def is_running(self) -> bool:
        return self._running
