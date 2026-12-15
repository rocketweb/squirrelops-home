"""File share decoy — mimics an nginx-served directory with sensitive files.

Wraps the ClownPeanuts Emulator with nginx-like directory listing routes,
a downloadable passwords.txt, and an SSH private key. Detects planted
credentials in Basic and Bearer Authorization headers.

Routes:
    GET /              — nginx autoindex-style directory listing (HTML)
    GET /passwords.txt — Planted username:password pairs
    GET /.ssh/id_rsa   — Planted RSA private key
"""

from __future__ import annotations

import asyncio
import base64
import logging
from datetime import UTC, datetime

from clownpeanuts.services.http.emulator import Emulator
from squirrelops_home_sensor.decoys.credentials import GeneratedCredential
from squirrelops_home_sensor.decoys.profile import DecoyProfile, ListingEntry
from squirrelops_home_sensor.decoys.types.base import BaseDecoy, DecoyConnectionEvent

logger = logging.getLogger(__name__)

_MAX_CREDENTIAL_AUTH_SIZE = 8 * 1024
_MAX_DECODED_CREDENTIAL_SIZE = 4 * 1024
_LISTING_NAME_COLUMN = 51


def _listing_size(entry: ListingEntry) -> str:
    if entry.size is None:
        return "-"
    if entry.size < 1024:
        return str(entry.size)
    if entry.size < 1024 * 1024:
        return f"{entry.size / 1024:.1f}K"
    return f"{entry.size / (1024 * 1024):.1f}M"


def _build_directory_listing_html(listing: tuple[ListingEntry, ...]) -> str:
    """Build an autoindex-style directory listing page from the profile.

    Directories first, then files, each group alphabetical; the href and the
    link text are the same name.
    """
    ordered = sorted(listing, key=lambda entry: (not entry.is_dir, entry.name.lower()))
    lines = []
    for entry in ordered:
        link = f'<a href="{entry.name}">{entry.name}</a>'
        pad = " " * max(1, _LISTING_NAME_COLUMN - len(entry.name))
        stamp = entry.modified.strftime("%d-%b-%Y %H:%M")
        lines.append(f"{link}{pad}{stamp} {_listing_size(entry):>19}")
    rows = "\n".join(lines)
    return f"""<!DOCTYPE html>
<html>
<head><title>Index of /</title></head>
<body>
<h1>Index of /</h1>
<hr>
<pre>
{rows}
</pre>
<hr>
</body>
</html>"""


class FileShareDecoy(BaseDecoy):
    """HTTP file share decoy with nginx branding.

    Serves a directory listing with planted credential files.
    Decodes Base64 Authorization headers to detect use of planted
    username:password pairs.

    Args:
        decoy_id: Unique identifier for this decoy instance.
        name: Human-readable name for display.
        port: TCP port to listen on (0 = OS-assigned).
        bind_address: IP address to bind to.
        planted_credentials: Credentials to serve and detect.
    """

    def __init__(
        self,
        decoy_id: int,
        name: str,
        port: int,
        bind_address: str = "127.0.0.1",
        planted_credentials: list[GeneratedCredential] | None = None,
        config: dict | None = None,
        *,
        profile: DecoyProfile,
    ) -> None:
        super().__init__(
            decoy_id=decoy_id,
            name=name,
            port=port,
            bind_address=bind_address,
            decoy_type="file_share",
        )
        if profile.decoy_type != "file_share":
            raise ValueError("profile was compiled for a different decoy type")
        self._profile = profile
        self._planted_credentials = planted_credentials or []
        self._config = config or {}
        self._emulator: Emulator | None = None
        self._running = False

        # Configurable filename (read from decoy config)
        self._password_filename = self._config.get("password_filename", "passwords.txt")

        # Build credential lookup set
        self._credential_values: set[str] = {
            c.credential_value for c in self._planted_credentials
        }

        # Build file contents
        self._passwords_content = self._build_passwords_content()
        self._ssh_key_content = self._build_ssh_key_content()

    def _build_passwords_content(self) -> str:
        """Build passwords.txt from planted password credentials."""
        lines = []
        for cred in self._planted_credentials:
            if cred.credential_type == "password":
                lines.append(cred.credential_value)
        return "\n".join(lines) + "\n" if lines else "# No credentials\n"

    def _build_ssh_key_content(self) -> str:
        """Get the planted SSH key content."""
        for cred in self._planted_credentials:
            if cred.credential_type == "ssh_key":
                return cred.credential_value
        return ""

    def _build_routes(self) -> list[dict]:
        """Build ClownPeanuts route configuration."""
        server = self._profile.server_header or ""
        return [
            {
                "path": "/",
                "method": "GET",
                "status": 200,
                "headers": {
                    "Content-Type": "text/html; charset=utf-8",
                    "Server": server,
                },
                "body": _build_directory_listing_html(self._profile.listing),
            },
            {
                "path": f"/{self._password_filename}",
                "method": "GET",
                "status": 200,
                "headers": {
                    "Content-Type": "text/plain; charset=utf-8",
                    "Server": server,
                },
                "body": self._passwords_content,
            },
            {
                "path": "/.ssh/id_rsa",
                "method": "GET",
                "status": 200,
                "headers": {
                    "Content-Type": "application/octet-stream",
                    "Server": server,
                },
                "body": self._ssh_key_content,
            },
        ]

    def _decode_basic_auth(self, auth_header: str) -> str | None:
        """Decode a Basic Authorization header value.

        Returns the decoded 'username:password' string, or None if
        the header is not valid Basic auth.
        """
        if len(auth_header) > _MAX_CREDENTIAL_AUTH_SIZE:
            return None

        scheme = auth_header[:5]
        separator = auth_header[5:6]
        encoded = auth_header[5:].lstrip(" \t")
        if (
            scheme.casefold() != "basic"
            or separator not in {" ", "\t"}
            or not encoded
            or any(char.isspace() for char in encoded)
        ):
            return None

        try:
            decoded_bytes = base64.b64decode(
                encoded.encode("ascii"),
                validate=True,
            )
            if len(decoded_bytes) > _MAX_DECODED_CREDENTIAL_SIZE:
                return None
            return decoded_bytes.decode("utf-8", errors="strict")
        except (UnicodeDecodeError, UnicodeEncodeError, ValueError):
            return None

    def _check_credential_in_request(
        self,
        headers: dict[str, str],
        body: str | None,
    ) -> str | None:
        """Check for planted credentials in the request.

        Checks both Basic auth (decoded) and Bearer token headers,
        plus the raw header value against planted credential values.
        """
        auth_values = [
            auth_value
            for key, value in headers.items()
            if key.casefold() == "authorization"
            for auth_value in value.splitlines()
        ]

        for auth in auth_values:
            # Check Basic auth: decode and compare
            decoded = self._decode_basic_auth(auth)
            if decoded and decoded in self._credential_values:
                return decoded

            # Check Bearer and raw header for planted values
            for cred_val in self._credential_values:
                if cred_val in auth:
                    return cred_val

        # Check body
        if body:
            for cred_val in self._credential_values:
                if cred_val in body:
                    return cred_val

        if self.marker_index:
            return self.marker_index.match(auth_values, body)
        return None

    def _on_request(
        self,
        client_address: tuple[str, int],
        method: str,
        path: str,
        headers: dict[str, str],
        body: str | None,
    ) -> None:
        """Callback from ClownPeanuts Emulator for each request."""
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

    async def start(self) -> None:
        """Start the file share decoy."""
        routes = self._build_routes()
        self._emulator = Emulator(
            bind_address=self.bind_address,
            port=self.port,
            routes=routes,
            on_request=self._on_request,
        )
        await asyncio.to_thread(self._emulator.start)

        if self.port == 0 and self._emulator is not None:
            self.port = self._emulator.port

        self._running = True
        logger.info("File share decoy '%s' started on %s:%d", self.name, self.bind_address, self.port)

    async def stop(self) -> None:
        """Stop the file share decoy."""
        if self._emulator is not None:
            await asyncio.to_thread(self._emulator.stop)
            self._emulator = None
        self._running = False
        logger.info("File share decoy '%s' stopped", self.name)

    async def health_check(self) -> bool:
        if not self._running or self._emulator is None:
            return False
        return self._emulator.is_alive()

    @property
    def is_running(self) -> bool:
        return self._running
