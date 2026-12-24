"""Interactive Linux enrollment. Never put a setup secret in a URL or subprocess."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import re
import ssl
import sys
import time
from pathlib import Path

import httpx

from squirrelops_home_sensor.api.routes_pairing import CODE_EXPIRY_SECONDS
from squirrelops_home_sensor.secure_io import read_status_file


def payload(status_path: Path, data_dir: Path, key: str, expires: float) -> str:
    """Check the live endpoint against the protected CA before encoding its address."""
    status, updated = read_status_file(status_path)
    age = time.time() - updated
    if not 0 <= age <= 90 or status.get("firewall_ok") is not True:
        raise ValueError("Check squirrelops status before pairing")
    address = status["lan"]["sensor_ip"]
    try:
        if not isinstance(address, str):
            raise ValueError
        host = ipaddress.IPv4Address(address)
    except ValueError:
        raise ValueError("Invalid sensor address") from None
    if not any(
        host in ipaddress.IPv4Network(net)
        for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")
    ):
        raise ValueError("Pairing QR requires a private LAN address")
    port = status["port"]
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Invalid sensor port")
    if not re.fullmatch(r"[0-9A-HJKMNP-TV-Z]{4}(?:-[0-9A-HJKMNP-TV-Z]{4}){4}", key):
        raise ValueError("Invalid setup key")
    sensor_id = (data_dir / "sensor-id").read_text().strip()
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", sensor_id):
        raise ValueError("Invalid sensor identity")
    pem = (data_dir / "ca.crt").read_text("ascii")
    ca = ssl.PEM_cert_to_DER_cert(pem)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cadata=pem)
    # The local sensor CA is the sole anchor. Its name need not be an IP SAN.
    context.check_hostname = False
    with httpx.Client(verify=context, timeout=3, trust_env=False) as client:
        health = client.get(f"https://127.0.0.1:{port}/system/health")
        health.raise_for_status()
        if health.json().get("status") != "ok":
            raise ValueError("Sensor is not ready")
    if (
        not 0 < expires - time.time() <= CODE_EXPIRY_SECONDS
        or (data_dir / "pairing-key").stat().st_mtime + CODE_EXPIRY_SECONDS != expires
    ):
        raise ValueError("Setup key changed or expired. Retry.")
    values = {
        "sensor_id": sensor_id,
        "host": str(host),
        "port": port,
        "ca_sha256": hashlib.sha256(ca).hexdigest(),
        "setup_key": key,
        "expires_at": int(expires),
    }
    raw = json.dumps(values, separators=(",", ":")).encode()
    return "squirrelops-pair:1:" + base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def display(status_path: Path, data_dir: Path, key: str, expires: float) -> None:
    if sys.platform != "linux" or not sys.stdout.isatty() or not sys.stdin.isatty():
        raise ValueError("QR setup requires an interactive Linux terminal")
    import segno

    qr = segno.make_qr(payload(status_path, data_dir, key, expires), error="m")
    rows = list(qr.matrix_iter(border=4))
    # Each terminal character carries two square modules. Specify both colors,
    # including the quiet zone, so a dark terminal doesn't invert the code.
    width = len(rows[0])
    screen = os.get_terminal_size()
    if screen.columns <= width or screen.lines < (len(rows) + 1) // 2 + 4:
        raise ValueError("Enlarge the terminal or use sudo squirrelops setup-key without --qr")
    if len(rows) % 2:
        rows.append((0,) * width)
    try:
        print("\033[?1049h\033[H\033[2JScan in SquirrelOps. Keep this code private.")
        for a, b in zip(rows[::2], rows[1::2], strict=True):
            line = "".join(" ▀▄█"[top + 2 * bottom] for top, bottom in zip(a, b, strict=True))
            print("\033[30;107m" + line + "\033[0m")
        print("Press Enter to hide. Hiding does not revoke the key.", flush=True)
        import select

        if select.select([sys.stdin], [], [], min(90, max(0, expires - time.time())))[0]:
            sys.stdin.readline()
    except KeyboardInterrupt:
        pass
    finally:
        print("\033[0m\033[2J\033[?1049l", end="", flush=True)
