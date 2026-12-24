"""Local operator commands. Credentials never enter health output or logs."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import stat
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import httpx

from squirrelops_home_sensor import __version__
from squirrelops_home_sensor.host import readiness
from squirrelops_home_sensor.secure_io import read_status_file

NATIVE_DATA = Path("/var/lib/squirrelops")
STATUS = Path("/run/squirrelops-sensor/status.json")


def status_path() -> Path:
    if os.environ.get("SQUIRRELOPS_NATIVE") == "1":
        return STATUS
    return Path(os.environ.get("SQUIRRELOPS_DATA_DIR", "./data")) / "status.json"


def write_status(config: dict) -> None:
    path = status_path()
    tmp = path.with_suffix(".partial")
    data = {**config["_host"], "port": config["sensor"]["port"], "version": __version__}
    data.pop("helper_instance", None)
    with os.fdopen(
        os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600), "w"
    ) as stream:
        json.dump(data, stream)
        if path == STATUS:
            os.fchmod(stream.fileno(), 0o644)
    os.replace(tmp, path)


def status() -> int:
    data, updated = read_status_file(status_path())
    if not 0 <= time.time() - updated <= 90:
        raise ValueError("Sensor status is stale")
    with httpx.Client(verify=False, trust_env=False, timeout=3) as client:
        response = client.get(f"https://127.0.0.1:{int(data['port'])}/system/health")
        response.raise_for_status()
    if response.json().get("status") != "ok":
        raise ValueError("Unexpected sensor health response")
    print("Health ok")
    print(json.dumps(data, indent=2))
    return 0 if data["firewall_ok"] else 1


def setup_key(path: Path, *, qr: bool = False) -> int:
    from squirrelops_home_sensor.api.routes_pairing import CODE_EXPIRY_SECONDS

    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)) as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.geteuid():
            raise ValueError("Unsafe setup key file")
        expires = info.st_mtime + CODE_EXPIRY_SECONDS
        if expires <= time.time():
            raise ValueError("Setup key expired. Retry in 30 seconds.")
        key = stream.read(128).strip()
        if qr:
            from squirrelops_home_sensor.setup_qr import display

            display(status_path(), path.parent, key, expires)
            return 0
        if not key.isascii() or not key.isprintable():
            raise ValueError("Invalid setup key")
        print(key)
        print("Expires", datetime.fromtimestamp(expires, UTC).isoformat())
    return 0


async def wait_helper() -> int:
    from squirrelops_home_sensor.privileged.helper import create_privileged_ops

    for _ in range(30):
        if await create_privileged_ops().is_available():
            return 0
        await asyncio.sleep(1)
    raise ValueError("Network helper unavailable. Check journalctl -u squirrelops-helper")


def main() -> int:
    parser = argparse.ArgumentParser(prog="squirrelops")
    parser.add_argument(
        "command",
        choices=["setup-key", "doctor", "status", "detect-lan", "wait-helper", "wait-ready"],
    )
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--qr", action="store_true", help="Show a temporary pairing QR in this terminal")
    args = parser.parse_args()
    if args.qr and (args.command != "setup-key" or sys.platform != "linux"):
        parser.error("--qr is only available for setup-key on Linux")
    if args.apply and (args.command != "doctor" or sys.platform != "darwin"):
        parser.error("--apply is only available for doctor on macOS")
    try:
        if args.command == "wait-ready":
            deadline = time.monotonic() + 150
            while time.monotonic() < deadline:
                try:
                    if status_path().is_file() and status() == 0:
                        return 0
                except (OSError, ValueError, httpx.HTTPError):
                    pass
                time.sleep(1)
            raise ValueError("Sensor did not become ready. Check journalctl -u squirrelops-sensor")
        if args.command == "wait-helper":
            return asyncio.run(wait_helper())
        if args.command == "detect-lan":
            from squirrelops_home_sensor.privileged.linux_host import discover_lan

            lan = discover_lan()
            print("SQUIRRELOPS_NETWORK_INTERFACE=" + lan["interface"])
            print("SQUIRRELOPS_LAN_SUBNET=" + lan["subnet"])
            return 0
        if args.command == "setup-key":
            data = (
                NATIVE_DATA
                if os.environ.get("SQUIRRELOPS_NATIVE") == "1"
                else Path(os.environ.get("SQUIRRELOPS_DATA_DIR", "./data"))
            )
            return setup_key(data / "pairing-key", qr=args.qr)
        if args.command == "status":
            return status()
        if sys.platform == "darwin":
            print(json.dumps(readiness(""), indent=2))
            command = ["/usr/bin/pmset", "-c", "sleep", "0", "autorestart", "1"]
            print("On AC power only, run sudo", *command)
            if args.apply:
                subprocess.run(command, check=True)
        elif os.environ.get("SQUIRRELOPS_NATIVE") == "1":
            from squirrelops_home_sensor.privileged.linux_host import discover_lan

            lan = discover_lan()
            print(json.dumps({"lan": lan, "readiness": readiness(lan["interface"])}, indent=2))
        else:
            data, _ = read_status_file(status_path())
            print(json.dumps(data["readiness"], indent=2))
        return 0
    except (ValueError, OSError, KeyError, httpx.HTTPError, subprocess.SubprocessError,
            TypeError, AttributeError, ImportError) as error:
        print(f"squirrelops: {str(error)!a}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
