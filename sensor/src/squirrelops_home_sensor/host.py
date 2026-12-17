"""Read-only host readiness and persisted scan-loop coverage."""

from __future__ import annotations

import os
import platform
import re
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import aiosqlite

from squirrelops_home_sensor.db.coordinator import transaction

WEEK = 7 * 86400
TARGETS = ("sleep", "suspend", "hibernate", "hybrid-sleep", "suspend-then-hibernate")


def _read(*command: str) -> str:
    try:
        return subprocess.run(command, check=True, capture_output=True, text=True, timeout=4).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def readiness(interface: str) -> dict:
    result: dict = {"verdict": "unknown", "connection": "unknown"}
    if sys.platform == "darwin":
        settings = _read("/usr/bin/pmset", "-g")
        source = _read("/usr/bin/pmset", "-g", "batt")
        lid = _read("/usr/sbin/ioreg", "-r", "-k", "AppleClamshellState", "-d", "1")
        ports = _read("/usr/sbin/networksetup", "-listallhardwareports")
        for block in ports.split("\n\n"):
            if interface and f"Device: {interface}" in block.splitlines():
                if "Wi-Fi" in block:
                    result["connection"] = "Wi-Fi"
                elif "Ethernet" in block:
                    result["connection"] = "wired"
        for key in ("sleep", "autorestart"):
            match = re.search(rf"(?m)^\s*{key}\s+(\d+)", settings)
            if match:
                result[key] = int(match.group(1))
        if "AppleClamshellState" in lid:
            result["lid_closed"] = '"AppleClamshellState" = Yes' in lid
        if "Battery Power" in source:
            result.update(power="battery", verdict="laptop on battery")
        elif "AC Power" in source:
            result.update(power="AC")
            if "sleep" in result:
                result["verdict"] = "sleeps" if result["sleep"] else "always-on"
    elif sys.platform == "linux":
        link = Path("/sys/class/net") / interface
        if interface and link.exists():
            result["connection"] = (
                "Wi-Fi" if (link / "wireless").exists() or (link / "phy80211").exists() else "wired"
            )
        if Path("/run/systemd/system").exists():
            masked = {}
            for target in TARGETS:
                state = _read(
                    "/usr/bin/systemctl",
                    "show",
                    "--property=LoadState",
                    "--value",
                    target + ".target",
                ).strip()
                if state in {"masked", "loaded"}:
                    masked[target] = state == "masked"
            result["masked_targets"] = masked
            if masked.get("sleep") or len(masked) == len(TARGETS) and all(masked.values()):
                result["verdict"] = "always-on"
            elif masked.get("suspend") is False:
                result["verdict"] = "sleeps"
    return result


def host_info(config: dict) -> dict:
    native = os.environ.get("SQUIRRELOPS_NATIVE") == "1"
    helper = os.environ.get("SQUIRRELOPS_NETWORK_HELPER_SOCKET")
    mac = sys.platform == "darwin"
    capabilities = ["local_tripwire", "setup_key"]
    if config.get("_lan_context"):
        capabilities.extend(["verified_lan", "internet_exposure"])
    if mac and platform.machine() == "arm64":
        capabilities.append("deep_decoy")
    return {
        "platform": "macOS" if mac else platform.system(),
        "architecture": platform.machine(),
        "installation": "native" if native or mac else "compose" if helper else "source",
        "capabilities": capabilities,
        **{key: val for key, val in config.get("_host", {}).items() if key != "helper_instance"},
    }


class Coverage:
    def __init__(self, db: aiosqlite.Connection):
        self.db = db
        self.previous: tuple[float, float] | None = None

    async def tick(self, interval: int, *, clean: bool = False) -> None:
        now, mono = time.time(), time.monotonic()
        async with transaction(self.db, label="host coverage"):
            if self.previous is None:
                cursor = await self.db.execute("SELECT seen, clean FROM coverage_checkpoint")
                row = await cursor.fetchone()
                start = float(row[0]) if row else now
                cause = "restart" if row and row[1] else "unclean_restart"
            else:
                wall, previous_mono = self.previous
                # Monotonic excludes suspended time on the supported hosts.
                # Exclude normal scan and wait time from the gap duration.
                start = wall + max(0, mono - previous_mono)
                cause = "sleep"
            if now - start > 2 * interval:
                await self.db.execute(
                    "INSERT INTO coverage_gaps VALUES (?, ?, ?)", (start, now, cause)
                )
                await self.db.execute(
                    "DELETE FROM coverage_gaps WHERE ended < ?", (now - 13 * WEEK,)
                )
            await self.db.execute(
                "INSERT OR REPLACE INTO coverage_checkpoint VALUES (1, ?, ?)", (now, int(clean))
            )
        self.previous = now, mono


async def coverage_report(db: aiosqlite.Connection, *, details: bool = False) -> dict:
    now = time.time()
    start = now - WEEK
    cursor = await db.execute(
        "SELECT started, ended, cause FROM coverage_gaps WHERE ended > ? AND started < ? ORDER BY ended DESC",
        (start, now),
    )
    rows = list(await cursor.fetchall())
    durations = [min(now, end) - max(start, begin) for begin, end, _ in rows]
    report: dict = {
        "days": 7,
        "gap_count": len(rows),
        "gap_seconds": int(sum(durations)),
        "sleep_seconds": int(
            sum(duration for duration, row in zip(durations, rows) if row[2] == "sleep")
        ),
    }
    if details:
        report["gaps"] = [
            dict(
                start=datetime.fromtimestamp(begin, UTC).isoformat(),
                end=datetime.fromtimestamp(end, UTC).isoformat(),
                cause=cause,
            )
            for begin, end, cause in rows
        ]
    return report
