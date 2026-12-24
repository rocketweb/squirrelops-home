"""Local Linux recovery. The privileged CLI never opens the sensor database."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import pwd
import socket
import stat
import struct
import sys
from pathlib import Path

SOCKET = Path("/run/squirrelops-sensor/clients.sock")
MAX_REPLY = 256 * 1024


def _uid(sock) -> int:
    peer_option = getattr(socket, "SO_PEERCRED", None)
    if sock is None or peer_option is None:
        raise PermissionError("Peer credentials unavailable")
    creds = sock.getsockopt(socket.SOL_SOCKET, peer_option, struct.calcsize("3i"))
    return struct.unpack("3i", creds)[1]


class RecoveryServer:
    def __init__(self, db, state: dict, path: Path = SOCKET, *, event_bus=None):
        self.event_bus = event_bus
        self.phones = None
        self.db = db
        self.state = state
        self.path = path
        self.server: asyncio.Server | None = None
        self.requests: set[asyncio.Task] = set()

    async def start(self) -> None:
        parent = self.path.parent.lstat()
        if (
            not stat.S_ISDIR(parent.st_mode)
            or parent.st_uid != os.geteuid()
            or parent.st_mode & 0o022
        ):
            raise PermissionError("Unsafe runtime directory")
        # systemd removes this directory at service stop. Never unlink an
        # unexpected file or take over another instance's listening socket.
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.bind(str(self.path))
            self.path.chmod(0o600)
            self.server = await asyncio.start_unix_server(
                self._accept, sock=sock, limit=512, backlog=8
            )
        except BaseException:
            sock.close()
            raise

    async def stop(self) -> None:
        if self.server:
            self.server.close()
            if self.requests:
                await asyncio.gather(*self.requests, return_exceptions=True)
            await self.server.wait_closed()
            self.path.unlink(missing_ok=True)
            self.server = None

    def _accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            allowed = len(self.requests) < 8 and _uid(writer.get_extra_info("socket")) == 0
        except OSError:
            allowed = False
        if not allowed:
            writer.close()
            return
        task = asyncio.create_task(self._serve(reader, writer))
        self.requests.add(task)
        task.add_done_callback(self.requests.discard)

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        from fastapi import HTTPException

        try:
            line = await asyncio.wait_for(reader.readuntil(b"\n"), 2)
            request = json.loads(line)
            reply = json.dumps(await self.dispatch(request)).encode() + b"\n"
            if len(reply) <= MAX_REPLY:
                writer.write(reply)
                await asyncio.wait_for(writer.drain(), 2)
        except (ValueError, OSError, EOFError, asyncio.LimitOverrunError,
                HTTPException, RecursionError):
            pass  # A closed socket never acknowledges a change.
        finally:
            writer.close()

    async def dispatch(self, request: dict) -> dict:
        from squirrelops_home_sensor.api.routes_pairing import _revision, revoke_manager

        if isinstance(request, dict) and request.get("action") == "phones" and self.phones:
            from squirrelops_home_sensor.phone.console import dispatch
            return await dispatch(self.phones, request)
        if request == {"action": "list"}:
            # Connection history belongs only in the host's recovery console.
            rows = await self.db.execute(
                """SELECT id, client_name, client_cert_fingerprint, paired_at, last_connected_at,
                          EXISTS(SELECT 1 FROM phone_recipients r WHERE r.owner_id=pairing.id
                                 AND r.owner=pairing.client_cert_fingerprint AND r.state='active')
                   FROM pairing WHERE status = 'active' ORDER BY id"""
            )
            return {"clients": [
                {
                    "id": row[0], "client_name": row[1],
                    "fingerprint": row[2].removeprefix("sha256:")[:16],
                    "paired_at": row[3], "last_connected_at": row[4],
                    "revision": _revision(row[2]), "linked_alerts": bool(row[5]),
                }
                for row in await rows.fetchall()
            ]}
        if (
            not isinstance(request, dict)
            or set(request) != {"action", "id", "revision"}
            or request["action"] != "revoke"
            or type(request["id"]) is not int
            or not 0 < request["id"] < 2**63
            or not isinstance(request["revision"], str)
            or len(request["revision"]) != 64
        ):
            raise ValueError("Invalid request")
        await revoke_manager(
            self.db, self.state, request["id"], request["revision"], event_bus=self.event_bus,
        )
        return {"revoked": request["id"]}


def _request(message: dict) -> dict:
    owner = pwd.getpwnam("squirrelops").pw_uid
    info = SOCKET.lstat()
    if info.st_uid != owner or not stat.S_ISSOCK(info.st_mode) or info.st_mode & 0o077:
        raise PermissionError("Unsafe recovery socket")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(30 if message.get("action") == "phones" else 5)
        sock.connect(str(SOCKET))
        if _uid(sock) != owner:
            raise PermissionError("Unexpected recovery peer")
        sock.sendall(json.dumps(message).encode() + b"\n")
        with sock.makefile("rb") as stream:
            data = stream.readline(MAX_REPLY + 1)
        if len(data) > MAX_REPLY or not data.endswith(b"\n"):
            raise ValueError("No confirmation")
        return json.loads(data)


def _describe(item: dict) -> str:
    # The server and client labels are less privileged than this terminal.
    fields = ("id", "client_name", "fingerprint", "paired_at", "last_connected_at")
    line = "  ".join(ascii(item[key]) if item[key] is not None else "unknown" for key in fields)
    return line + ("  linked alerts" if item.get("linked_alerts") else "  none")


def main() -> int:
    parser = argparse.ArgumentParser(prog="squirrelops clients", allow_abbrev=False)
    actions = parser.add_subparsers(required=True, dest="action")
    actions.add_parser("list")
    actions.add_parser("revoke").add_argument("id", type=int)
    args = parser.parse_args()
    if sys.platform != "linux" or os.geteuid() != 0:
        parser.error("Run sudo squirrelops clients on the Linux sensor")
    try:
        items = _request({"action": "list"})["clients"]
        if args.action == "list":
            print("ID  CLIENT  FINGERPRINT  PAIRED  LAST STREAM  PHONE ALERTS")
            for item in items:
                print(_describe(item))
            return 0
        item = next(i for i in items if i["id"] == args.id)
        print(_describe(item))
        if len(items) == 1:
            print("Last manager. Use sudo squirrelops setup-key to pair again.")
        if not sys.stdin.isatty() or input("Type REVOKE to remove this manager: ") != "REVOKE":
            return 1
        result = _request({"action": "revoke", "id": args.id, "revision": item["revision"]})
        if result == {"revoked": args.id}:
            print("Access revoked.")
            return 0
    except (StopIteration, OSError, ValueError, TypeError, KeyError, RecursionError, EOFError):
        pass
    print("Unable to confirm. Check sensor status and list clients again.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
