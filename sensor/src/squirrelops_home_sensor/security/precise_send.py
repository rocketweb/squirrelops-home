"""Send one lookup's grid-timed packets from a process of their own.

resolved sends its LLMNR packets within about a millisecond of a grid point,
and the sensor's must land the same way. A thread in the sensor can sleep and
spin to the microsecond, but it needs Python's GIL to send, and a sensor busy
in Python code holds it: on the lab host a busy event loop held a waiting
thread off for whole seconds. A small process that does nothing else has its
own GIL, so the rest of the sensor cannot delay it.

The sensor starts one per lookup and waits until it says it is ready; only
then does it fix the lookup's start, so start-up time never makes a send
late. The process inherits the lookup's sockets, so its packets leave from the
same sockets with the same options. It reads one job, sleeps until just
before each moment, spins the rest, and sends in moment order. While it waits
it reads the sensor's notes on stdin: a leg that was answered is skipped, and
``stop`` ends it at once. It exits when the job is done, when told to stop, or
when stdin closes because the sensor has gone.

Protocol, one line each way per message:

- child to sensor: ``ready``, then ``done ERRORS`` when every send is made or
  skipped (``ERRORS`` counts sends the kernel refused);
- sensor to child: one JSON job, then any of ``answered LEG`` and ``stop``.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import select
import socket
import sys
import time
from collections.abc import Sequence
from typing import Any

logger = logging.getLogger(__name__)

# The clock resolved's timers use; resolved_timing.boottime_ns reads the same.
_CLOCK = getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC)
# How long before a moment the child stops sleeping and spins on the clock:
# longer than a sleep's usual overshoot, short enough to cost little.
SPIN_NS = 400_000
# The longest single wait for notes. Linux lets select() end late by a
# thousandth of its timeout, so one wait over a whole one-second resend gap
# ended a millisecond late, past the spin. Waits this short end within the
# default 50-microsecond timer slack.
MAX_WAIT_SECONDS = 0.05
# How long the sensor waits for the child to start, and to stop.
_READY_SECONDS = 5.0
_STOP_SECONDS = 2.0


def _now_ns() -> int:
    return time.clock_gettime_ns(_CLOCK)


# -- Child ----------------------------------------------------------------------


class _Control:
    """The sensor's notes on stdin, read without blocking the schedule."""

    def __init__(self, fd: int) -> None:
        self._fd = fd
        self._buffer = b""
        self.answered: set[int] = set()
        self.stopped = False

    def job(self) -> dict[str, Any] | None:
        """Block until the job line arrives, or stdin closes."""
        while b"\n" not in self._buffer:
            chunk = os.read(self._fd, 65536)
            if not chunk:
                return None
            self._buffer += chunk
        line, self._buffer = self._buffer.split(b"\n", 1)
        job = json.loads(line)
        self._handle_buffered()
        return job

    def poll(self, timeout: float) -> None:
        """Read whatever notes arrive within ``timeout`` seconds."""
        wait = max(timeout, 0.0)
        while not self.stopped:
            ready, _, _ = select.select([self._fd], [], [], wait)
            if not ready:
                return
            chunk = os.read(self._fd, 4096)
            if not chunk:
                self.stopped = True
                return
            self._buffer += chunk
            self._handle_buffered()
            wait = 0.0

    def _handle_buffered(self) -> None:
        while b"\n" in self._buffer:
            line, self._buffer = self._buffer.split(b"\n", 1)
            parts = line.split()
            if parts[:1] == [b"answered"] and len(parts) == 2:
                self.answered.add(int(parts[1]))
            elif parts == [b"stop"]:
                self.stopped = True


def _run_job(job: dict[str, Any], control: _Control) -> int:
    socks = [socket.socket(fileno=fd) for fd in job["fds"]]
    destinations = [tuple(destination) for destination in job["destinations"]]
    schedule = sorted(
        (
            int(moment),
            order,
            int(leg),
            int(index),
            int(destination),
            [bytes.fromhex(p) for p in raw],
        )
        for order, (moment, leg, index, destination, raw) in enumerate(job["sends"])
    )
    legs = {entry[2] for entry in schedule}
    errors = 0
    try:
        for moment, _order, leg, index, destination, packets in schedule:
            control.poll(0)
            if control.stopped or legs <= control.answered:
                break
            if leg in control.answered:
                continue
            while (remaining := moment - _now_ns()) > SPIN_NS:
                control.poll(min((remaining - SPIN_NS) / 1e9, MAX_WAIT_SECONDS))
                if control.stopped:
                    return errors
            while _now_ns() < moment:
                pass
            control.poll(0)
            if control.stopped:
                break
            if leg in control.answered:
                continue
            for packet in packets:
                try:
                    socks[index].sendto(packet, destinations[destination])
                except OSError:
                    errors += 1
    finally:
        for sock in socks:
            sock.close()
    return errors


def main() -> int:
    control = _Control(sys.stdin.fileno())
    sys.stdout.write("ready\n")
    sys.stdout.flush()
    job = control.job()
    if job is None:
        return 0
    errors = _run_job(job, control)
    if not control.stopped:
        sys.stdout.write(f"done {errors}\n")
        sys.stdout.flush()
    return 0


# -- Sensor side -------------------------------------------------------------------


class PreciseSendProcess:
    """One lookup's child process, from start to exit."""

    def __init__(self, process: asyncio.subprocess.Process) -> None:
        self._process = process

    @classmethod
    async def start(cls, fds: Sequence[int]) -> PreciseSendProcess | None:
        """Start a child that inherits ``fds``; ``None`` if it cannot start."""
        try:
            process = await asyncio.create_subprocess_exec(
                sys.executable,
                "-I",
                "-m",
                __name__,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                pass_fds=tuple(fds),
            )
        except OSError as exc:
            logger.warning("Precise sender process did not start: %s", type(exc).__name__)
            return None
        sender = cls(process)
        assert process.stdout is not None
        try:
            line = await asyncio.wait_for(process.stdout.readline(), _READY_SECONDS)
        except TimeoutError:
            line = b""
        if line != b"ready\n":
            logger.warning("Precise sender process did not become ready")
            await sender.close()
            return None
        return sender

    async def run(
        self,
        *,
        fds: Sequence[int],
        destinations: Sequence[tuple[Any, ...]],
        sends: Sequence[tuple[int, int, int, int, Sequence[bytes]]],
        answered: Sequence[asyncio.Event],
    ) -> None:
        """Hand over the job and wait until every send is made or skipped.

        ``sends`` are ``(moment_ns, leg, socket index, destination index,
        packets)``; ``answered[leg]`` is set once that leg needs no more
        sends. Cancelling this stops the child before it returns.
        """
        process = self._process
        assert process.stdin is not None and process.stdout is not None
        job = {
            "fds": list(fds),
            "destinations": [list(destination) for destination in destinations],
            "sends": [
                [moment, leg, index, destination, [packet.hex() for packet in packets]]
                for moment, leg, index, destination, packets in sends
            ],
        }
        process.stdin.write(json.dumps(job, separators=(",", ":")).encode() + b"\n")
        watchers = [
            asyncio.create_task(self._forward_answer(leg, event))
            for leg, event in enumerate(answered)
        ]
        try:
            await process.stdin.drain()
            line = await process.stdout.readline()
            if not line.startswith(b"done "):
                raise RuntimeError("precise sender process ended without finishing")
            errors = int(line.split()[1])
            if errors:
                logger.debug("Precise sender: %d sends refused", errors)
        finally:
            for watcher in watchers:
                watcher.cancel()
            await self.close()

    async def _forward_answer(self, leg: int, event: asyncio.Event) -> None:
        await event.wait()
        await self._note(f"answered {leg}\n")

    async def _note(self, text: str) -> None:
        stdin = self._process.stdin
        if stdin is None or stdin.is_closing():
            return
        with contextlib.suppress(ConnectionError):
            stdin.write(text.encode())
            await stdin.drain()

    async def close(self) -> None:
        """Stop the child and wait until it has exited.

        Once this returns, the child sends nothing more. If it does not stop
        in time, it is killed.
        """
        process = self._process
        if process.returncode is None:
            try:
                await self._note("stop\n")
                await asyncio.wait_for(process.wait(), _STOP_SECONDS)
            except TimeoutError:
                self.kill()
                await process.wait()
            except BaseException:
                # Cancelled while stopping: kill it rather than leave it sending.
                self.kill()
                raise
        stdin = process.stdin
        if stdin is not None and not stdin.is_closing():
            stdin.close()

    def kill(self) -> None:
        if self._process.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                self._process.kill()


if __name__ == "__main__":
    sys.exit(main())
