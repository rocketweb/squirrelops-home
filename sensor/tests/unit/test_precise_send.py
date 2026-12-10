"""The precise sender process: grid-timed sends that a busy sensor cannot delay."""

from __future__ import annotations

import asyncio
import socket
import struct
import sys
import time

import pytest

from squirrelops_home_sensor.security import precise_send
from squirrelops_home_sensor.security.precise_send import PreciseSendProcess
from squirrelops_home_sensor.security.resolved_timing import boottime_ns

pytestmark = pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="Linux and macOS")

# Not in Python's socket module: the kernel's receive timestamp option and its
# control message type, per platform.
if sys.platform == "linux":
    _SO_TIMESTAMP = _SCM_TIMESTAMP = 29
else:
    _SO_TIMESTAMP, _SCM_TIMESTAMP = 0x400, 0x02

# How late a send may land. Grid timing runs only on Linux, where a sleep ends
# within microseconds. macOS coalesces the child's timers by several
# milliseconds whatever the sensor is doing, and by how much depends on the
# hardware and OS release (a median of 6 to 10 ms, worst near 10 ms, on an
# Apple silicon desktop running macOS 27). No macOS lookup is timed to a grid,
# so there the tests only show the child sends in order, on its own clock, and
# without waiting for the event loop; the bound is set well above that spread.
if sys.platform == "linux":
    _TYPICAL_NS, _WORST_NS = 500_000, 2_000_000
else:
    _TYPICAL_NS, _WORST_NS = 15_000_000, 30_000_000


class _Receiver:
    """A localhost UDP socket that reads the kernel's arrival time of each packet."""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, _SO_TIMESTAMP, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.address = self.sock.getsockname()
        # Kernel arrival times are wall-clock; the moments are on the boot clock.
        self._offset_ns = time.time_ns() - boottime_ns()

    def drain(self) -> list[tuple[int, bytes]]:
        self.sock.setblocking(False)
        got: list[tuple[int, bytes]] = []
        while True:
            try:
                data, ancillary, _flags, _addr = self.sock.recvmsg(2048, 64)
            except BlockingIOError:
                return got
            when = None
            for level, kind, raw in ancillary:
                if level == socket.SOL_SOCKET and kind == _SCM_TIMESTAMP:
                    seconds = struct.unpack_from("q", raw)[0]
                    micros = struct.unpack_from("i", raw, 8)[0]
                    when = seconds * 1_000_000_000 + micros * 1_000 - self._offset_ns
            assert when is not None
            got.append((when, data))

    def close(self) -> None:
        self.sock.close()


def _sender_socket() -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    return sock


async def _run(make_sends, *, answered=None, socks=None, receiver):
    """Start a child, then fix the moments from now, as the transport does."""
    socks = socks or [_sender_socket()]
    process = await PreciseSendProcess.start([sock.fileno() for sock in socks])
    assert process is not None
    sends = make_sends(boottime_ns())
    try:
        await process.run(
            fds=[sock.fileno() for sock in socks],
            destinations=[receiver.address],
            sends=sends,
            answered=answered or [asyncio.Event() for _ in {leg for _, leg, *_ in sends}],
        )
    finally:
        for sock in socks:
            sock.close()


@pytest.mark.asyncio
async def test_sends_go_out_in_moment_order_on_their_moments() -> None:
    receiver = _Receiver()
    moments: list[int] = []

    def sends(now: int):
        start = now + 20_000_000
        moments.extend([start, start + 30_000, start + 40_000_000, start + 80_000_000])
        return [
            (moments[3], 0, 0, 0, [b"d"]),
            (moments[0], 0, 0, 0, [b"a"]),
            (moments[1], 1, 0, 0, [b"b"]),
            (moments[2], 1, 0, 0, [b"c"]),
        ]

    try:
        await _run(sends, receiver=receiver)
        got = receiver.drain()
    finally:
        receiver.close()
    assert [data for _, data in got] == [b"a", b"b", b"c", b"d"]
    for (when, _), moment in zip(got, moments, strict=True):
        # Never early; late only by what this test host's scheduler adds.
        assert -100_000 <= when - moment < _WORST_NS, when - moment


@pytest.mark.asyncio
async def test_an_answered_leg_is_skipped() -> None:
    receiver = _Receiver()
    answered = [asyncio.Event(), asyncio.Event()]

    def sends(now: int):
        start = now + 20_000_000
        asyncio.get_running_loop().call_later(0.06, answered[1].set)
        return [
            (start, 0, 0, 0, [b"v4"]),
            (start, 1, 0, 0, [b"v6"]),
            (start + 100_000_000, 0, 0, 0, [b"v4"]),
            (start + 100_000_000, 1, 0, 0, [b"v6"]),
        ]

    try:
        await _run(sends, answered=answered, receiver=receiver)
        got = [data for _, data in receiver.drain()]
    finally:
        receiver.close()
    assert got == [b"v4", b"v6", b"v4"]


@pytest.mark.asyncio
async def test_nothing_is_sent_once_the_lookup_is_cancelled() -> None:
    receiver = _Receiver()
    began = asyncio.Event()

    def sends(now: int):
        began.set()
        return [(now + 20_000_000 + step * 100_000_000, 0, 0, 0, [b"x"]) for step in range(4)]

    task = asyncio.create_task(_run(sends, receiver=receiver))
    await began.wait()
    await asyncio.sleep(0.07)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await asyncio.sleep(0.4)
    try:
        assert [data for _, data in receiver.drain()] == [b"x"]
    finally:
        receiver.close()


@pytest.mark.asyncio
async def test_the_child_exits_when_the_sensor_goes() -> None:
    process = await PreciseSendProcess.start([])
    assert process is not None
    child = process._process
    assert child.stdin is not None
    child.stdin.close()
    await asyncio.wait_for(child.wait(), 5)
    assert child.returncode == 0


@pytest.mark.asyncio
async def test_a_busy_sensor_does_not_delay_the_sends() -> None:
    receiver = _Receiver()
    moments: list[int] = []

    def sends(now: int):
        moments.extend(now + 20_000_000 + step * 23_000_000 for step in range(30))
        return [(moment, 0, 0, 0, [b"%d" % index]) for index, moment in enumerate(moments)]

    stop = asyncio.Event()

    async def busy() -> None:
        # Pure-Python work on the event loop: what holds the GIL in a sensor.
        while not stop.is_set():
            sum(i * i for i in range(20_000))
            await asyncio.sleep(0)

    load = asyncio.create_task(busy())
    try:
        await _run(sends, receiver=receiver)
    finally:
        stop.set()
        await load
    try:
        got = receiver.drain()
    finally:
        receiver.close()
    assert [data for _, data in got] == [b"%d" % index for index in range(30)]
    late = sorted(when - moment for (when, _), moment in zip(got, moments, strict=True))
    assert late[0] >= -100_000
    assert late[len(late) // 2] < _TYPICAL_NS, late
    assert late[-1] < _WORST_NS, late


@pytest.mark.asyncio
async def test_a_send_after_a_long_wait_is_on_time() -> None:
    # resolved resends after about a second. One select() over that whole gap
    # may end a millisecond late on Linux, which the spin cannot absorb.
    receiver = _Receiver()
    moments: list[int] = []

    def sends(now: int):
        start = now + 20_000_000
        moments.extend([start, start + 1_200_000_000, start + 2_400_000_000])
        return [(moment, 0, 0, 0, [b"%d" % index]) for index, moment in enumerate(moments)]

    try:
        await _run(sends, receiver=receiver)
        got = receiver.drain()
    finally:
        receiver.close()
    assert len(got) == 3
    late = [when - moment for (when, _), moment in zip(got, moments, strict=True)]
    assert min(late) >= -100_000
    assert max(late) < _TYPICAL_NS, late


def test_the_child_reads_the_clock_the_sensor_uses() -> None:
    from squirrelops_home_sensor.security import resolved_timing

    assert precise_send._CLOCK == resolved_timing._BOOTTIME
