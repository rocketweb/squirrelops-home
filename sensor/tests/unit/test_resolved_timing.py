"""Replaying systemd-resolved's LLMNR timers on the host's wake grid."""

from __future__ import annotations

import random
import sys
import uuid
from collections import Counter
from dataclasses import replace
from pathlib import Path

import pytest

from squirrelops_home_sensor.security import resolved_timing
from squirrelops_home_sensor.security.resolved_timing import (
    MAX_TRANSACTIONS,
    SYSTEMD_V255_LLMNR,
    USEC_PER_MINUTE,
    USEC_PER_SEC,
    LlmnrLoopTiming,
    event_loop_perturb,
    llmnr_answer_ends_both_families,
    read_resolved_llmnr_host,
    replay_llmnr_lookup,
    sleep_between,
)

GRID = 250_000
PERTURB = 12_345_678  # 12.345678 s into each minute


# -- sleep_between ------------------------------------------------------------


def test_wakes_on_the_minute_spot_when_the_window_holds_it() -> None:
    minute_spot = 10 * USEC_PER_MINUTE + PERTURB
    assert sleep_between(PERTURB, minute_spot - 5, minute_spot + 5) == minute_spot


def test_prefers_the_ten_second_then_one_second_spot() -> None:
    ten_second_spot = 10 * USEC_PER_MINUTE + 20 * USEC_PER_SEC + PERTURB % (10 * USEC_PER_SEC)
    assert sleep_between(PERTURB, ten_second_spot - 400_000, ten_second_spot + 1) == ten_second_spot
    second_spot = 10 * USEC_PER_MINUTE + 3 * USEC_PER_SEC + PERTURB % USEC_PER_SEC
    assert sleep_between(PERTURB, second_spot - 100, second_spot + 200_000) == second_spot


def test_a_quarter_second_window_always_holds_one_grid_point() -> None:
    rng = random.Random(1)
    for _ in range(2000):
        a = rng.randrange(1, 10**12)
        wake = sleep_between(PERTURB, a, a + GRID)
        assert a <= wake < a + GRID
        assert (wake - PERTURB) % GRID == 0


def test_edges_follow_sd_event() -> None:
    assert sleep_between(PERTURB, 0, 10) == 0
    assert sleep_between(PERTURB, 500, 501) == 500
    # Too narrow for any grid point: the latest moment allowed.
    a = 10 * USEC_PER_MINUTE + PERTURB + 10
    assert sleep_between(PERTURB, a, a + 1_000) == a + 1_000
    with pytest.raises(ValueError):
        sleep_between(PERTURB, 10, 5)


# -- The perturbation ------------------------------------------------------------


def _expected(raw: bytes) -> int:
    low = int.from_bytes(raw[:8], sys.byteorder)
    high = int.from_bytes(raw[8:], sys.byteorder)
    return (low ^ high) % USEC_PER_MINUTE


def test_perturb_comes_from_the_boot_id(tmp_path: Path) -> None:
    boot = uuid.UUID("00000000-0000-4000-8000-000000000053")
    path = tmp_path / "proc" / "sys" / "kernel" / "random"
    path.mkdir(parents=True)
    (path / "boot_id").write_text(f"{boot}\n")
    assert event_loop_perturb(tmp_path / "proc", tmp_path / "etc") == _expected(boot.bytes)


def test_perturb_falls_back_to_the_machine_id_then_zero(tmp_path: Path) -> None:
    machine = uuid.UUID("00000000-0000-4000-8000-0000000000aa")
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc" / "machine-id").write_text(machine.hex + "\n")
    assert event_loop_perturb(tmp_path / "proc", tmp_path / "etc") == _expected(machine.bytes)
    assert event_loop_perturb(tmp_path / "none", tmp_path / "none") == 0


# -- Replaying one lookup --------------------------------------------------------


def _replay(transactions: int, seed: int, timing: LlmnrLoopTiming = SYSTEMD_V255_LLMNR):
    rng = random.Random(seed)
    start = 3_600 * USEC_PER_SEC + rng.randrange(USEC_PER_MINUTE)
    return start, replay_llmnr_lookup(
        timing, perturb=PERTURB, start=start, transactions=transactions, rng=rng
    )


def test_every_transaction_sends_three_times_on_the_grid() -> None:
    for seed in range(200):
        start, sends = _replay(4, seed)
        for transaction in sends:
            assert len(transaction) == SYSTEMD_V255_LLMNR.attempts
            assert transaction[0] >= start
            for moment in transaction:
                past_grid = (moment - PERTURB) % GRID
                assert past_grid <= 900 + 4 * 450, past_grid


def test_first_send_is_the_grid_point_after_the_jitter() -> None:
    for seed in range(200):
        start, sends = _replay(1, seed)
        first = sends[0][0]
        grid_point = first - (first - PERTURB) % GRID
        assert start <= grid_point
        assert grid_point - start < SYSTEMD_V255_LLMNR.jitter_usec + GRID


def test_a_lone_transaction_resends_every_grid_step_and_a_quarter() -> None:
    for seed in range(100):
        _, sends = _replay(1, seed)
        points = [moment - (moment - PERTURB) % GRID for moment in sends[0]]
        assert [b - a for a, b in zip(points, points[1:])] == [1_250_000, 1_250_000]


def test_transactions_fall_into_step_after_the_first_send() -> None:
    # The lab host ran 25 LLMNR transactions per lookup, and 7 of the 8 late
    # starters captured resent in the early group's wake. Only the latencies
    # were fitted to that capture, not this rate.
    joined = late = 0
    for seed in range(300):
        _, sends = _replay(25, seed)
        points = [[m - (m - PERTURB) % GRID for m in t] for t in sends]
        first = min(t[0] for t in points)
        for t in points:
            if t[0] != first:
                late += 1
                joined += t[1] == first + 1_250_000
    assert late > 500
    assert 0.8 < joined / late < 0.95


def test_an_early_transaction_can_pull_the_others_forward() -> None:
    # One transaction a slot early wakes the loop a grid step sooner for the
    # rest: the 1 s resend seen in captures with no other traffic on the wire.
    early = 0
    for seed in range(300):
        _, sends = _replay(25, seed)
        points = [[m - (m - PERTURB) % GRID for m in t] for t in sends]
        early += any(t[1] - t[0] == 1_000_000 for t in points)
    assert early > 10


def test_more_transactions_spread_each_wake() -> None:
    _, few = _replay(2, 7)
    _, many = _replay(40, 7)

    def spread(sends):
        firsts = Counter(m - (m - PERTURB) % GRID for t in sends for m in t)
        point = max(firsts, key=firsts.get)
        moments = [m for t in sends for m in t if m - (m - PERTURB) % GRID == point]
        return max(moments) - min(moments)

    assert spread(many) > spread(few)


def test_replay_rejects_a_transaction_count_out_of_range() -> None:
    for count in (0, MAX_TRANSACTIONS + 1):
        with pytest.raises(ValueError):
            replay_llmnr_lookup(SYSTEMD_V255_LLMNR, perturb=0, start=1, transactions=count)


@pytest.mark.parametrize(
    "change",
    [
        {"jitter_usec": 0},
        {"attempts": 0},
        {"first_send_usec": (900, 300)},
        {"next_send_usec": (-1, 10)},
    ],
)
def test_timing_rejects_bad_values(change) -> None:
    with pytest.raises(ValueError):
        replace(SYSTEMD_V255_LLMNR, **change)


def test_longest_send_bounds_every_replay() -> None:
    for seed in range(100):
        start, sends = _replay(MAX_TRANSACTIONS, seed)
        latest = max(m for t in sends for m in t)
        assert latest - start <= SYSTEMD_V255_LLMNR.longest_usec


# -- Asking resolved ---------------------------------------------------------------


def _sysfs(tmp_path: Path, links: list[tuple[str, int, int, str, bool]]) -> Path:
    for name, index, flags, operstate, carrier in links:
        entry = tmp_path / "class" / "net" / name
        entry.mkdir(parents=True)
        (entry / "ifindex").write_text(f"{index}\n")
        (entry / "flags").write_text(f"{flags:#x}\n")
        (entry / "operstate").write_text(f"{operstate}\n")
        if carrier:
            (entry / "carrier").write_text("1\n")
    return tmp_path


# sysfs shows the legacy flags only, as a real veth does: IFF_UP | IFF_BROADCAST
# | IFF_MULTICAST, with carrier in its own file.
UP = 0x1003


def test_bus_label_escapes_like_systemd() -> None:
    assert resolved_timing._bus_label("3") == "_33"
    assert resolved_timing._bus_label("12") == "_312"


def test_candidate_links_follow_link_relevant(tmp_path: Path) -> None:
    sysfs = _sysfs(
        tmp_path,
        [
            ("lan0", 2, UP, "up", True),
            ("lo", 1, 0x9, "unknown", True),  # loopback
            ("down0", 3, UP, "down", False),  # no carrier
            ("nocarrier0", 6, UP, "up", False),
            ("nomc0", 4, 0x3, "up", True),  # no multicast
            ("dormant0", 8, UP, "dormant", True),
            ("tun0", 5, 0x1091, "unknown", True),
        ],
    )
    assert resolved_timing._candidate_links(sysfs) == [(2, "lan0"), (5, "tun0")]


@pytest.mark.asyncio
async def test_read_counts_every_llmnr_scope_and_this_links(tmp_path: Path, monkeypatch) -> None:
    _sysfs(tmp_path / "sys", [("lan0", 2, UP, "up", True), ("lab0", 7, UP, "up", True)])
    masks = {2: 0b111, 7: 0b100}  # lan0: DNS, LLMNR v4 and v6; lab0: LLMNR v6

    async def scopes_mask(_busctl: str, index: int) -> int | None:
        return masks[index]

    monkeypatch.setattr(resolved_timing, "trusted_executable", lambda name: "/usr/bin/busctl")
    monkeypatch.setattr(resolved_timing, "_scopes_mask", scopes_mask)
    host = await read_resolved_llmnr_host(
        7, proc_root=tmp_path / "proc", etc_root=tmp_path / "etc", sys_root=tmp_path / "sys"
    )
    assert host is not None
    assert host.transactions == 3
    assert (host.link_ipv4, host.link_ipv6) == (False, True)
    assert host.perturb == 0


@pytest.mark.asyncio
async def test_read_gives_up_without_a_trusted_busctl(tmp_path: Path, monkeypatch) -> None:
    def refuse(name: str) -> str:
        raise PermissionError("untrusted")

    monkeypatch.setattr(resolved_timing, "trusted_executable", refuse)
    assert await read_resolved_llmnr_host(2, sys_root=tmp_path) is None


# -- How the host's programs ask resolved ------------------------------------------

UBUNTU_HOSTS = "hosts:          files mdns4_minimal [NOTFOUND=return] dns\n"
FEDORA_HOSTS = "hosts:      files myhostname resolve [!UNAVAIL=return] dns\n"


def _host(tmp_path: Path, nsswitch: str | None, library: str | None = None) -> Path:
    (tmp_path / "etc").mkdir()
    if nsswitch is not None:
        (tmp_path / "etc" / "nsswitch.conf").write_text(nsswitch)
    if library is not None:
        path = tmp_path / library
        path.parent.mkdir(parents=True)
        path.write_bytes(b"")
    return tmp_path


@pytest.mark.parametrize(
    ("nsswitch", "library", "ends_both"),
    [
        # Through glibc's dns module: two queries to resolved's stub.
        (UBUNTU_HOSTS, None, False),
        (UBUNTU_HOSTS, "usr/lib/x86_64-linux-gnu/libnss_resolve.so.2", False),
        # Through nss-resolve: one query for both families.
        (FEDORA_HOSTS, "usr/lib64/libnss_resolve.so.2", True),
        (FEDORA_HOSTS, "usr/lib/x86_64-linux-gnu/libnss_resolve.so.2", True),
        # glibc skips a module that is not installed and goes on to dns.
        (FEDORA_HOSTS, None, False),
        ("hosts: files dns resolve\n", "usr/lib64/libnss_resolve.so.2", False),
        (
            "# hosts: resolve\nhosts: files [ NOTFOUND=return ] resolve # dns\n",
            "lib/libnss_resolve.so.2",
            True,
        ),
        # No hosts line, or no file: glibc's default goes to dns.
        ("passwd: files\n", "usr/lib64/libnss_resolve.so.2", False),
        (None, "usr/lib64/libnss_resolve.so.2", False),
    ],
)
def test_the_hosts_line_decides_whether_one_answer_ends_both_families(
    tmp_path: Path, nsswitch, library, ends_both
) -> None:
    assert llmnr_answer_ends_both_families(_host(tmp_path, nsswitch, library)) is ends_both
