from __future__ import annotations

import os
import shutil
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

import pytest

from squirrelops_home_sensor import subprocess_security
from squirrelops_home_sensor.subprocess_security import trusted_executable


@pytest.fixture
def trusted_tree():
    """A fixture tree whose ancestors already satisfy the directory rule.

    Not ``tmp_path``. On Linux that lives under ``/tmp``, which is mode 1777,
    so every ancestor check fails and nothing below it can ever be trusted.
    The rule is right to refuse a world-writable directory, so the fixture
    moves rather than the rule loosening to accommodate it. macOS hid this:
    its per-user temp directory is mode 700, so these passed locally and
    failed on the runner.

    That mattered beyond the accept cases. Under ``/tmp`` every rejection test
    would pass no matter what the check did, because the ancestor was already
    disqualifying. A negative test that cannot fail is not a test.

    Trusting the test user is the one concession: tests cannot create
    root-owned files. Root stays trusted because the ancestors here are real
    system directories.
    """
    try:
        base = Path(tempfile.mkdtemp(dir=Path.home(), prefix=".squirrelops-test-"))
    except OSError as exc:
        pytest.skip(f"cannot create a fixture tree under HOME: {exc}")
    base.chmod(0o755)
    try:
        with patch.object(
            subprocess_security, "_TRUSTED_UIDS", frozenset({0, os.getuid()})
        ):
            untrusted = [
                str(parent)
                for parent in (base, *base.parents)
                if not subprocess_security._is_trusted_directory(parent)
            ]
            if untrusted:
                pytest.skip(
                    "no trusted directory chain available here: "
                    + ", ".join(untrusted)
                )
            yield base
    finally:
        shutil.rmtree(base, ignore_errors=True)


MACOS = "darwin"
LINUX = "linux"

# What each platform's code passes to ``trusted_executable`` today. A name
# belongs here only with a call site on that platform, and the table must hold
# exactly these names: see ``test_the_allowlist_is_exactly_what_each_platform_uses``.
MACOS_TOOLS = frozenset(
    {
        # mdns._collect_interface_ips and decoys.orchestrator._interface_ipv4_addresses,
        # both behind ``sys.platform == "darwin"``.
        "ifconfig",
        # mdns._get_mdns_hostname (darwin), and Router Guard's
        # MacOSHostObserver, which only darwin constructs.
        "scutil",
        # MacOSHostObserver only.
        "ipconfig",
        "ndp",
        "netstat",
        "route",
        "sysctl",
    }
)
LINUX_TOOLS = frozenset(
    {
        # security.resolved_timing.read_resolved_llmnr_host.
        "busctl",
        # mdns and the decoy orchestrator off darwin, and the root helper:
        # linux_host, linux_sidecar, helper.LinuxPrivilegedOps,
        # network_identity_probe.
        "ip",
        # privileged.linux_host.firewall_backend, then LinuxPrivilegedOps with
        # the backend it selected.
        "iptables",
        "iptables-legacy",
        "iptables-legacy-restore",
        "iptables-legacy-save",
        "iptables-nft",
        "iptables-nft-restore",
        "iptables-nft-save",
        "iptables-restore",
        "iptables-save",
        # helper.LinuxPrivilegedOps service scan.
        "nmap",
    }
)


@contextmanager
def _on(platform: str) -> Iterator[None]:
    """Resolve as ``platform`` would, whatever host runs the tests."""
    with patch.object(subprocess_security, "_host_platform", return_value=platform):
        yield


@contextmanager
def _allow_listed(platform: str, paths: dict[str, tuple[str, ...]]) -> Iterator[None]:
    """Resolve as ``platform``, with ``paths`` replacing its entries."""
    with (
        _on(platform),
        patch.dict(subprocess_security._TRUSTED_EXECUTABLE_PATHS[platform], paths),
    ):
        yield


@contextmanager
def _every_listed_path_trusted() -> Iterator[None]:
    """Take the host's packaging out of a test about which names are listed."""
    with patch.object(subprocess_security, "_is_trusted_executable", return_value=True):
        yield


def _executable(path: Path, mode: int = 0o755) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\nexit 0\n")
    path.chmod(mode)
    return path


def test_the_fixture_root_is_itself_trusted(trusted_tree: Path) -> None:
    """Guard for every rejection test below.

    If the fixture root were untrusted, each of those would pass without
    exercising the condition it names.
    """
    accepted = _executable(trusted_tree / "usr" / "sbin" / "ip")
    with _allow_listed(
        LINUX, {"ip": (str(accepted),)}
    ):
        assert trusted_executable("ip") == str(accepted)


def test_rejects_unknown_executable_names() -> None:
    with pytest.raises(ValueError, match="not allow-listed"):
        trusted_executable("attacker-tool")


def test_returns_an_absolute_path_for_an_allow_listed_name() -> None:
    """Smoke test on the real host, tolerant of how it packages its tools.

    Whether this machine ships a trustworthy copy is not the assertion. Both
    outcomes are correct: a resolved absolute path, or failing closed. Coupling
    this to host packaging is what made CI fail on a runner whose iptables is
    installed through ``/etc/alternatives``.
    """
    name = "scutil" if os.uname().sysname == "Darwin" else "ip"
    try:
        resolved = trusted_executable(name)
    except PermissionError:
        return
    assert Path(resolved).is_absolute()


def test_accepts_a_symlink_chain_like_debian_alternatives(trusted_tree: Path) -> None:
    """The packaged Linux layout must pass.

    On Debian and Ubuntu ``/usr/sbin/iptables-restore`` is a symlink into
    ``/etc/alternatives``, which points at ``xtables-nft-multi``. Rejecting
    symlinks outright failed on the only platform that runs these binaries.
    """
    sbin = trusted_tree / "usr" / "sbin"
    alternatives = trusted_tree / "etc" / "alternatives"
    alternatives.mkdir(parents=True)
    real = _executable(sbin / "xtables-nft-multi")

    (alternatives / "iptables-restore").symlink_to(real)
    link = sbin / "iptables-restore"
    link.symlink_to(alternatives / "iptables-restore")

    with _allow_listed(
        LINUX, {"iptables-restore": (str(link),)},
    ):
        # The stable admin-managed name is returned, not the chain target.
        assert trusted_executable("iptables-restore") == str(link)


def test_rejects_a_chain_whose_target_is_group_writable(trusted_tree: Path) -> None:
    real = _executable(trusted_tree / "usr" / "sbin" / "tool", mode=0o775)
    link = trusted_tree / "usr" / "sbin" / "ip"
    link.symlink_to(real)

    with _allow_listed(
        LINUX, {"ip": (str(link),)}
    ):
        with pytest.raises(PermissionError, match="No trusted 'ip' executable"):
            trusted_executable("ip")


def test_rejects_a_binary_in_a_world_writable_directory(trusted_tree: Path) -> None:
    """Directory write permission is what lets an attacker swap the name."""
    loose = trusted_tree / "loose"
    _executable(loose / "ip")
    loose.chmod(0o777)

    with _allow_listed(
        LINUX, {"ip": (str(loose / "ip"),)},
    ):
        with pytest.raises(PermissionError, match="No trusted 'ip' executable"):
            trusted_executable("ip")


def test_rejects_a_symlink_that_escapes_into_a_writable_directory(
    trusted_tree: Path,
) -> None:
    """A trusted-looking name must not launder an untrusted target."""
    writable = trusted_tree / "writable"
    real = _executable(writable / "payload")
    writable.chmod(0o777)

    sbin = trusted_tree / "usr" / "sbin"
    sbin.mkdir(parents=True)
    link = sbin / "ip"
    link.symlink_to(real)

    with _allow_listed(
        LINUX, {"ip": (str(link),)}
    ):
        with pytest.raises(PermissionError, match="No trusted 'ip' executable"):
            trusted_executable("ip")


def test_prefers_a_trusted_candidate_over_an_untrusted_earlier_one(
    trusted_tree: Path,
) -> None:
    insecure = _executable(trusted_tree / "local" / "nmap", mode=0o777)
    secure = _executable(trusted_tree / "usr" / "bin" / "nmap")

    with _allow_listed(
        LINUX, {"nmap": (str(insecure), str(secure))},
    ):
        assert trusted_executable("nmap") == str(secure)


def test_fails_closed_when_every_present_candidate_is_untrusted(
    trusted_tree: Path,
) -> None:
    """An untrusted binary must never be returned just because it is first.

    Falling back to ``candidates[0]`` handed back the exact writable
    executable the allowlist exists to reject, so the ownership and mode check
    was documented but not enforced.
    """
    insecure = _executable(trusted_tree / "local" / "nmap", mode=0o777)
    absent = trusted_tree / "nowhere" / "nmap"

    with _allow_listed(
        LINUX, {"nmap": (str(insecure), str(absent))},
    ):
        with pytest.raises(PermissionError, match="No trusted 'nmap' executable"):
            trusted_executable("nmap")


def test_returns_an_absolute_path_when_an_optional_tool_is_absent(
    trusted_tree: Path,
) -> None:
    """A genuinely missing tool still resolves absolutely, never via PATH."""
    first = trusted_tree / "usr" / "sbin" / "ip"
    second = trusted_tree / "sbin" / "ip"

    with _allow_listed(
        LINUX, {"ip": (str(first), str(second))},
    ):
        assert trusted_executable("ip") == str(first)


def test_nmap_allowlist_holds_no_admin_writable_prefix() -> None:
    """nmap is the Linux path only; Homebrew prefixes are admin-owned.

    Listing a path the policy must always reject is how the root-owned rule
    stayed documented but unenforced.
    """
    candidates = subprocess_security._TRUSTED_EXECUTABLE_PATHS[LINUX]["nmap"]
    assert not any(
        candidate.startswith(("/usr/local/", "/opt/homebrew/"))
        for candidate in candidates
    )
    assert "nmap" not in subprocess_security._TRUSTED_EXECUTABLE_PATHS[MACOS]


def test_untrusted_executable_error_is_distinguishable(trusted_tree: Path) -> None:
    """The refusal must be its own type, not a generic failure.

    "The tool is missing" and "somebody replaced the tool" look identical to a
    caller that only checks for a falsy return, which is how a compromised host
    reads as merely degraded.
    """
    insecure = _executable(trusted_tree / "local" / "ip", mode=0o777)

    with _allow_listed(
        LINUX, {"ip": (str(insecure),)}
    ):
        with pytest.raises(subprocess_security.UntrustedExecutableError):
            trusted_executable("ip")

    # Still an OSError, so best-effort probes keep degrading through the
    # handlers they already have instead of taking the sensor down.
    assert issubclass(subprocess_security.UntrustedExecutableError, PermissionError)
    assert issubclass(subprocess_security.UntrustedExecutableError, OSError)


def test_the_allowlist_is_exactly_what_each_platform_uses() -> None:
    """Adding a name to a platform is a reviewed change to this test too.

    The Linux root helper imports this module, so a name listed for Linux is a
    program root code there can be made to run. A macOS tool has no business
    in that set, ``sysctl`` least of all.
    """
    tables = subprocess_security._TRUSTED_EXECUTABLE_PATHS
    assert set(tables) == {MACOS, LINUX}
    assert set(tables[MACOS]) == MACOS_TOOLS
    assert set(tables[LINUX]) == LINUX_TOOLS


def test_every_listed_path_is_absolute() -> None:
    for table in subprocess_security._TRUSTED_EXECUTABLE_PATHS.values():
        for name, candidates in table.items():
            assert candidates, name
            assert all(Path(candidate).is_absolute() for candidate in candidates), name


@pytest.mark.parametrize("name", sorted(MACOS_TOOLS))
def test_macos_resolves_every_tool_its_code_passes(name: str) -> None:
    expected = subprocess_security._TRUSTED_EXECUTABLE_PATHS[MACOS][name][0]
    with _on(MACOS), _every_listed_path_trusted():
        assert trusted_executable(name) == expected


@pytest.mark.parametrize("name", sorted(LINUX_TOOLS))
def test_linux_resolves_every_tool_its_code_passes(name: str) -> None:
    expected = subprocess_security._TRUSTED_EXECUTABLE_PATHS[LINUX][name][0]
    with _on(LINUX), _every_listed_path_trusted():
        assert trusted_executable(name) == expected


@pytest.mark.parametrize(
    "name",
    ["sysctl", "netstat", "ipconfig", "ndp", "route", "scutil", "ifconfig"],
)
def test_linux_refuses_a_macos_only_tool(name: str) -> None:
    """Root code on Linux cannot be handed a macOS tool, even a trusted one.

    The trust check is patched to pass, so a root-owned ``/usr/sbin/sysctl``
    on the host is not what refuses here. The name is simply not on the list.
    """
    assert name in MACOS_TOOLS
    with _on(LINUX), _every_listed_path_trusted():
        with pytest.raises(ValueError, match="not allow-listed"):
            trusted_executable(name)


@pytest.mark.parametrize("name", sorted(LINUX_TOOLS))
def test_macos_refuses_a_linux_only_tool(name: str) -> None:
    with _on(MACOS), _every_listed_path_trusted():
        with pytest.raises(ValueError, match="not allow-listed"):
            trusted_executable(name)


def test_a_tool_of_the_other_platform_fails_like_an_unknown_name() -> None:
    """Same exception type and wording, so no caller can tell them apart."""
    with _on(LINUX):
        with pytest.raises(ValueError) as unknown:
            trusted_executable("attacker-tool")
        with pytest.raises(ValueError) as foreign:
            trusted_executable("sysctl")
    assert type(unknown.value) is type(foreign.value) is ValueError
    assert str(foreign.value) == str(unknown.value).replace("attacker-tool", "sysctl")


@pytest.mark.parametrize("platform", ["win32", "freebsd14", "linux2", "Darwin", ""])
@pytest.mark.parametrize("name", sorted(MACOS_TOOLS | LINUX_TOOLS))
def test_an_unsupported_platform_resolves_nothing(platform: str, name: str) -> None:
    with _on(platform), _every_listed_path_trusted():
        with pytest.raises(ValueError, match="not allow-listed"):
            trusted_executable(name)


def test_the_platform_is_read_from_the_interpreter_at_each_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The list a call gets is the one its caller's own platform check chose.

    Callers branch on ``sys.platform`` when they run, not at import, so a test
    that moves a caller to the other platform moves this with it.
    """
    assert subprocess_security._host_platform() == sys.platform
    with _every_listed_path_trusted():
        monkeypatch.setattr(sys, "platform", LINUX)
        assert trusted_executable("ip") == "/usr/sbin/ip"
        with pytest.raises(ValueError, match="not allow-listed"):
            trusted_executable("sysctl")
        monkeypatch.setattr(sys, "platform", MACOS)
        assert trusted_executable("sysctl") == "/usr/sbin/sysctl"
        with pytest.raises(ValueError, match="not allow-listed"):
            trusted_executable("ip")
