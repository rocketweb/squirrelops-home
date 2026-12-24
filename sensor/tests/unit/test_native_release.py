"""Offline checks for the native Debian publication gate and archive verifier."""

import hashlib
import io
import json
import runpy
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[3]
boundary = runpy.run_path(str(ROOT / "scripts/check-linux-release-boundary.py"))
assets = runpy.run_path(str(ROOT / "scripts/prepare-native-release-assets.py"))
check = boundary["check_boundary"]
Error = boundary["BoundaryError"]
inspect_package = assets["inspect_package"]
WORKFLOW = ".github/workflows/release-sensor.yml"


def policy(tmp_path, mode="native-deb-reviewed", date="2026-01-01T00:00:00Z"):
    path = tmp_path / "policy.json"
    path.write_text(
        json.dumps(
            {
                "schema_version": 3,
                "linux_release": {"mode": mode, "reviewed_at": date},
            }
        )
    )
    return path


@pytest.fixture
def reviewed_layout(tmp_path, monkeypatch):
    """Model a separately reviewed release using synthetic files in tmp_path only."""
    packages = tmp_path / "sensor/packaging/linux"
    root = tmp_path / "sensor/src/squirrelops_home_sensor"
    for name, directory in (
        ("NATIVE_INPUTS", packages),
        ("NATIVE_HELPER_INPUTS", root / "privileged"),
        ("NATIVE_ROOT_INPUTS", root),
        ("NATIVE_BUILD_INPUTS", tmp_path),
    ):
        directory.mkdir(parents=True, exist_ok=True)
        for file in boundary[name]:
            content = f"# fixture for {file}\n".encode()
            (directory / file).parent.mkdir(parents=True, exist_ok=True)
            (directory / file).write_bytes(content)
            monkeypatch.setitem(boundary[name], file, hashlib.sha256(content).hexdigest())
    workflow = tmp_path / WORKFLOW
    workflow.parent.mkdir(parents=True)
    shutil.copyfile(ROOT / WORKFLOW, workflow)
    return tmp_path


def test_candidate_matches_reviewed_native_inputs():
    check(ROOT / ".github/release-policy.json", ROOT, native=True)


def test_unset_digest_blocks_native_release(tmp_path, reviewed_layout, monkeypatch):
    monkeypatch.setitem(boundary["NATIVE_ROOT_INPUTS"], "secure_io.py", None)
    with pytest.raises(Error, match="secure_io[.]py"):
        check(policy(tmp_path), reviewed_layout, native=True)


def test_native_requires_separate_approval(tmp_path, reviewed_layout):
    for mode in ("blocked", "macos-only-reviewed", "constrained-sidecar-reviewed"):
        with pytest.raises(Error):
            check(policy(tmp_path, mode), ROOT, native=True)
    for date in (None, "2025-02-30T00:00:00Z", "2999-01-01T00:00:00Z"):
        with pytest.raises(Error):
            check(policy(tmp_path, date=date), ROOT, native=True)
    with pytest.raises(Error):
        check(policy(tmp_path), ROOT)
    check(policy(tmp_path), reviewed_layout, native=True)


@pytest.mark.parametrize("file", sorted(
    boundary["NATIVE_INPUTS"] | boundary["NATIVE_HELPER_INPUTS"]
    | boundary["NATIVE_ROOT_INPUTS"] | boundary["NATIVE_BUILD_INPUTS"]
))
def test_review_does_not_approve_drift(reviewed_layout, file):
    tmp_path = reviewed_layout
    workflow = tmp_path / WORKFLOW
    workflow.write_text("packages: write\n")
    units = tmp_path / "sensor/packaging/linux"
    helper = tmp_path / "sensor/src/squirrelops_home_sensor/privileged"
    with pytest.raises(Error, match="container"):
        check(policy(tmp_path), tmp_path, native=True)
    shutil.copyfile(ROOT / WORKFLOW, workflow)
    check(policy(tmp_path), tmp_path, native=True)
    directory = helper if file in boundary["NATIVE_HELPER_INPUTS"] else units
    if file in boundary["NATIVE_ROOT_INPUTS"]:
        directory = helper.parent
    if file in boundary["NATIVE_BUILD_INPUTS"]:
        directory = tmp_path
    unit = directory / file
    unit.write_text(unit.read_text() + "\n[Service]\nUser=root\n")
    with pytest.raises(Error, match="boundary changed|requires independent review"):
        check(policy(tmp_path), tmp_path, native=True)


def test_root_phone_command_requires_review_even_for_identical_linked_files(reviewed_layout):
    assert {"phone/__init__.py", "phone/console.py"} <= boundary["NATIVE_ROOT_INPUTS"].keys()
    phone = reviewed_layout / "sensor/src/squirrelops_home_sensor/phone"
    moved = phone.rename(phone.with_name("external"))
    phone.symlink_to(moved, target_is_directory=True)
    with pytest.raises(Error, match="requires independent review"):
        check(policy(reviewed_layout), reviewed_layout, native=True)


def test_only_verified_builds_reach_protected_publisher():
    jobs = yaml.safe_load((ROOT / WORKFLOW).read_text())["jobs"]
    build = jobs["build-debs"]
    assert build["needs"] == "verify-release"
    assert build["strategy"]["matrix"]["arch"] == ["amd64", "arm64"]
    assert "environment" not in build
    args = [
        step["with"]["build-args"]
        for step in build["steps"]
        if "build-args" in step.get("with", {})
    ]
    assert len(args) == 1
    assert args[0].splitlines() == [
        "REVISION=1",
        "SOURCE_COMMIT=${{ needs.verify-release.outputs.commit_sha }}",
    ]
    publish = jobs["publish-release"]
    assert set(publish["needs"]) == {"build-debs", "verify-release"}
    assert publish["environment"] == "release"
    assert "packages" not in publish["permissions"]
    assert any("fetch-sources" in step.get("run", "") for step in build["steps"])
    assert all("fetch-sources" not in step.get("run", "") for step in publish["steps"])
    assert any(
        "release-assets/SENSOR-PYTHON-SOURCES.tar" in step.get("with", {}).get("subject-path", "")
        for step in publish["steps"]
    )


def test_incomplete_or_aliased_packages_do_not_stage(tmp_path):
    packages = tmp_path / "packages"
    packages.mkdir()
    sensor = ROOT / "sensor"
    version = assets["tomllib"].loads((sensor / "pyproject.toml").read_text())["project"]["version"]
    out = tmp_path / "out"
    args = (packages, out, "sensor-v" + version, "a" * 40, "example/project")
    (packages / f"squirrelops-sensor_{version}-1_amd64.deb").symlink_to(sensor / "LICENSE")
    with pytest.raises(ValueError, match="exactly"):
        assets["stage"](*args)
    (packages / f"squirrelops-sensor_{version}-1_arm64.deb").touch()
    with pytest.raises(ValueError, match="regular file"):
        assets["stage"](*args)
    (packages / "extra").touch()
    with pytest.raises(ValueError, match="exactly"):
        assets["stage"](*args)
    assert not out.exists()


def archive(files):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:xz") as tar:
        for name, data in files.items():
            item = tarfile.TarInfo(name)
            item.mode = 0o666 if name.endswith(".lock") else 0o755
            if isinstance(data, str):
                item.type = tarfile.SYMTYPE
                item.linkname = data
                data = b""
            item.size = len(data)
            tar.addfile(item, io.BytesIO(data))
    return stream.getvalue()


@pytest.mark.parametrize(
    "change,reason",
    [
        ("none", None),
        ("notice", "Source mismatch"),
        ("wheel-license", "Source mismatch"),
        ("wheel-notice", "Missing package files"),
        ("expression", "Wrong License-Expression"),
        ("declaration", "Wrong wheel license files"),
        ("dependency", "Wheel identity mismatch"),
        ("unidentified", "Missing distribution metadata"),
        ("other-sensor", "Wheel identity mismatch"),
        ("source", "Wrong project source notice"),
        ("arch", "architecture"),
        ("link", "runtime link"),
        ("path", "archive path"),
        ("migration", "Source mismatch"),
        ("corpus", "Source mismatch"),
        ("template", "Source mismatch"),
        ("module", "Source mismatch"),
        ("extra", "Unexpected first-party file"),
        ("hook", "Unexpected Python startup hook"),
        ("hook-package", "Unexpected Python startup hook"),
        ("depends", "Debian control mismatch"),
        ("missing-depends", "Debian control mismatch"),
        ("unit", "Source mismatch"),
        ("missing", "runtime link target"),
        ("writable", "Unsafe mode"),
        ("alias", "runtime alias"),
    ],
)
def test_archive_checks_actual_bytes(tmp_path, monkeypatch, change, reason):
    sensor = tmp_path / "sensor"
    source = sensor / "src/squirrelops_home_sensor/db"
    source.mkdir(parents=True)
    (source / "versions.py").write_bytes(b"DEPTH_VERSION = 29\n")
    packaging = assets["PACKAGING"]
    control = {
        name: (packaging / name).read_bytes() for name in ("preinst", "postinst", "prerm", "postrm")
    }
    control["control"] = (
        (packaging / "control.in")
        .read_bytes()
        .replace(b"@VERSION@", b"1.0.0-1")
        .replace(b"@ARCH@", b"amd64")
    )
    shutil.copyfile(ROOT / "sensor/pyproject.toml", sensor / "pyproject.toml")
    resources = {
        "corpus": "squirrelops_home_sensor/decoys/corpora/versions.json",
        "template": "clownpeanuts/services/http/nextjs_templates/released.json",
        "module": "clownpeanuts/__init__.py",
    }
    for key in resources.values():
        path = sensor / "src" / key
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"{}")
    (sensor / "LICENSE").write_bytes(b"license")
    (sensor / "NOTICE.txt").write_bytes(b"notice")
    doc = "usr/share/doc/squirrelops-sensor/"
    dist = assets["LIB"] + "squirrelops_home_sensor-1.0.0.dist-info/"
    commit = "a" * 40
    (sensor / "config").mkdir()
    (sensor / "config/home_defaults.yaml").write_bytes(b"{}")
    (sensor / "signatures").mkdir()
    (sensor / "signatures/device_signatures.json").write_bytes(b"{}")
    module = assets["LIB"] + "squirrelops_home_sensor/db/versions.py"
    runtime = "opt/squirrelops/python/bin/python3.12"
    payload = {
        "usr/bin/squirrelops": (packaging / "squirrelops").read_bytes(),
        "usr/lib/tmpfiles.d/squirrelops.conf": (packaging / "tmpfiles.conf").read_bytes(),
        doc + "copyright": b"license",
        doc + "NOTICE.txt": b"notice",
        doc + "SOURCE.txt": (
            f"Project source (MPL-2.0): https://github.com/rocketweb/squirrelops-home/tree/{commit}\n"
            "For unpublished builds, obtain this revision from the builder.\n"
        ).encode(),
        dist + "licenses/LICENSE": b"license",
        dist + "licenses/NOTICE.txt": b"notice",
        **{f"lib/systemd/system/{p.name}": p.read_bytes() for p in packaging.glob("*.service")},
        "opt/squirrelops/python/bin/python3": "python3.12",
        "opt/squirrelops/python/lib/python3.12/config/home_defaults.yaml": b"{}",
        "opt/squirrelops/signatures/device_signatures.json": b"{}",
        module: (source / "versions.py").read_bytes(),
        runtime: b"\x7fELF\x02\x01" + bytes(12) + b"\x3e\x00",
        dist + "METADATA": (
            b"Name: squirrelops-home-sensor\nVersion: 1.0.0\nLicense-Expression: MPL-2.0\n"
            b"License-File: LICENSE\nLicense-File: NOTICE.txt\n"
        ),
    }
    dependency = assets["LIB"] + "example_dep-1.2.dist-info/"
    payload[dependency + "METADATA"] = b"Name: Example-Dep\nVersion: 1.2\n"
    payload[dependency + "RECORD"] = b"files"
    payload.update({assets["LIB"] + key: b"{}" for key in resources.values()})
    if change in resources:
        payload[assets["LIB"] + resources[change]] = b"changed"
    elif change == "dependency":
        payload[dependency + "METADATA"] = b"Name: unexpected\nVersion: 1.2\n"
    elif change == "other-sensor":
        payload[assets["LIB"] + "squirrelops_home_sensor-9.dist-info/METADATA"] = (
            b"Name: squirrelops-home-sensor\nVersion: 9\n"
        )
    elif change == "unidentified":
        del payload[dependency + "METADATA"]
    elif change == "notice":
        payload[doc + "NOTICE.txt"] = b"stale"
    elif change == "wheel-license":
        payload[dist + "licenses/LICENSE"] = b"stale"
    elif change == "wheel-notice":
        del payload[dist + "licenses/NOTICE.txt"]
    elif change == "expression":
        payload[dist + "METADATA"] = payload[dist + "METADATA"].replace(b"MPL-2.0", b"MIT")
    elif change == "declaration":
        payload[dist + "METADATA"] = payload[dist + "METADATA"].replace(b"NOTICE.txt", b"OTHER")
    elif change == "source":
        commit = "b" * 40
    elif change == "hook-package":
        payload[assets["LIB"] + "sitecustomize/__init__.py"] = b""
    elif change == "hook":
        payload[assets["LIB"] + "extra.pth"] = b""
    elif change == "extra":
        payload[assets["LIB"] + "clownpeanuts/extra.json"] = b"{}"
    elif change == "depends":
        control["control"] = control["control"].replace(b"iptables, ", b"")
    elif change == "missing-depends":
        control["control"] = b"".join(
            line for line in control["control"].splitlines(True) if not line.startswith(b"Depends:")
        )
    elif change == "arch":
        payload[runtime] = payload[runtime][:-2] + b"\xb7\x00"
    elif change == "link":
        payload[runtime + "-alias"] = "/etc/hosts"
    elif change == "path":
        payload["opt/squirrelops/../outside"] = b""
    elif change == "migration":
        payload[module] = b"DEPTH_VERSION = 9002\n"
    elif change == "unit":
        payload["lib/systemd/system/squirrelops-sensor.service"] += b"User=root\n"
    elif change == "writable":
        payload["opt/squirrelops/python/.lock"] = b""
    elif change == "alias":
        del payload["opt/squirrelops/python/bin/python3"]
    elif change == "missing":
        del payload[runtime]
    parts = {
        "debian-binary": b"2.0\n",
        "control.tar.xz": archive(control),
        "data.tar.xz": archive(payload),
    }
    env = inspect_package.__globals__
    monkeypatch.setitem(env, "SENSOR", sensor)
    monkeypatch.setitem(env, "member", lambda _, name: parts[name])
    monkeypatch.setattr(assets["subprocess"], "check_output", lambda *a, **k: "\n".join(parts))
    if reason:
        with pytest.raises(ValueError, match=reason):
            inspect_package(tmp_path / "pkg", "amd64", "1.0.0", commit)
    else:
        inventory = inspect_package(tmp_path / "pkg", "amd64", "1.0.0", commit)
        assert inventory == {"example-dep": "1.2"}


def test_native_source_cache_is_verified_offline(tmp_path, monkeypatch):
    write = assets["write_sources"]
    data = b"source archive"
    digest = hashlib.sha256(data).hexdigest()
    entry = {
        "path": "python-sources/example.tar.gz",
        "url": "https://example.invalid/example.tar.gz",
        "sha256": digest,
        "size": len(data),
    }
    monkeypatch.setitem(write.__globals__, "locked_sources", lambda packages: [entry])
    with pytest.raises(ValueError, match="Missing offline source"):
        write(tmp_path / "absent.tar", {}, tmp_path)
    file = tmp_path / digest
    file.write_bytes(b"x" * len(data))
    with pytest.raises(ValueError, match="checksum mismatch"):
        write(tmp_path / "bad.tar", {}, tmp_path)
    file.write_bytes(data)
    write(tmp_path / "good.tar", {}, tmp_path)
    with tarfile.open(tmp_path / "good.tar") as archive:
        assert json.load(archive.extractfile("inventory.json")) == [entry]
        assert archive.extractfile(entry["path"]).read() == data


def test_native_requires_locked_scapy_and_bootstrap_sources():
    with pytest.raises(ValueError, match="Incomplete native"):
        assets["locked_sources"]({"zeroconf": "1"})
    with pytest.raises(ValueError, match="Missing locked Python source"):
        assets["locked_sources"]({"zeroconf": "1", "pip": "unknown", "scapy": "unknown"})


@pytest.mark.parametrize("op", ["remove", "upgrade", "deconfigure"])
@pytest.mark.parametrize(
    "running,enabled", [(True, True), (True, False), (False, True), (False, False)]
)
def test_abort_restores_service_intent(tmp_path, op, running, enabled):
    packaging = ROOT / "sensor/packaging/linux"
    for name in ("preinst", "prerm", "postinst"):
        script = (packaging / name).read_text()
        # Run the real abort path with private intent markers and a fake service manager.
        assert "/run/squirrelops-package" in script
        script = script.replace("/run/squirrelops-helper/network-helper-state.json", "./journal")
        script = script.replace("/opt/squirrelops/docker-compose.yml", "./compose")
        (tmp_path / name).write_text(script.replace("/run/squirrelops-package", "./state"))
    (tmp_path / "systemctl").write_text("""#!/bin/sh
case "$1" in
    is-active) test -e running ;;
    is-enabled) if [ -e enabled ]; then echo enabled; else echo disabled; exit 1; fi ;;
    stop) rm -f running ;;
    show)
        if [ "$*" = 'show --property=ExecStopPost --value squirrelops-helper.service' ]; then
            status=1
            if [ -e cleaned ]; then status=0; fi
            if [ -e empty ]; then exit 0; fi
            if [ -e multiple ]; then echo "{ argv[]=unexpected ; code=exited ; status=1 }"; fi
            echo "{ argv[]=/opt/squirrelops/python/bin/python3 -IB -m squirrelops_home_sensor.privileged.linux_sidecar --cleanup ; pid=10 ; code=exited ; status=$status }"
            exit 0
        fi
        test "$*" = 'show --property=Result --value squirrelops-helper.service' || exit 2
        if [ -e unknown ]; then exit 1; fi
        if [ -e failed ]; then echo exit-code; else echo success; fi ;;
    start) touch running ;;
    enable) touch enabled ;;
    disable) rm -f enabled ;;
    daemon-reload) : ;;
    *) exit 2 ;;
esac
""")
    (tmp_path / "systemctl").chmod(0o755)
    if running:
        (tmp_path / "running").touch()
    if enabled:
        (tmp_path / "enabled").touch()

    def invoke(name, action):
        subprocess.run(
            ["/bin/sh", name, action],
            cwd=tmp_path,
            check=True,
            env={"PATH": f"{tmp_path}:/usr/bin:/bin"},
        )

    if running and enabled:
        for marker in ("failed", "unknown", "journal"):
            (tmp_path / marker).touch()
            with pytest.raises(subprocess.CalledProcessError):
                invoke("prerm", op)
            assert (tmp_path / "enabled").exists()
            assert (tmp_path / "state/running").exists()
            if op == "upgrade":
                with pytest.raises(subprocess.CalledProcessError):
                    invoke("prerm", "failed-upgrade")
                if marker == "journal":
                    with pytest.raises(subprocess.CalledProcessError):
                        invoke("preinst", "upgrade")
            (tmp_path / marker).unlink()
        # An earlier startup failure must not override a proven cleanup.
        (tmp_path / "failed").touch()
        (tmp_path / "cleaned").touch()
        for marker in ("empty", "multiple", "journal"):
            (tmp_path / marker).touch()
            with pytest.raises(subprocess.CalledProcessError):
                invoke("prerm", op)
            (tmp_path / marker).unlink()
    invoke("prerm", op)
    assert not (tmp_path / "running").exists()
    if op == "remove":
        assert not (tmp_path / "enabled").exists()
    invoke("postinst", "abort-" + op)
    assert (tmp_path / "running").exists() == running
    assert (tmp_path / "enabled").exists() == enabled
    assert not (tmp_path / "state").exists()


@pytest.mark.parametrize(
    "target,retained", [("2.3.0-1~test27", False), ("2.4.0-1", True), ("2.5.0-1", True)]
)
def test_postrm_keeps_intent_only_for_aware_versions(tmp_path, target, retained):
    script = (ROOT / "sensor/packaging/linux/postrm").read_text()
    assert "state=/run/squirrelops-package" in script
    script = script.replace("state=/run/squirrelops-package", "state=./state")
    # Stand in for dpkg on platforms where it is unavailable.
    (tmp_path / "dpkg").write_text("""#!/bin/sh
test "$1" = --compare-versions && test "$3" = lt && test "$4" = '2.4.0-1~test0' || exit 2
case "$2" in 2.3.*) exit 0 ;; *) exit 1 ;; esac
""")
    (tmp_path / "dpkg").chmod(0o755)
    state = tmp_path / "state"
    state.mkdir()
    (state / "enabled").touch()
    subprocess.run(
        ["/bin/sh", "-s", "upgrade", target],
        input=script,
        text=True,
        cwd=tmp_path,
        env={"PATH": f"{tmp_path}:/usr/bin:/bin"},
        check=True,
    )
    assert state.exists() == retained


@pytest.mark.parametrize("previous", ["", "2.4.0-1"])
def test_configure_after_reboot_recovers_only_first_install(tmp_path, previous):
    script = (ROOT / "sensor/packaging/linux/postinst").read_text()
    script = script.split("if ! getent passwd")[0] + "restore_service configure\n"
    script = script.replace("/run/squirrelops-package", "./state")
    (tmp_path / "systemctl").write_text("""#!/bin/sh
case "$1" in
    is-enabled) echo disabled; exit 1 ;;
    daemon-reload) : ;;
    enable|start) touch "$1" ;;
    *) exit 2 ;;
esac
""")
    (tmp_path / "systemctl").chmod(0o755)
    subprocess.run(
        ["/bin/sh", "-s", "configure", previous], input=script, text=True,
        cwd=tmp_path, env={"PATH": f"{tmp_path}:/usr/bin:/bin"}, check=True,
    )
    assert (tmp_path / "enable").exists() == (previous == "")
    assert (tmp_path / "start").exists() == (previous == "")
    assert not (tmp_path / "state").exists()


def test_unreviewed_root_import_is_rejected(reviewed_layout, monkeypatch):
    root = reviewed_layout / "sensor/src/squirrelops_home_sensor"
    source = root / "cli.py"
    source.write_text("from . import new_dependency\n")
    (root / "new_dependency.py").write_text("# fixture\n")
    monkeypatch.setitem(boundary["NATIVE_ROOT_INPUTS"], "cli.py", hashlib.sha256(source.read_bytes()).hexdigest())
    with pytest.raises(Error, match="Unreviewed root imports"):
        boundary["check_native_layout"](reviewed_layout)


def test_complete_native_root_inventory():
    reviewed = set(boundary["NATIVE_ROOT_INPUTS"]) | {
        "privileged/" + f for f in boundary["NATIVE_HELPER_INPUTS"]
    }
    imports = boundary["native_imports"](ROOT / "sensor/src/squirrelops_home_sensor")
    assert {"subprocess_security.py", "network/host_policy.py", "privileged/__init__.py"} <= imports
    assert imports <= reviewed


def test_native_guide_precedes_install_with_backup_and_supports_both_clients():
    import tomllib

    version = tomllib.loads((ROOT / "sensor/pyproject.toml").read_text())["project"]["version"]
    commit = "a" * 40
    guide = assets["render_guide"]("example/sensor", "sensor-v" + version, commit, version)
    assert guide.index("SQLite backup") < guide.index("sudo apt install")
    assert guide.index("gh attestation verify") < guide.index("sudo apt install")
    assert "sudo squirrelops setup-key --qr" in guide
    assert "manually" in guide and "On Mac" in guide
    assert "Local management works without notifications" in guide
    assert f"squirrelops-sensor_{version}-1_$arch.deb" in guide
    assert f"/blob/{commit}/docs/USER_GUIDE.md" in guide
    local = (ROOT / "docs/LINUX_INSTALLER_TESTING.md").read_text()
    assert f"squirrelops-sensor_{version}-1~test1_" in local
