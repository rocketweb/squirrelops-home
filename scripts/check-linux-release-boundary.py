#!/usr/bin/env python3
"""Fail closed until the Linux release privilege boundary is reviewed."""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import re
import sys
from datetime import UTC, datetime
from pathlib import Path

REVIEWED_AT_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"
)
DIRECT_SENSOR_PRIVILEGES = (
    re.compile(r"^\s+network_mode:\s*[\"']?host[\"']?\s*$"),
    re.compile(r"^\s+(?:pid|ipc|uts):\s*[\"']?host[\"']?\s*$"),
    re.compile(r"^\s+privileged:\s*(?:true|[\"']true[\"'])\s*$"),
    re.compile(r"^\s+-\s*(?:NET_RAW|NET_ADMIN)\s*$"),
    re.compile(r"^\s+-\s*/var/run/docker\.sock(?::|$)"),
)
LINUX_RELEASE_MARKERS = (
    "build-linux-container:",
    "build-linux-deb.sh",
    ".deb",
    "container-oci",
    "install.sh",
    ".oci.tar",
    "ghcr.io/rocketweb/squirrelops-sensor",
    "oras cp",
)


class BoundaryError(ValueError):
    """The checked-in release boundary is absent, ambiguous, or unsafe."""


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        raise BoundaryError(f"required release file is unavailable: {path}") from exc


def _service_block(text: str, source: Path, service: str) -> list[str]:
    """Extract one Compose service block, including installer heredocs."""

    lines = text.splitlines()
    services_index = next(
        (index for index, line in enumerate(lines) if line == "services:"),
        None,
    )
    if services_index is None:
        raise BoundaryError(f"Compose services block is missing from {source}")

    service_index = next(
        (
            index
            for index in range(services_index + 1, len(lines))
            if lines[index] == f"  {service}:"
        ),
        None,
    )
    if service_index is None:
        raise BoundaryError(f"Compose {service} service is missing from {source}")

    block: list[str] = []
    for line in lines[service_index + 1 :]:
        if re.match(r"^  [A-Za-z0-9_.-]+:\s*$", line) or (
            line and not line[0].isspace()
        ):
            break
        block.append(line)
    return block


def _require_unprivileged_sensor(repo_root: Path) -> None:
    sources = (
        repo_root / "scripts" / "install.sh",
        repo_root / "sensor" / "docker-compose.yml",
    )
    for source in sources:
        text = _read_text(source)
        sensor_block = _service_block(text, source, "sensor")
        helper_block = _service_block(text, source, "network-helper")
        for line in sensor_block:
            if any(pattern.search(line) for pattern in DIRECT_SENSOR_PRIVILEGES):
                raise BoundaryError(
                    "Linux sensor still receives host-level network authority "
                    f"directly in {source}: {line.strip()}"
                )
        sensor_text = "\n".join(sensor_block)
        helper_text = "\n".join(helper_block)
        required_sensor_controls = {
            "fixed non-root identity": re.compile(
                r'^\s+user:\s*["\']?10001:10001["\']?\s*$',
                re.MULTILINE,
            ),
            "drop-all capabilities": re.compile(
                r"^\s+cap_drop:\s*$[\s\S]*?^\s+-\s+ALL\s*$",
                re.MULTILINE,
            ),
            "read-only root filesystem": re.compile(
                r"^\s+read_only:\s*true\s*$",
                re.MULTILINE,
            ),
            "no-new-privileges": re.compile(
                r"^\s+-\s+no-new-privileges:true\s*$",
                re.MULTILINE,
            ),
            "read-only helper socket": re.compile(
                r"^\s+-\s+helper_socket:/run/squirrelops:ro\s*$",
                re.MULTILINE,
            ),
        }
        for label, pattern in required_sensor_controls.items():
            if pattern.search(sensor_text) is None:
                raise BoundaryError(
                    f"Linux sensor is missing {label} in {source}"
                )

        required_helper_controls = {
            "host network namespace": re.compile(
                r"^\s+network_mode:\s*host\s*$",
                re.MULTILINE,
            ),
            "drop-all baseline": re.compile(
                r"^\s+cap_drop:\s*$[\s\S]*?^\s+-\s+ALL\s*$",
                re.MULTILINE,
            ),
            "NET_RAW": re.compile(r"^\s+-\s+NET_RAW\s*$", re.MULTILINE),
            "NET_ADMIN": re.compile(r"^\s+-\s+NET_ADMIN\s*$", re.MULTILINE),
            "read-only root filesystem": re.compile(
                r"^\s+read_only:\s*true\s*$",
                re.MULTILINE,
            ),
            "no-new-privileges": re.compile(
                r"^\s+-\s+no-new-privileges:true\s*$",
                re.MULTILINE,
            ),
            "constrained entry point": re.compile(
                r"^\s+-\s+squirrelops_home_sensor\.privileged\.linux_sidecar\s*$",
                re.MULTILINE,
            ),
        }
        for label, pattern in required_helper_controls.items():
            if pattern.search(helper_text) is None:
                raise BoundaryError(
                    f"Linux network helper is missing {label} in {source}"
                )
        if re.search(r"^\s+privileged:\s*true\s*$", helper_text, re.MULTILINE):
            raise BoundaryError(
                f"Linux network helper must not be privileged in {source}"
            )
        if "/var/run/docker.sock" in helper_text:
            raise BoundaryError(
                f"Linux network helper must not mount the Docker socket in {source}"
            )


def _require_no_linux_release(repo_root: Path) -> None:
    workflow = repo_root / ".github" / "workflows" / "release.yml"
    text = _read_text(workflow)
    present = [marker for marker in LINUX_RELEASE_MARKERS if marker in text]
    if present:
        raise BoundaryError(
            "macOS-only mode still contains Linux publication paths in "
            f"{workflow}: {', '.join(present)}"
        )


# Re-review every change to the root-run scripts, build inputs or systemd sandbox.
NATIVE_INPUTS = {
    "build.Dockerfile": "54bef839ab1e1b5479c5b47ffb60764d59ccc118c95aa080536a231e76a14966",
    "control.in": "f78e59df661270519401467608e420cc66494b9d012a2887165ce59d07df6f98",
    "package.sh": "b4e24ce8efdaa6fa918840c3a9ff2f26d951072d2c0bed36421cd8b2852d86d6",
    "postinst": "f506830b1a1c41b507010ec2d0d9f194dfcaf7b18873fedeb8782d337747e770",
    "postrm": "fd9a7708c1cc4b2b344331ebf2f89cdd3fb6aa17e7bc1c43d57e6918e7f62e9c",
    "preinst": "3a7b24b22650fbd463cba74e92540a2bfc0681dc4efd025bb44467221175cdf6",
    "prerm": "6ebde1bd2a25420048c1b125e840901e44a8d2d2089d73b34e1065dee6e8edff",
    "squirrelops": "fb705abd72c55ab91fa84c7ffd87ba8f6cfd66dfc03ac5f72ef3a6ee6587ea7b",
    "squirrelops-helper.service": "4d4eecf98d5330124e7aa40e1059b6bc30ad980ab05598d0259a6889bb1ddc2c",
    "squirrelops-sensor.service": "019f82978db6cc7aaa2dbd9f41a87153b99a2c36e2e7fa6b0856fa63b6ee6152",
    "tmpfiles.conf": "b27e7bcb3e1e47f6be3625e5708a2e64ee0c17e13d9de51cecab795982600120",
}


# Bind the native review to the helper sources as well as the Debian scripts.
NATIVE_HELPER_INPUTS = {
    "helper.py": "ab54c662131a8fe4851c02f14ccf570ea4d193c4ec1dba3bd833339c18a12d98",
    "linux_host.py": "fdf6343aa3e79fcb397a988b890851b02200b4ec836bd2e3254a3ca90e5d6607",
    "linux_sidecar.py": "902176cbe2b70f10811b799e2249ef55c6c19e9705e780928028fb3fb07348d8",
    "network_identity_probe.py": "065cb144825ef478d7a6596e6dca9fe064babf90290dca0f746ae8d18aa5f1e7"
}


# Root interpreter entry points need the same independent review as the helper.
# Use None to block publication while a new or changed input awaits review.
NATIVE_ROOT_INPUTS: dict[str, str | None] = {
    "__init__.py": "c0374d510c4ed16c151aa58b7c31987720cf0354244423334a2639b1bc004534",
    "alerts/__init__.py": "56fc63ce50eb08e513c59786226fce33381a41b4fc4562f109db8db7aa646a45",
    "alerts/types.py": "addf36e935c745a9ae1fe69f6ce1a6494b9776e4ab8af55538e30bb7d5980b8a",
    "api/__init__.py": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "api/deps.py": "fb59cf7a8eda0ea156a5c1c055df5e67ee3cb580084fb096ea72bf5c04ffeb70",
    "api/local_enrollment.py": "3130c84d136404c7d18ff2d562ee88237e6f3eea902438bf22bb9edd570415b6",
    "api/local_pairing.py": "ff7aa65020523d8d49caf3bc538a3a67442276333e012d0cb1b3914ca6ec6313",
    "api/pairing_authority.py": "c17d1f13f8cce25c04a264b80b9637e24f87fb317cef7f4e6029cc6c7495b122",
    "api/pairing_validation.py": "7e95499138e985c9d4673ffa736756953b9067bc1479d6ed8ec2e2273ec05fc2",
    "api/routes_pairing.py": "78542e152aa0c80b80f48eb373e79817b7066ac10a0a9f75096dd0c076cc8a2e",
    "api/ws.py": "ca341d3fe932b25ab2057d75b92a8c19fc9b464fe7c95b7cc11590a23bb79a6b",
    "cli.py": "6da2459d977d1b9d19c053d7632a29990e598aed68038f9191875d11a683f49b",
    "db/__init__.py": "bdf96d6d748b17bdc09a1defc42223776022af09b22b784f70a998343643b56c",
    "db/coordinator.py": "d1d3ab18b135312e8510f9fac988cce8b6718e5570997c0b77e000ef6658d22d",
    "decoys/__init__.py": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "decoys/corpora/__init__.py": "27b832b9ce63e929b14e7f718e3715c5657144c508b734f76d2ab8cdd28d1f9e",
    "decoys/honey_names.py": "805ba3de829991f13ba6e91be70b53f41428a46ba5c5c81a1e43630a939ce928",
    "decoys/name_listener.py": "cdc8cff2183a43234982f08daee93313ebcf5e88f7ebe3f1d169c22c2332288f",
    "decoys/profile.py": "1944db26213c323a801642545b5b7f1abee46ab278facc2bc98f61a7187936e7",
    "events/__init__.py": "aa89484530753a6587e9d9aea50887211a8a1084ae5dbe290fe4a8c82312d36d",
    "events/attribution.py": "b2cb87f7ec76d96a6bc8e52751b682225a3dbaa9a5592f20c4e3b63bb365ba6e",
    "events/bus.py": "1a9af2be716d9e070d9b1fd1e048db2c3ace56009f717dcffbb7655c7e32500f",
    "events/log.py": "57f8c88b829a95c810c115e801a44149e03f2146add6f3c6169602052e765f7d",
    "fingerprint/__init__.py": "da5ca93e6e14397ed4b9f388e54151256a44ece35ce108e0a9314667cd0f8ffd",
    "fingerprint/signals.py": "94c905711707a7ce8505d9edac48a6b7261989732fce582fb6ecd67aa94bf9c5",
    "host.py": "75cd01c94cd78952cc8dbc43e8a8587495d69d71d278aab6d4e578ccbf1bdc7e",
    "netvalidation.py": "0d9f1dd129a10253b8ddb4a90acb22d142e00f5588f321538ca34851634db973",
    "network/__init__.py": "607b91acf6438ddcd81c4d8f36b796a755ed8a921a90b3270fe046b100d967d3",
    "network/host_policy.py": "95e4256e85d8daeb1399d5d0020293709e31f78ffd948295272b68fa4e4b67b7",
    "network/identity.py": "6de73956d06d21d5676f2d97ab5b3aa08178e34c6929f37ddd2c2fe5a5baead9",
    "network/upnp_igd.py": "9b91f6b1330db0dc861d4f256c2872a271b85e64cd94a4175218d8d2f7d8437d",
    "phone/__init__.py": "27f7bcb8bd68dfb2ff9a78923efe16351b43d7f715e5533225c8a601334b6fcf",
    "phone/console.py": "7874c14033fa9f8dccb5941fefc81699ac7891216f8a7554b6b763574a7199a1",
    "privileged/__init__.py": "b32b31a16f1da99e63efb4c333f75da7fab87dea60b170aa197ba7a95ab4cf21",
    "privileged/xpc.py": "18a206a9e54e6ac0966a03a755fa968c05a2a90bfc34b6123daa5aa6b8ae2e15",
    "recovery.py": "21118e55115ff5c0efc82c1c3959cff0ffe7954a5e38ef8068e62e1f6719a2e3",
    "scanner/__init__.py": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "scanner/bonjour.py": "2b5316bed4fb7f30dc509394d96e49b28572647679a2e6128a6232fc01dd6d3c",
    "scanner/mdns_browser.py": "2ef9e24fe9ca5f30b85386d440d2ae56a1f23e30610748025bac658608788b1a",
    "scanner/port_scanner.py": "6bc4f1dab80e85e58bac628d873842426268cffaaf1525e959182e636df6a274",
    "scanner/service_names.py": "6c5ad7936269100c802b752a7be8da390d062374b8ec84975e5b1e788e7f09fc",
    "scanner/ssdp_scanner.py": "8d34f06584dd9ab6f107a1f10c849c21978e0470074423ed1fec7a39793b20ca",
    "secure_io.py": "059bc2b8a0d17f4263ddf339efbb5b70c788a83341c394bb38d22ab1ceccfb3b",
    "security/__init__.py": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "security/name_connect.py": "7be810d996222d149b2ff8b35f5c17e6f6cfc336979e426290bc125af2d212ac",
    "security/name_wire.py": "334bcb3da8acfafb0e22fd7b25eca257a425be6257c2bd2797826bb675b1357c",
    "security/network_identity.py": "deee857bf02bb5882d5024760d832cf4cc267cde02ace08072a109c13cc06052",
    "security/precise_send.py": "61a717812207e8ff89ddb1f5ff22798ea6e818113636b1adba1109f154528297",
    "security/probe_names.py": "67b68b5652ba39266da1f1db687e91edea69280806cd4e9227407384ce780214",
    "security/resolved_timing.py": "7569b9e9d4132e36d0179ca68d958e197b6aaa9862a6e05e53f62ffc58b1bb63",
    "setup_qr.py": "fc1194174f62f4e006a1bc10f9e8b8f2601416eda20f7c31e20d57d7d0be85ef",
    "subprocess_security.py": "a6e6796af800c27c95d188eace163ac2ae6fa4d7dbdc61dc8a55117d016395b9",
    "tls_client_auth.py": "f1aa1a0b4899f60addd6f3254190067268aa2b815ac402d678647025d84483ba",
}

NATIVE_BUILD_INPUTS: dict[str, str | None] = {
    "sensor/pyproject.toml": "b27c116e751bab8bcd9bf533a5d6ef43311d03aded1602a68dd686f11b7e10d9",
    "sensor/uv.lock": "d1be21da009808da657478fdc608487af77d7e3417963b5792fce02efe9876d2",
    "scripts/build-linux-deb.sh": "80d82ec1556067d0ae3b321228e8e539b5e71c6c370a2c8cbd3036290dfd536c",
}


def native_imports(root: Path) -> set[str]:
    """Follow static package imports, including lazy imports and package initializers."""
    package = root.name
    pending = [package + "." + name for name in (
        "cli", "phone.console", "recovery", "privileged.linux_sidecar",
    )]
    visited: set[str] = set()
    paths: set[str] = set()
    while pending:
        name = pending.pop()
        if name in visited or name.split(".", 1)[0] != package:
            continue
        visited.add(name)
        parent = name.rpartition(".")[0]
        if parent:
            pending.append(parent)
        base = root.joinpath(*name.split(".")[1:])
        path = base / "__init__.py"
        if not path.is_file():
            path = base.with_suffix(".py")
        if not path.is_file():
            continue  # imported attribute, not a module
        paths.add(path.relative_to(root).as_posix())
        context = name if path.name == "__init__.py" else parent
        for node in ast.walk(ast.parse(path.read_bytes())):
            if isinstance(node, ast.Import):
                pending.extend(item.name for item in node.names)
            elif isinstance(node, ast.ImportFrom):
                module = importlib.util.resolve_name("." * node.level + (node.module or ""), context)
                if module == package or module.startswith(package + "."):
                    pending.append(module)
                    pending.extend(module + "." + item.name for item in node.names if item.name != "*")
    return paths


def check_native_layout(repo_root: Path) -> None:
    helper = repo_root / "sensor/src/squirrelops_home_sensor/privileged"
    for name, digest in NATIVE_HELPER_INPUTS.items():
        file = helper / name
        if (helper.is_symlink() or file.is_symlink() or not file.is_file()
                or hashlib.sha256(file.read_bytes()).hexdigest() != digest):
            raise BoundaryError(f"Native helper boundary changed: {name}. Review the exact file.")

    packaging = repo_root / "sensor/packaging/linux"
    if (packaging.is_symlink() or not packaging.is_dir()
            or {file.name for file in packaging.iterdir()} != set(NATIVE_INPUTS)):
        raise BoundaryError("Native packaging boundary changed. Review the file inventory.")
    for name, digest in NATIVE_INPUTS.items():
        file = packaging / name
        if (file.is_symlink() or not file.is_file()
                or hashlib.sha256(file.read_bytes()).hexdigest() != digest):
            raise BoundaryError(f"Native packaging boundary changed: {name}. Review the exact file.")

    for name, digest in NATIVE_ROOT_INPUTS.items():
        file = helper.parent / name
        if (any(d.is_symlink() for d in file.parents if d.is_relative_to(repo_root))
                or file.is_symlink() or not file.is_file()
                or hashlib.sha256(file.read_bytes()).hexdigest() != digest):
            raise BoundaryError(f"Native root entry point requires independent review: {name}")

    for name, digest in NATIVE_BUILD_INPUTS.items():
        file = repo_root / name
        if (file.parent.is_symlink() or file.is_symlink() or not file.is_file()
                or hashlib.sha256(file.read_bytes()).hexdigest() != digest):
            raise BoundaryError(f"Native build input requires independent review: {name}")

    reviewed = set(NATIVE_ROOT_INPUTS) | {"privileged/" + f for f in NATIVE_HELPER_INPUTS}
    try:
        missing = native_imports(helper.parent) - reviewed
    except (OSError, ImportError, SyntaxError, ValueError) as exc:
        raise BoundaryError("Cannot verify the native root import set") from exc
    if missing:
        raise BoundaryError("Unreviewed root imports: " + ", ".join(sorted(missing)))

    workflow = _read_text(repo_root / ".github/workflows/release-sensor.yml")
    if any(marker in workflow for marker in (
        "packages: write", "oras ", "ghcr.io/", ".oci.tar", "push: true", "push-to-registry: true",
    )):
        raise BoundaryError("Native Linux approval does not authorize container publishing.")


def check_boundary(policy_path: Path, repo_root: Path, *, native: bool = False) -> None:
    try:
        policy = json.loads(_read_text(policy_path))
    except json.JSONDecodeError as exc:
        raise BoundaryError(f"release policy is not valid JSON: {policy_path}") from exc

    if policy.get("schema_version") != 3:
        raise BoundaryError("release policy schema must be the reviewed version 3")

    linux_release = policy.get("linux_release")
    if not isinstance(linux_release, dict) or set(linux_release) != {
        "mode",
        "reviewed_at",
    }:
        raise BoundaryError("linux_release must contain only mode and reviewed_at")

    mode = linux_release.get("mode")
    reviewed_at = linux_release.get("reviewed_at")
    if mode == "blocked":
        raise BoundaryError(
            "Linux release is blocked until the Linux privilege boundary receives "
            "independent review. NET_RAW/NET_ADMIN must remain isolated in the "
            "network helper and remote release controls must be verified."
        )
    if native and mode != "native-deb-reviewed":
        raise BoundaryError("Native packages require their own independent review.")
    if mode not in {
        "native-deb-reviewed",
        "constrained-sidecar-reviewed",
        "macos-only-reviewed",
    }:
        raise BoundaryError("Linux release mode is missing or unrecognized")
    if not isinstance(reviewed_at, str) or not REVIEWED_AT_RE.fullmatch(
        reviewed_at
    ):
        raise BoundaryError(
            "an independently reviewed UTC timestamp is required to unblock "
            "the Linux release boundary"
        )

    if mode == "native-deb-reviewed":
        if not native:
            raise BoundaryError("Native approval only applies to the native package workflow.")
        try:
            reviewed = datetime.fromisoformat(reviewed_at.replace("Z", "+00:00"))
        except ValueError as exc:
            raise BoundaryError("Invalid native review timestamp") from exc
        if reviewed > datetime.now(UTC):
            raise BoundaryError("Native review timestamp is in the future")
        check_native_layout(repo_root)
    elif mode == "constrained-sidecar-reviewed":
        _require_unprivileged_sensor(repo_root)
    else:
        _require_no_linux_release(repo_root)


def main() -> int:
    native = sys.argv[3:] == ["--native"]
    if len(sys.argv) != 3 and not native:
        print(
            "usage: check-linux-release-boundary.py POLICY_FILE REPOSITORY_ROOT [--native]",
            file=sys.stderr,
        )
        return 2

    try:
        check_boundary(Path(sys.argv[1]), Path(sys.argv[2]).resolve(), native=native)
    except BoundaryError as exc:
        print(f"Linux release boundary check failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
