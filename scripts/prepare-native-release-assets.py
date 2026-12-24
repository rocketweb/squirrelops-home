#!/usr/bin/env python3
"""Stage native Sensor assets locally. Publication is separately gated."""

import argparse
import hashlib
import io
import json
import posixpath
import re
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from email.parser import BytesParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SENSOR = ROOT / "sensor"
PACKAGING = SENSOR / "packaging/linux"
ARCHES = {"amd64": 62, "arm64": 183}
LIB = "opt/squirrelops/python/lib/python3.12/site-packages/"
NAME = "squirrelops-sensor"
GUIDE = "SENSOR-RELEASE-VERIFICATION.md"
SOURCES = "SENSOR-PYTHON-SOURCES.tar"
third_party = runpy.run_path(str(ROOT / "scripts/prepare-third-party.py"))


def require(ok: bool, message: str) -> None:
    if not ok:
        raise ValueError(message)


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def member(deb: Path, name: str) -> bytes:
    return subprocess.check_output(["ar", "p", str(deb), name])


def wheel_identity(archive: tarfile.TarFile, item: tarfile.TarInfo, folder: str) -> tuple[str, str]:
    require(item.isfile() and item.size <= 4 * 1024**2, "Invalid wheel metadata")
    fields = BytesParser().parsebytes(archive.extractfile(item).read(), headersonly=True)
    require(
        all(len(fields.get_all(k, [])) == 1 for k in ("Name", "Version")),
        "Invalid distribution identity",
    )
    package = re.sub(r"[-_.]+", "-", fields["Name"]).lower()
    release = fields["Version"]
    require(
        re.fullmatch(r"[a-z0-9-]+", package)
        and package != "squirrelops-home-sensor"
        and folder == f"{package.replace('-', '_')}-{release}.dist-info",
        "Wheel identity mismatch",
    )
    return package, release


def inspect_package(deb: Path, arch: str, version: str, commit: str) -> dict[str, str]:
    """Check a package without installing, extracting or executing its contents."""
    members = subprocess.check_output(["ar", "t", str(deb)], text=True).splitlines()
    require(members == ["debian-binary", "control.tar.xz", "data.tar.xz"], "Unexpected deb layout")
    require(member(deb, "debian-binary") == b"2.0\n", "Bad Debian archive version")
    scripts = {name: PACKAGING / name for name in ("preinst", "postinst", "prerm", "postrm")}
    dist = LIB + f"squirrelops_home_sensor-{version}.dist-info/"
    doc = f"usr/share/doc/{NAME}/"
    payload = {
        "opt/squirrelops/python/lib/python3.12/config/home_defaults.yaml": SENSOR
        / "config/home_defaults.yaml",
        "opt/squirrelops/signatures/device_signatures.json": SENSOR
        / "signatures/device_signatures.json",
        "usr/bin/squirrelops": PACKAGING / "squirrelops",
        "usr/lib/tmpfiles.d/squirrelops.conf": PACKAGING / "tmpfiles.conf",
        doc + "copyright": SENSOR / "LICENSE",
        doc + "NOTICE.txt": SENSOR / "NOTICE.txt",
        dist + "licenses/LICENSE": SENSOR / "LICENSE",
        dist + "licenses/NOTICE.txt": SENSOR / "NOTICE.txt",
        **{f"lib/systemd/system/{unit.name}": unit for unit in PACKAGING.glob("*.service")},
    }
    source = SENSOR / "src"
    roots = tomllib.loads((SENSOR / "pyproject.toml").read_text())["tool"]["hatch"]["build"][
        "targets"
    ]["wheel"]["packages"]
    require(
        set(roots) == {"src/squirrelops_home_sensor", "src/clownpeanuts"},
        "Review the first-party wheel layout",
    )
    prefixes = tuple(LIB + Path(root).name + "/" for root in roots)
    for root in roots:
        for path in (SENSOR / root).rglob("*"):
            if "__pycache__" in path.parts:
                continue
            require(not path.is_symlink(), f"Unexpected source symlink {path.name}")
            if path.is_file():
                payload[LIB + path.relative_to(source).as_posix()] = path
    control = (
        (PACKAGING / "control.in")
        .read_bytes()
        .replace(b"@VERSION@", (version + "-1").encode())
        .replace(b"@ARCH@", arch.encode())
    )
    executable = "opt/squirrelops/python/bin/python3.12"
    metadata = dist + "METADATA"
    distributions = {}
    distribution_dirs = set()
    for section, required, extra in (
        ("control", scripts, {"control"}),
        ("data", payload, {executable, metadata, doc + "SOURCE.txt"}),
    ):
        seen = set()
        directories = {
            ".",
            *(str(parent) for path in required.keys() | extra for parent in Path(path).parents),
        }
        links = {}
        regular = set()
        blob = member(deb, f"{section}.tar.xz")
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:xz") as archive:
            for item in archive:
                name = item.name.removeprefix("./")
                require(
                    name == str(Path(name))
                    and not name.startswith("/")
                    and ".." not in name.split("/"),
                    "Invalid archive path",
                )
                require(
                    (name not in required and name not in extra) or item.isfile(),
                    f"Expected regular file {name}",
                )
                require(name not in seen, f"Duplicate archive entry {name}")
                seen.add(name)
                require(item.uid == item.gid == 0, f"Unexpected owner for {name}")
                require(item.issym() or not item.mode & 0o6022, f"Unsafe mode for {name}")
                if item.isdir():
                    require(
                        name in directories or name.startswith("opt/squirrelops/python/"),
                        f"Unexpected directory {name}",
                    )
                    continue
                if item.issym():
                    target = posixpath.normpath(
                        posixpath.join(posixpath.dirname(name), item.linkname)
                    )
                    require(
                        name.startswith("opt/squirrelops/python/")
                        and target.startswith("opt/squirrelops/python/"),
                        f"Invalid runtime link {name}",
                    )
                    links[name] = target
                else:
                    require(item.isfile(), f"Invalid type for {name}")
                    regular.add(name)
                if name not in required and name not in extra:
                    require(
                        section == "data" and name.startswith("opt/squirrelops/python/"),
                        f"Unexpected system file {name}",
                    )
                    require(
                        not name.endswith(".pth")
                        and not any(
                            part.split(".")[0] in ("sitecustomize", "usercustomize")
                            for part in Path(name).parts
                        ),
                        f"Unexpected Python startup hook {name}",
                    )
                    require(not name.startswith(prefixes), f"Unexpected first-party file {name}")
                    if name.startswith(LIB) and not name.startswith(dist):
                        folder, _, leaf = name.removeprefix(LIB).partition("/")
                        if folder.endswith(".dist-info"):
                            distribution_dirs.add(folder)
                            if leaf == "METADATA":
                                package, release = wheel_identity(archive, item, folder)
                                require(
                                    package not in distributions, "Duplicate Python distribution"
                                )
                                distributions[package] = release
                    continue
                stream = archive.extractfile(item)
                if name == executable:
                    elf = stream.read(20)
                    require(
                        elf[:6] == b"\x7fELF\x02\x01"
                        and int.from_bytes(elf[18:20], "little") == ARCHES[arch],
                        "Runtime architecture mismatch",
                    )
                    require(bool(item.mode & 0o111), "Python is not executable")
                elif name == doc + "SOURCE.txt":
                    expected_source = (
                        f"Project source (MPL-2.0): https://github.com/rocketweb/squirrelops-home/tree/{commit}\n"
                        "For unpublished builds, obtain this revision from the builder.\n"
                    )
                    require(
                        stream.read() == expected_source.encode(), "Wrong project source notice"
                    )
                elif name in required:
                    require(
                        stream.read() == required[name].read_bytes(), f"Source mismatch for {name}"
                    )
                    if section == "control" or name == "usr/bin/squirrelops":
                        require(item.mode == 0o755, f"Wrong executable mode for {name}")
                else:
                    data = stream.read()
                    if name == "control":
                        require(data == control, "Debian control mismatch")
                    fields = BytesParser().parsebytes(data, headersonly=True)
                    expected = (
                        {"Package": NAME, "Version": version + "-1", "Architecture": arch}
                        if name == "control"
                        else {
                            "Name": "squirrelops-home-sensor",
                            "Version": version,
                            "License-Expression": "MPL-2.0",
                        }
                    )
                    if name == metadata:
                        require(
                            sorted(fields.get_all("License-File", [])) == ["LICENSE", "NOTICE.txt"],
                            "Wrong wheel license files",
                        )
                    for field, value in expected.items():
                        require(fields.get_all(field) == [value], f"Wrong {field} in {name}")
        for name in seen:
            require(
                all(str(parent) not in links for parent in Path(name).parents),
                f"Archive entry under symlink {name}",
            )
        for name, target in links.items():
            visited = {name}
            while target in links and target not in visited:
                visited.add(target)
                target = links[target]
            require(target in regular, f"Invalid runtime link target {name}")
        if section == "data":
            # Both systemd services enter through this interpreter alias.
            require(
                links.get("opt/squirrelops/python/bin/python3") == executable,
                "Missing Python runtime alias",
            )
        missing = (set(required) | extra) - regular
        require(not missing, f"Missing package files {sorted(missing)[:3]}")
    require(len(distribution_dirs) == len(distributions), "Missing distribution metadata")
    return distributions


def locked_sources(distributions: dict[str, str]) -> list[dict]:
    require(
        {"pip", "scapy", "zeroconf"} <= distributions.keys(), "Incomplete native Python inventory"
    )
    records = [{"name": k, "version": v} for k, v in sorted(distributions.items())]
    lock = json.loads((ROOT / "third-party/sources.lock.json").read_text())
    sources = third_party["python_sources"](records, lock)
    require(len(set(s["path"] for s in sources)) == len(sources), "Duplicate source archive path")
    return sources


def write_sources(target: Path, distributions: dict[str, str], cache: Path) -> None:
    """The publisher only reads regular files from the unprivileged build, verified against the locks."""
    sources = locked_sources(distributions)
    with tarfile.open(target, "x") as archive:
        for item in sources:
            file = third_party["fetch"](item, cache, offline=True)
            third_party["archive_file"](archive, file, item["path"])
        third_party["archive_bytes"](
            archive, json.dumps(sources, indent=2).encode(), "inventory.json"
        )
        for file in (
            "sensor/uv.lock",
            "third-party/sources.lock.json",
            "sensor/packaging/linux/build.Dockerfile",
        ):
            third_party["archive_file"](archive, ROOT / file, file)


def render_guide(repository: str, tag: str, commit: str, version: str) -> str:
    return f"""# SquirrelOps Home Sensor {version}

These packages install the sensor and its network helper on a Debian-based
system with systemd. Choose a dedicated, always-on computer on your trusted
LAN. Pair a Mac or use the 2.5 iPhone test build on the same network.
Studio Build Mac requires a Mac.

Before upgrading, back up your configuration, identity, encrypted vault and
passphrase together with a consistent SQLite backup. Version 2.5 removes
the old manually configured APNs credentials and cancels queued deliveries
for that method. See the [upgrade and recovery guide](https://github.com/{repository}/blob/{commit}/docs/LINUX_INSTALLER_TESTING.md#before-testing-a-25-upgrade).

[Source code for this release](https://github.com/{repository}/tree/{commit}) · [MPL 2.0](https://github.com/{repository}/blob/{commit}/LICENSE)

`{SOURCES}` contains the source distributions for the bundled Python
packages on both architectures. Its inventory records each version, source
URL and SHA-256 digest. Verify the archive against the attested SHA256SUMS
before opening it.

Download the package for your architecture and SHA256SUMS from the same
immutable release. Verify both with GitHub CLI before installing.

~~~sh
set -eu
arch=$(dpkg --print-architecture)
package="squirrelops-sensor_{version}-1_$arch.deb"
gh release verify {tag} --repo {repository}
for file in SHA256SUMS "$package"; do
  gh attestation verify "$file" --repo {repository} \\
    --signer-workflow {repository}/.github/workflows/release-sensor.yml \\
    --signer-digest {commit} --source-digest {commit} --source-ref refs/heads/main
done
grep -F "  $package" SHA256SUMS | sha256sum --check
sudo apt install "./$package"
squirrelops status
squirrelops doctor
~~~

Existing pairings survive an upgrade. For a new pairing, confirm the host
address in `squirrelops status`. Keep the one-time key and QR code private.

- On iPhone, choose **Connect to a sensor** and **Scan a pairing QR code**.
  Run `sudo squirrelops setup-key --qr` on the Linux host. If the terminal is
  on this iPhone, use `sudo squirrelops setup-key` instead and enter the
  address, port and key manually.
- On Mac, choose **Connect to Another Sensor** or **Add Sensor** and enter
  the key from `sudo squirrelops setup-key`.

[Phone alerts](https://github.com/{repository}/blob/{commit}/docs/USER_GUIDE.md#pair-an-iphone-with-a-linux-sensor)
require separate approval. Local management works without notifications.

The installer leaves power settings alone. A sleeping host cannot monitor
the network. Do not install alongside a Compose sensor in the same prefix.
See the [installation and recovery guide](https://github.com/{repository}/blob/{commit}/docs/LINUX_INSTALLER_TESTING.md).
"""


def stage(
    packages: Path,
    output: Path,
    tag: str,
    commit: str,
    repository: str,
    source_cache: Path = ROOT / "build/third-party-cache",
) -> None:
    version = tomllib.loads((SENSOR / "pyproject.toml").read_text())["project"]["version"]
    require(bool(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version)), "Invalid version")
    require(tag == "sensor-v" + version, "Sensor tag mismatch")
    require(bool(re.fullmatch("[0-9a-f]{40}", commit)), "Invalid commit")
    require(bool(re.fullmatch(r"[\w.-]+/[\w.-]+", repository, re.ASCII)), "Invalid repository")
    license_text = (ROOT / "LICENSE").read_bytes()
    require(
        license_text.startswith(b"Mozilla Public License Version 2.0")
        and license_text == (SENSOR / "LICENSE").read_bytes(),
        "Sensor and project licenses must match MPL-2.0",
    )
    files = {arch: f"{NAME}_{version}-1_{arch}.deb" for arch in ARCHES}
    require(
        {p.name for p in packages.iterdir()} == set(files.values()),
        "Expected exactly both native packages",
    )
    require(not output.exists() and not output.is_symlink(), "Output must be a new directory")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as scratch:
        dest = Path(scratch) / "assets"
        dest.mkdir()
        inventory = {}
        distributions = None
        for arch, filename in files.items():
            src = packages / filename
            require(src.is_file() and not src.is_symlink(), "Package must be a regular file")
            target = dest / filename
            shutil.copyfile(src, target)
            observed = inspect_package(target, arch, version, commit)
            require(
                distributions is None or distributions == observed,
                "Python inventories differ by architecture",
            )
            distributions = observed
            inventory[arch] = {
                "filename": filename,
                "sha256": digest(target),
                "bytes": target.stat().st_size,
            }
        write_sources(dest / SOURCES, distributions, source_cache)
        protocol = re.search(
            r"^SENSOR_API_PROTOCOL_VERSION = ([0-9]+)$",
            (SENSOR / "src/squirrelops_home_sensor/compatibility.py").read_text(),
            re.M,
        )
        require(protocol is not None, "Missing sensor API protocol")
        metadata = {
            "schema_version": 2,
            "release": {
                "repository": repository,
                "tag": tag,
                "commit": commit,
                "sensor_version": version,
                "license": "MPL-2.0",
                "source": f"https://github.com/{repository}/tree/{commit}",
                "sensor_api_protocol": int(protocol[1]),
            },
            "debian": {"revision": 1, "packages": inventory},
            "python_sources": {
                "filename": SOURCES,
                "sha256": digest(dest / SOURCES),
                "count": len(distributions),
            },
        }
        (dest / "sensor-release-metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")
        (dest / GUIDE).write_text(render_guide(repository, tag, commit, version))
        manifest = "".join(f"{digest(p)}  {p.name}\n" for p in sorted(dest.iterdir()))
        (dest / "SHA256SUMS").write_text(manifest)
        dest.rename(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    if sys.argv[1:2] == ["fetch-sources"]:
        parser.add_argument("--package", type=Path, required=True)
        parser.add_argument("--source-cache", type=Path, required=True)
        parser.add_argument("--commit", required=True)
        args = parser.parse_args(sys.argv[2:])
        version = tomllib.loads((SENSOR / "pyproject.toml").read_text())["project"]["version"]
        packages = inspect_package(args.package, "amd64", version, args.commit)
        for source in locked_sources(packages):
            third_party["fetch"](source, args.source_cache)
        print(f"Verified {len(packages)} native Python sources")
        sys.exit(0)
    parser.add_argument("--source-cache", type=Path, default=ROOT / "build/third-party-cache")
    for field in ("packages", "output"):
        parser.add_argument("--" + field, type=Path, required=True)
    for field in ("tag", "commit", "repository"):
        parser.add_argument("--" + field, required=True)
    try:
        stage(**vars(parser.parse_args()))
    except (ValueError, OSError, tarfile.TarError, subprocess.CalledProcessError) as error:
        parser.error(str(error))
