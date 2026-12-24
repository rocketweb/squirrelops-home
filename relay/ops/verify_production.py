"""Make an expiring production proof or verify it without a database cutover."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess


def mark(path):
    import httpx
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import serialization
    from squirrelops_home_sensor.phone.enrollment import Invitation, RELAY_HOSTS

    host = RELAY_HOSTS["production"]
    if host != "push.squirrelops.io":
        raise ValueError("Unexpected relay")
    key = ec.generate_private_key(ec.SECP256R1())
    public = key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
    )
    # Reserve the proof file before the request. Never persist the key.
    with path.open("x") as output, httpx.Client(
        base_url="https://" + host, trust_env=False, timeout=12, follow_redirects=False
    ) as client:
        request = Invitation(key, public, client, host)
        if request.request("GET", "/v1/sender/routes/" + os.urandom(16).hex()) != {"active": False}:
            raise ValueError("Unexpected status response")
        output.write(hashlib.sha256(public.hex().encode()).hexdigest())
    print("Signed status check accepted. No matching registration.")


def verify(bucket, proof, mode):
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", bucket):
        raise ValueError("Invalid bucket")
    marker = proof.read_text()
    if not re.fullmatch(r"[0-9a-f]{64}", marker) or mode not in ("present", "expired"):
        raise ValueError("Invalid proof or mode")
    code = Path(__file__).with_name("verify-replica.mjs").read_text()
    command = shlex.join(["node", "--no-warnings", "--input-type=module", "-e",
                          code, bucket, marker, mode])
    result = subprocess.run(
        ["fly", "ssh", "console", "--app", "squirrelops-push-production",
         "--user", "node", "-C", command],
        capture_output=True, text=True, timeout=105
    )
    lines = [line[6:] for line in result.stdout.splitlines() if line.startswith("CHECK ")]
    if len(lines) != 1:
        raise RuntimeError("Missing verification result")
    report = json.loads(lines[0])
    if (result.returncode or report.get("verified") is not True
            or report.get("clean") is not True or report.get("marker") != mode):
        raise RuntimeError("Verification failed")
    print(json.dumps(report))


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["mark", "present", "expired"])
    parser.add_argument("--proof", type=Path, required=True)
    parser.add_argument("--bucket")
    args = parser.parse_args()
    if (args.mode == "mark") != (args.bucket is None):
        parser.error("--bucket is required for restore checks only")
    try:
        if args.mode == "mark":
            mark(args.proof)
        else:
            verify(args.bucket, args.proof, args.mode)
    except Exception as error:
        # Do not expose provider output, identifiers or shell arguments.
        raise SystemExit(f"Recovery check failed ({type(error).__name__})") from None


if __name__ == "__main__":
    main()
