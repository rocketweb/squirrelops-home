"""Offline Litestream object-store rehearsal. Uses only a loopback Moto service."""

import json
import logging
import os
import secrets
import sqlite3
import subprocess
import tempfile
from pathlib import Path

import boto3
from moto import settings
from moto.server import ThreadedMotoServer


def drill(port):
    address = f"http://127.0.0.1:{port}"
    bucket = "replica-drill"
    env = {
        "AWS_ACCESS_KEY_ID": secrets.token_hex(10),
        "AWS_SECRET_ACCESS_KEY": secrets.token_hex(20),
        "AWS_EC2_METADATA_DISABLED": "true",
        "AWS_REGION": "auto",
    }
    client = boto3.client(
        "s3",
        aws_access_key_id=env["AWS_ACCESS_KEY_ID"],
        aws_secret_access_key=env["AWS_SECRET_ACCESS_KEY"],
        region_name="us-east-1",
        endpoint_url=address,
    )
    client.create_bucket(Bucket=bucket)
    with tempfile.TemporaryDirectory() as folder:
        db = Path(folder) / "source.sqlite"
        config = json.loads(subprocess.check_output([
            "node", "--input-type=module", "-e",
            'import {replicaConfig} from "./src/replication.ts";'
            'console.log(JSON.stringify(replicaConfig(process.argv[1],process.argv[2])))',
            db, bucket,
        ], cwd=Path(__file__).resolve().parents[1]))
        replica = config["dbs"][0]["replica"]
        assert replica["endpoint"] == "fly.storage.tigris.dev"
        assert replica["region"] == "auto"
        replica.update({"endpoint": address, "force-path-style": True})

        def run(command, *args):
            subprocess.run(
                [os.environ["LITESTREAM"], command, "-config", "-", "-no-expand-env", *args],
                env=env, input=json.dumps(config), text=True, capture_output=True,
                timeout=30, check=True,
            )

        def round_trip(name, expected):
            target = Path(folder) / name
            run("replicate", "-once")
            run("restore", "-o", target, db)
            connection = sqlite3.connect(target)
            try:
                assert connection.execute("SELECT * FROM receipts ORDER BY id").fetchall() == expected
            finally:
                connection.close()

        source = sqlite3.connect(db)
        try:
            source.execute("PRAGMA journal_mode=WAL")
            source.execute("CREATE TABLE receipts(id INTEGER PRIMARY KEY,generation INTEGER)")
            initial = [(1, 1), (2, 1), (3, 1)]
            source.executemany("INSERT INTO receipts VALUES(?,?)", initial)
            source.commit()
            round_trip("before.sqlite", initial)
            source.execute("DELETE FROM receipts WHERE id=1")
            source.execute("UPDATE receipts SET generation=2 WHERE id=2")
            source.commit()
            round_trip("after.sqlite", [(2, 2), (3, 1)])
        finally:
            source.close()
        assert client.list_objects_v2(Bucket=bucket)["KeyCount"] > 0


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with assertions enabled")
    logging.disable(logging.CRITICAL)
    settings.S3_IGNORE_SUBDOMAIN_BUCKETNAME = True
    server = ThreadedMotoServer(ip_address="127.0.0.1", port=0, verbose=False)
    server.start()
    try:
        drill(server.get_host_and_port()[1])
    finally:
        server.stop()
    print("Loopback object replica passed before and after deletion and rotation.")
