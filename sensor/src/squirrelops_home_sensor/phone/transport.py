"""Isolated Linux beat timer. Receives only framed bytes over anonymous pipes."""

import inspect
import select
import ssl
import sys
import time

from websockets.sync.client import connect


# Launched as an isolated script with an empty environment. Accept a
# deployment name only, never an arbitrary address from a caller.
def beat_url(environment):
    return {
        "sandbox": "wss://push-sandbox.squirrelops.io/v1/beat",
        "production": "wss://push.squirrelops.io/v1/beat",
    }[environment]


def main():
    environment, = sys.argv[1:]
    tls = ssl.create_default_context()
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    reader, writer = sys.stdin.buffer, sys.stdout.buffer
    # Earlier sync clients have neither automatic pings nor proxy discovery.
    options = {
        key: None
        for key in ("ping_interval", "proxy")
        if key in inspect.signature(connect).parameters
    }
    with connect(
        beat_url(environment),
        ssl=tls,
        compression=None,
        **options,
        max_size=64,
        open_timeout=10,
        close_timeout=1,
    ) as ws:

        def forward():
            data = ws.recv(timeout=8)
            if not isinstance(data, bytes) or len(data) != 64:
                raise ValueError("Invalid response")
            writer.write(data)
            writer.flush()

        forward()
        slot = time.monotonic()
        while True:
            if select.select([reader], [], [], max(0, slot - time.monotonic()))[0]:
                return
            writer.write(b"+")
            writer.flush()
            if not select.select([reader], [], [], 2)[0]:
                return
            data = reader.read(1280)
            if len(data) != 1280 or time.monotonic() - slot > 2:
                return
            ws.send(data)
            forward()
            slot += 10


if __name__ == "__main__":
    main()
