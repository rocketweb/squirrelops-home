# Build inside the target architecture. uv verifies the standalone distribution
# against its embedded manifest. Install only binary wheels from the lock.
FROM ghcr.io/astral-sh/uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f AS uv
FROM python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS build
COPY --from=uv /uv /usr/local/bin/uv
WORKDIR /build
ENV UV_PYTHON_INSTALL_DIR=/opt/squirrelops/runtime
COPY pyproject.toml uv.lock LICENSE NOTICE.txt ./
RUN uv python install 3.12.12 --no-bin && \
    mv /opt/squirrelops/runtime/cpython-3.12.12-linux-$(uname -m)-gnu /opt/squirrelops/python && \
    /opt/squirrelops/python/bin/python3 -I -V
RUN uv export --locked --no-dev --no-emit-project --no-header -o /tmp/runtime.txt && \
    uv export --locked --only-group build --no-header -o /tmp/build.txt && \
    uv pip install --system --require-hashes --only-binary :all: -r /tmp/build.txt && \
    uv pip install --break-system-packages --python /opt/squirrelops/python/bin/python3 --require-hashes \
      --only-binary :all: -r /tmp/runtime.txt
COPY src/ src/
ARG REVISION=1~test1
# Local packages must not reserve a release's schema identity.
RUN case "$REVISION" in *~test*) printf 'CAPTURES_VERSION = 9001\nDEPTH_VERSION = 9002\nPOLICY_VERSION = 9003\nATTEMPT_VERSION = 9004\nREPLIES_VERSION = 9005\nCLIENT_VERSION = 9006\nSCHEDULE_VERSION = 9007\nPHONES_VERSION = 9008\nTAILSCALE_VERSION = 9009\n' > src/squirrelops_home_sensor/db/versions.py ;; esac
COPY config/home_defaults.yaml /opt/squirrelops/python/lib/python3.12/config/home_defaults.yaml
COPY signatures/ /opt/squirrelops/signatures/
RUN python -m hatchling build -t wheel && \
    uv pip install --break-system-packages --python /opt/squirrelops/python/bin/python3 --no-deps dist/*.whl && \
    /opt/squirrelops/python/bin/python3 -I -c 'import segno, squirrelops_home_sensor.setup_qr, squirrelops_home_sensor.recovery, squirrelops_home_sensor.__main__, squirrelops_home_sensor.privileged.linux_sidecar'
COPY packaging/linux/ linux/
ARG SOURCE_COMMIT
RUN sh linux/package.sh "$REVISION" && dpkg-deb --info /out/*.deb
FROM scratch
COPY --from=build /out/ /
