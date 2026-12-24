#!/bin/bash
# Exercise the packaged entrypoint with generated credentials and no network.
set -euo pipefail
image=$(docker image inspect "$1" --format '{{.Id}}')
export PRODUCTION_APNS_KEY_BASE64 PRODUCTION_SENDERS
PRODUCTION_APNS_KEY_BASE64=$(openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 | openssl base64 -A)
PRODUCTION_SENDERS=$(openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 |
    openssl ec -pubout -conv_form compressed -outform DER 2>/dev/null |
    tail -c 33 | od -An -tx1 -v | tr -d ' \n')
container=$(docker create --entrypoint node --network none --platform linux/amd64 \
    -e FLY_APP_NAME=squirrelops-push-production -e DB_PATH=/data/production.sqlite \
    -e APNS_TOPIC=io.squirrelops.iphone -e APNS_ENV=production \
    -e RELAY_HOST=push.squirrelops.io -e PRODUCTION_ENROLLMENT=disabled \
    -e SLOT_SECONDS=10 -e PRODUCTION_APNS_KEY_BASE64 -e PRODUCTION_SENDERS \
    -e PRODUCTION_APNS_KEY_ID=AAAAAAAAAA -e PRODUCTION_APNS_TEAM_ID=BBBBBBBBBB \
    -e PRODUCTION_UPGRADE_FROM=2 "$image" --input-type=module -e '
      import {existsSync, mkdirSync, chownSync} from "node:fs"
      import {Relay} from "./src/services/relay.ts"
      const file = process.env.DB_PATH
      if (!existsSync(file)) {
        mkdirSync("/data",{recursive:true})
        const r = new Relay(file,process.env.RELAY_HOST,{},new Set())
        r.db.exec("ALTER TABLE routes DROP COLUMN expires_at; DROP TABLE public_routes; PRAGMA user_version=2")
        r.close()
        chownSync(file,1000,1000)
      }
      await import("./entrypoint.mjs")
    ')
trap 'docker rm -f "$container" >/dev/null' EXIT
for phase in 1 2; do
    docker start "$container" >/dev/null
    for i in $(seq 1 60); do
        count=$(docker logs "$container" 2>&1 | grep -c '"event":"ready"' || true)
        if [ "$count" = "$phase" ]; then break; fi
        sleep 0.25
    done
    [ "$count" = "$phase" ] || { echo "Relay failed to become ready" >&2; exit 1; }
    docker exec "$container" node --input-type=module -e '
        import {connect} from "node:net"
        import {statSync,readFileSync} from "node:fs"
        import assert from "node:assert/strict"
        assert.ok(statSync("/etc/ssl/certs/ca-certificates.crt").size > 10000)
        import {DatabaseSync} from "node:sqlite"
        assert.equal(statSync("/data/production.sqlite").uid, 1000)
        for (const [file,version] of [[".before-v4/previous.sqlite",2],["",4]]) {
          const db = new DatabaseSync("/data/production.sqlite"+file,{readOnly:true})
          assert.equal(db.prepare("PRAGMA user_version").get().user_version, version)
          db.close()
        }
        assert.match(readFileSync("/proc/1/status","utf8"), /^Uid:\s+1000\s+1000\s/m)
        const sock=connect(8080,"127.0.0.1")
        sock.setTimeout(3000,()=>process.exit(2))
        sock.write("PROXY TCP4 192.0.2.1 192.0.2.2 44321 443\r\nGET /health HTTP/1.1\r\nHost: push.squirrelops.io\r\nConnection: close\r\n\r\n")
        let out=""
        for await (const chunk of sock) out+=chunk
        assert.ok(out.startsWith("HTTP/1.1 200"))
    '
    docker stop --timeout 20 "$container" >/dev/null
    [ "$(docker inspect --format '{{.State.ExitCode}}' "$container")" = 0 ]
done
echo "Offline production relay startup and restart passed for $image"
