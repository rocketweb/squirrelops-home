// Non-cutover drill. Run in the US writer region as the relay user.
// Restore only to a new RAM directory. Never log provider stderr or identifiers.
import { backup, DatabaseSync } from "node:sqlite"
import { createHash } from "node:crypto"
import { execFileSync } from "node:child_process"
import { existsSync, mkdtempSync, readFileSync, rmSync, statfsSync, statSync } from "node:fs"
import { join } from "node:path"
import { replicaConfig } from "/srv/relay/src/replication.ts"

process.umask(0o077)
const {DB_PATH: file, PRODUCTION_REPLICA_BUCKET: bucket, PRODUCTION_REPLICA_KEY_ID: key,
  PRODUCTION_REPLICA_SECRET: secret} = process.env
const [expected, marker, mode, ...extra] = process.argv.slice(1)
const check = (condition) => { if (!condition) throw new Error("check failed") }

function checkMarker(db) {
  const rows = db.prepare("SELECT DISTINCT sender FROM nonces").iterate()
  let found = false
  for (const row of rows) {
    if (createHash("sha256").update(row.sender).digest("hex") === marker) found = true
  }
  check(found === (mode === "present"))
}

async function drill() {
  let stage = "preflight"
  let dir
  let result
  try {
    check(process.getuid() === 1000 && process.env.FLY_REGION === "iad")
    check(process.env.FLY_APP_NAME === "squirrelops-push-production" &&
      process.env.PRODUCTION_ENROLLMENT === "disabled" && process.env.PRODUCTION_PUBLIC_LIMIT === "0")
    check(file === "/data/production.sqlite" && key && secret && bucket && bucket === expected)
    check(/^[a-f0-9]{64}$/.test(marker) && !extra.length && ["present","expired"].includes(mode))
    const cfg = replicaConfig(file, bucket)
    check(cfg.snapshot.retention === "168h" && cfg.snapshot.interval === "24h")
    check(cfg.dbs[0].replica["sync-interval"] === "60s")
    const fs = statfsSync("/dev/shm")
    const size = statSync(file).size
    const available = Number(readFileSync("/proc/meminfo","utf8").match(/MemAvailable:\s+(\d+)/)?.[1]) * 1024
    check(fs.type === 0x01021994 && size > 0 && fs.bavail * fs.bsize > 8*size &&
          available > 48*1024*1024 + 8*size)
    dir = mkdtempSync("/dev/shm/relay-verify-")
    const raw = join(dir,"raw.sqlite"), current = join(dir,"current.sqlite")
    const started = Date.now()
    stage = "download"
    execFileSync("/usr/local/bin/litestream",
      ["restore","-config","-","-no-expand-env","-o",raw,file], {
        input:JSON.stringify(cfg), timeout:45000, killSignal:"SIGKILL", stdio:["pipe","pipe","pipe"],
        env:{ AWS_ACCESS_KEY_ID:key, AWS_SECRET_ACCESS_KEY:secret, AWS_REGION:"auto",
          AWS_EC2_METADATA_DISABLED:"true", SSL_CERT_FILE:"/etc/ssl/certs/ca-certificates.crt",
          GOMEMLIMIT:"24MiB", GOMAXPROCS:"1", TMPDIR:dir },
      })
    stage = "replica verification"
    const replica = new DatabaseSync(raw,{readOnly:true})
    let count
    try {
      replica.exec("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF")
      check(replica.prepare("PRAGMA integrity_check").get().integrity_check === "ok")
      check(!replica.prepare("PRAGMA foreign_key_check").get())
      count = Number(replica.prepare("SELECT count(*) n FROM routes").get().n)
      check(!replica.prepare("SELECT 1 FROM public_routes").get())
      stage = "continuous transaction"
      checkMarker(replica)
    } finally { replica.close() }
    stage = "independent snapshot"
    const writer = new DatabaseSync(file,{readOnly:true})
    try {
      writer.exec("PRAGMA query_only=ON")
      await backup(writer,current)
    } finally { writer.close() }
    const snapshot = new DatabaseSync(current,{readOnly:true})
    try { checkMarker(snapshot) } finally { snapshot.close() }
    stage = "reconciliation"
    const {recover} = await import("/srv/relay/src/recovery.ts")
    const reviewed = recover(raw,join(dir,"reviewed"),current)
    check(reviewed.retained === count && reviewed.discarded === 0 && reviewed.missing === 0)
    const unverified = recover(raw,join(dir,"without-authority"))
    check(unverified.retained === 0 && unverified.discarded === count)
    result = {verified:true,marker:mode,reviewed,withoutAuthority:unverified.retained,elapsedMs:Date.now()-started}
  } catch {
    result = {verified:false,stage}
    process.exitCode = 1
  } finally {
    if (dir) rmSync(dir,{recursive:true,force:true})
  }
  console.log("CHECK "+JSON.stringify({...result,clean:!dir || !existsSync(dir)}))
}
await drill()
