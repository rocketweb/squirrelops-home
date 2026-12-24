// Uses synthetic records only. The packaged Litestream process writes to a
// private file replica. No Apple, Fly or object storage credentials needed.
import assert from "node:assert/strict"
import { spawn, execFileSync } from "node:child_process"
import { once } from "node:events"
import { renameSync, writeFileSync, unlinkSync, mkdtempSync, rmSync, existsSync } from "node:fs"
import { join } from "node:path"
import { tmpdir } from "node:os"
import { setTimeout as delay } from "node:timers/promises"
import { Relay } from "../src/services/relay.ts"
import { recover } from "../src/recovery.ts"
import { liveHost } from "../src/environment.ts"
import { replicaConfig, watchSync } from "../src/replication.ts"

process.umask(0o077)
const binary = process.env.LITESTREAM ?? "/usr/local/bin/litestream"
const dir = mkdtempSync(join(tmpdir(), "squirrelops-replica-"))
const file = join(dir, "live.sqlite")
const never = async (): Promise<never> => { throw new Error("network disabled") }
const fixture = () => new Relay(file, liveHost, { push: never, challenge: never, check: never }, new Set())
const service = fixture()
const replica = "file://" + join(dir, "store")
const cfg = replicaConfig(file, "test-only")
const socket = join(dir, "sync.sock")
const config = JSON.stringify({ ...cfg, socket: {enabled: true, path: socket}, dbs: [{path: file, replica:{ url: replica, "sync-interval":"1s" }}] })
const child = spawn(binary, ["replicate", "-config", "-", "-no-expand-env"], {
  env: {}, stdio: ["pipe", "ignore", "ignore"]
})
const stopped = once(child, "exit")
child.stdin.end(config)

async function restore(name: string, count: number) {
  for (let attempt = 0; attempt < 16; attempt++) {
    await delay(750)
    assert.equal(child.exitCode, null, "replicator stopped prematurely")
    const target = join(dir, name + attempt)
    try {
      execFileSync(binary, ["restore", "-o", target, replica], { env: {}, stdio: "ignore", timeout: 5000 })
    } catch { continue }
    const result = recover(target, target + "-review", file)
    if (result.retained === count && !result.discarded && !result.missing) return target
  }
  throw new Error("replica failed to converge")
}

try {
  const db = service.db
  const put = db.prepare("INSERT INTO routes(id,sender,target,deletion,renewal,expires_at) VALUES(?,?,?,?,?,?)")
  for (const k of ["1","2","3"]) {
    put.run(k.repeat(32), "02"+"a".repeat(64), "fixture", "b".repeat(64), "c".repeat(64), service.now()+86400)
    db.prepare("INSERT INTO public_routes VALUES(?)").run(k.repeat(32))
  }
  const old = await restore("before", 3)
  service.transaction(() => {
    db.prepare("DELETE FROM routes WHERE id=?").run("1".repeat(32))
    db.prepare("UPDATE routes SET target='changed',generation=2 WHERE id=?").run("2".repeat(32))
  })
  const fresh = await restore("after", 2)
  assert.deepEqual(recover(old, join(dir,"stale"), file), {retained:1, discarded:2, missing:1})
  assert.deepEqual(recover(fresh, join(dir,"ready"), file), {retained:2, discarded:0, missing:0})
  assert.deepEqual(recover(fresh, join(dir,"empty")), {retained:0, discarded:2, missing:null})
  assert.ok(existsSync(join(dir, "ready", "production.sqlite")))
  // A living daemon is insufficient. Make the replica unwritable without
  // touching the writer, then verify the watchdog latches admissions shut.
  let verified = 0, failed = 0
  const stopChecks = watchSync(binary, file, socket, () => verified++, () => failed++, 500)
  const store = join(dir, "store")
  const saved = join(dir, "saved")
  try {
    for (let i = 0; i < 100 && !verified && !failed; i++) await delay(100)
    assert.equal(verified, 1)
    assert.equal(failed, 0)
    renameSync(store, saved)
    writeFileSync(store, "", {flag:"wx"})
    db.prepare("DELETE FROM routes WHERE id=?").run("3".repeat(32))
    for (let i = 0; i < 300 && !failed; i++) await delay(100)
    assert.equal(child.exitCode, null)
    assert.equal(failed, 1)
  } finally {
    stopChecks()
    if (existsSync(saved)) {
      if (existsSync(store)) unlinkSync(store)
      renameSync(saved, store)
    }
  }
  await restore("resumed", 1)
  assert.equal(verified, 1)
  assert.equal(failed, 1)
  console.log("Replica position verified. Failed sync paused admission. Recovery did not reopen it.")
  console.log("Continuous file replica passed. Stale copy rejected deletion and rotation. Current copy retained both. No authority retained zero.")
} finally {
  service.close()
  if (child.exitCode === null) child.kill("SIGTERM")
  await stopped
  rmSync(dir, { recursive: true, force:true })
}
