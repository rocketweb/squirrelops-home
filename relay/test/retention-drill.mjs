// Local time-compressed retention drill. Never reads production data or credentials.
import assert from "node:assert/strict"
import { spawn, execFileSync } from "node:child_process"
import { once } from "node:events"
import { existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { DatabaseSync } from "node:sqlite"
import { setTimeout as delay } from "node:timers/promises"
import { replicaConfig } from "../src/replication.ts"

process.umask(0o077)
const binary = process.env.LITESTREAM ?? "/usr/local/bin/litestream"
const dir = mkdtempSync(join(tmpdir(), "retention-"))
const file = join(dir, "fixture.sqlite")
const url = "file://" + join(dir, "backup")
const snapshots = join(dir, "backup", "ltx", "9")
const current = () => existsSync(snapshots) ? readdirSync(snapshots).filter(x => x.endsWith(".ltx")) : []
const cfg = replicaConfig(file, "fixture-only")
assert.deepEqual(cfg.snapshot, {interval:"24h", retention:"168h"})
assert.equal(cfg.dbs[0].replica["sync-interval"], "60s")
const config = {
  snapshot: { interval:"4s", retention:"28s" },
  // Litestream aligns jobs to the wall clock. With 1s and 2s compactions,
  // every 4s snapshot races for the maintenance lock. Its 10s retry costs
  // multiple simulated days. Stagger only the fixture's compaction clock.
  levels: [{interval:"1103ms"}, {interval:"2206ms"}],
  dbs: [{path:file, replica:{url, "sync-interval":"500ms"}}],
}
const writer = new DatabaseSync(file)
writer.exec("PRAGMA journal_mode=WAL; CREATE TABLE ticks(n INTEGER); INSERT INTO ticks VALUES(0)")
const child = spawn(binary, ["replicate", "-config", "-", "-no-expand-env"], {
  env:{}, stdio:["pipe","pipe","pipe"],
})
let log = ""
for (const stream of [child.stdout, child.stderr]) {
  stream.setEncoding("utf8").on("data", chunk => { log += chunk })
}
const stopped = once(child,"close")
child.stdin.end(JSON.stringify(config))
try {
  let first, firstSeen, latest = 0, peak = 0
  for (let tick = 1; tick <= 90; tick++) {
    await delay(750)
    assert.equal(child.exitCode, null, "replicator stopped prematurely")
    const all = current()
    peak = Math.max(peak, all.length)
    if (!first && all.length) { first = all[0]; firstSeen = performance.now() }
    if (first && !all.includes(first)) {
      assert.ok(performance.now() - firstSeen >= 26000, "snapshot disappeared too early")
      assert.ok(peak >= 6 && all.length >= 5, `too few retained snapshots (peak ${peak}, remaining ${all.length})`)
      break
    }
    writer.prepare("UPDATE ticks SET n=?").run(tick)
    latest = tick
  }
  assert.ok(first && !current().includes(first), "old snapshot never expired")
  writer.close()
  child.kill("SIGTERM")
  assert.equal((await stopped)[0], 0)
  assert.doesNotMatch(log, /level=(ERROR|FATAL)|unrecognized or duplicate key/)
  const copy = join(dir, "verified.sqlite")
  execFileSync(binary, ["restore","-o",copy,url], {env:{},stdio:"pipe",timeout:15000})
  const db = new DatabaseSync(copy, {readOnly:true})
  try {
    assert.equal(db.prepare("PRAGMA integrity_check").get().integrity_check,"ok")
    assert.equal(db.prepare("SELECT n FROM ticks").get().n,latest)
  } finally { db.close() }
  console.log("Expired the oldest snapshot and restored the latest commit.", current().length,"snapshots retained.")
} finally {
  if (child.exitCode === null && !child.signalCode) child.kill("SIGTERM")
  await stopped
  if (writer.isOpen) writer.close()
  rmSync(dir,{recursive:true,force:true})
}
