import { test } from "node:test"
import assert from "node:assert/strict"
import { generateKeyPairSync } from "node:crypto"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { DatabaseSync } from "node:sqlite"
import { statSync } from "node:fs"
import { prepareWriter, rollbackClosed } from "../src/writer.ts"
import { caughtUp } from "../src/replication.ts"
import { configuration, liveHost, testHost } from "../src/environment.ts"
import { AppleProvider } from "../src/apns/provider.ts"
import { Relay } from "../src/services/relay.ts"

const pem = generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey
  .export({ type: "pkcs8", format: "pem" }).toString()
const encoded = Buffer.from(pem).toString("base64")
const signer = "02" + "ab".repeat(32)
const base = { APNS_TOPIC: "io.squirrelops.iphone", SLOT_SECONDS: "10" }
const live = {
  ...base, APNS_ENV: "production", RELAY_HOST: liveHost, FLY_APP_NAME: "squirrelops-push-production",
  PRODUCTION_APNS_TEAM_ID: "A".repeat(10), PRODUCTION_APNS_KEY_ID: "B".repeat(10),
  PRODUCTION_APNS_KEY_BASE64: encoded, PRODUCTION_SENDERS: signer, DB_PATH: "/data/production.sqlite",
}
const dev = {
  ...base, APNS_ENV: "sandbox", RELAY_HOST: testHost, APNS_TEAM_ID: "C".repeat(10),
  APNS_KEY_ID: "D".repeat(10), APNS_KEY_BASE64: encoded, SANDBOX_SENDER: signer,
  DB_PATH: "/data/relay.sqlite",
}

test("production config selects Apple production and only explicit senders, with no network", async () => {
  const config = configuration(live)
  assert.equal(config.enrollment, false)
  assert.equal(configuration({ ...live, PRODUCTION_ENROLLMENT: "enabled" }).enrollment, true)
  assert.equal(config.apple.environment, "production")
  assert.deepEqual([...config.senders], [signer])
  assert.equal(configuration(dev).apple.environment, "sandbox")
  assert.equal(configuration(dev).enrollment, true)
  let calls = 0
  const provider = new AppleProvider(config.apple, async (headers, body) => {
    calls++
    assert.equal(headers["apns-topic"], base.APNS_TOPIC)
    assert.equal(headers["apns-push-type"], "alert")
    assert.equal(JSON.parse(body).aps["mutable-content"], 1)
    return { status: "accepted" }
  })
  const ios = { v: 1, platform: "ios", transport: "apns_relay" } as const
  await provider.challenge({ ...ios, registration: { token: "ef".repeat(32) } },
    { ...ios, id: "11".repeat(16), nonce: "aa".repeat(32), expires_at: Math.floor(Date.now()/1000)+100 })
  assert.equal(calls, 1)
  provider.close()
})

test("mixed environments, malformed allowlists and missing secrets fail closed", () => {
  for (const change of [
    { APNS_ENV: "sandbox" }, { RELAY_HOST: testHost }, { DB_PATH: dev.DB_PATH },
    { FLY_APP_NAME: "squirrelops-push-sandbox" }, { APNS_TOPIC: "other" },
    { APNS_KEY_BASE64: encoded }, { SANDBOX_LINUX_SENDER: signer },
    { PRODUCTION_ENROLLMENT: "yes" }, { PRODUCTION_SENDERS: "" },
    { PRODUCTION_SENDERS: signer + "," + signer }, { PRODUCTION_APNS_KEY_ID: undefined },
    { PRODUCTION_SENDERS: "*" }, { PRODUCTION_APNS_KEY_BASE64: "x" },
  ]) assert.throws(() => configuration({ ...live, ...change }), /^Error: Invalid relay environment$/)
  assert.throws(() => configuration({ ...dev, PRODUCTION_APNS_KEY_ID: live.PRODUCTION_APNS_KEY_ID }))
})

test("a copied database from another environment is rejected before serving", t => {
  const path = mkdtempSync(join(tmpdir(), "relay-test-"))
  t.after(() => rmSync(path, { recursive: true, force: true }))
  const provider = new AppleProvider(configuration(live).apple, async () => ({status:"refused"}))
  for (const [host, wrong] of [[liveHost, testHost], [testHost, liveHost]]) {
    const file = join(path, host + ".sqlite")
    const open = (domain: string) => new Relay(file, domain, provider, new Set([signer]))
    open(host).close()
    assert.throws(() => open(wrong), /environment mismatch/)
    open(host).close()
  }
  provider.close()
})

test("public admission requires explicit production scope and a bounded sensor count", () => {
  assert.equal(configuration(live).publicLimit, 0)
  const cap = { PRODUCTION_PUBLIC_LIMIT: "100" }
  assert.equal(configuration({ ...live, ...cap }).enrollment, false)
  assert.equal(configuration({ ...live, ...cap }).publicLimit, 100)
  assert.throws(() => configuration({ ...dev, ...cap }))
  for (const invalid of ["101", "-1", "0.5", "1e1", "*", "", "true"]) {
    assert.throws(() => configuration({ ...live, PRODUCTION_PUBLIC_LIMIT: invalid }))
  }
})

test("production backup configuration is atomic and mandatory for open public admission", () => {
  const open = { ...live, PRODUCTION_ENROLLMENT: "enabled", PRODUCTION_PUBLIC_LIMIT: "25" }
  const storage = { PRODUCTION_REPLICA_BUCKET: "example-test-store",
    PRODUCTION_REPLICA_KEY_ID: "x".repeat(12), PRODUCTION_REPLICA_SECRET: "y".repeat(24) }
  assert.throws(() => configuration(open))
  assert.throws(() => configuration({ ...live, PRODUCTION_REPLICA_BUCKET: storage.PRODUCTION_REPLICA_BUCKET }))
  assert.throws(() => configuration({ ...dev, ...storage }))
  assert.throws(() => configuration({ ...open, ...storage, PRODUCTION_REPLICA_BUCKET: "a/b" }))
  assert.equal(configuration({ ...open, ...storage }).publicLimit, 25)
})

test("only the expected writer and confirmed transaction match allow admissions", () => {
  const db_path = "/data/production.sqlite"
  const valid = { db_path, txid: 7, replica_txid: 7 }
  assert.ok(caughtUp(db_path, JSON.stringify(valid)))
  for (const change of [
    {txid: 8}, {replica_txid: 8}, {db_path:"other"}, {txid:0, replica_txid:0},
    {txid:null, replica_txid:null}, {replica_txid:"7"}, {txid:undefined, replica_txid:undefined},
  ]) assert.equal(caughtUp(db_path, JSON.stringify({...valid, ...change})), false)
  assert.equal(caughtUp(db_path, "not json"), false)
})

test("schema migration requires a separate closed deployment", () => {
  const stage = { ...live, PRODUCTION_UPGRADE_FROM: "2" }
  assert.equal(configuration(stage).upgradeFrom, 2)
  for (const change of [
    {PRODUCTION_UPGRADE_FROM:"1"}, {PRODUCTION_ENROLLMENT:"enabled"},
    {PRODUCTION_PUBLIC_LIMIT:"1"}, {PRODUCTION_REPLICA_BUCKET:"fixture-bucket",
    PRODUCTION_REPLICA_KEY_ID:"a".repeat(12), PRODUCTION_REPLICA_SECRET:"b".repeat(32)},
  ]) assert.throws(() => configuration({...stage, ...change}))
})

test("preflight refuses an absent, wrong or unapproved writer and verifies a private WAL snapshot", async t => {
  const dir = mkdtempSync(join(tmpdir(), "relay-preflight-"))
  t.after(() => rmSync(dir, {recursive:true, force:true}))
  const file = join(dir, "production.sqlite")
  await assert.rejects(prepareWriter(file, 2))
  const never = async (): Promise<never> => { throw new Error("offline") }
  const provider = { push: never, challenge: never, check: never }
  const before = new Relay(file, liveHost, provider, new Set([signer]))
  before.db.exec("ALTER TABLE routes DROP COLUMN expires_at; DROP TABLE public_routes; PRAGMA user_version=2")
  before.db.prepare("INSERT INTO routes(id,sender,target,deletion,renewal) VALUES(?,?,?,?,?)")
    .run("1".repeat(32), signer, "synthetic", "b".repeat(64), "c".repeat(64))
  await assert.rejects(prepareWriter(file))
  await assert.rejects(prepareWriter(file, 3))
  await prepareWriter(file, 2)
  await assert.rejects(prepareWriter(file, 2))
  before.close()
  const rollback = file+".before-v4/previous.sqlite"
  assert.equal(statSync(rollback).mode & 0o777, 0o600)
  const snapshot = new DatabaseSync(rollback,{readOnly:true})
  assert.equal(snapshot.prepare("PRAGMA user_version").get()?.user_version, 2)
  assert.equal(snapshot.prepare("SELECT target FROM routes").get()?.target, "synthetic")
  snapshot.close()
  const after = new Relay(file,liveHost,provider,new Set([signer]))
  assert.ok(after.active(signer))
  assert.equal(after.db.prepare("SELECT 1 FROM public_routes").get(), undefined)
  after.db.exec("UPDATE routes SET target='rotated',generation=2")
  const out = join(dir,"rollback")
  await rollbackClosed(file,rollback,out)
  const check = new DatabaseSync(join(out,"production.sqlite"),{readOnly:true})
  assert.equal(check.prepare("PRAGMA user_version").get()?.user_version, 2)
  assert.equal(check.prepare("SELECT target FROM routes").get()?.target, "rotated")
  check.close()
  await assert.rejects(rollbackClosed(file,rollback,out))
  after.db.exec("INSERT INTO public_routes SELECT id FROM routes")
  await assert.rejects(rollbackClosed(file,rollback,join(dir,"unexpected")))
  after.db.exec("DELETE FROM routes")
  const deleted = join(dir,"removed")
  await rollbackClosed(file,rollback,deleted)
  const empty = new DatabaseSync(join(deleted,"production.sqlite"),{readOnly:true})
  assert.equal(empty.prepare("SELECT 1 FROM routes").get(), undefined)
  empty.close()
  after.close()
  await prepareWriter(file)
  const sandbox = join(dir,"sandbox.sqlite")
  new Relay(sandbox,testHost,provider,new Set()).close()
  await assert.rejects(prepareWriter(sandbox,2))
})

test("a closed v3 rollback retains the empty admission table and the current route generation", async t => {
  const dir = mkdtempSync(join(tmpdir(), "relay-v3-"))
  t.after(() => rmSync(dir, {recursive:true, force:true}))
  const file = join(dir, "production.sqlite")
  const never = async (): Promise<never> => { throw new Error("offline") }
  const provider = { push: never, challenge: never, check: never }
  const old = new Relay(file, liveHost, provider, new Set([signer]))
  old.db.exec("ALTER TABLE routes DROP COLUMN expires_at; PRAGMA user_version=3")
  old.db.prepare("INSERT INTO routes(id,sender,target,deletion,renewal) VALUES(?,?,?,?,?)")
    .run("1".repeat(32), signer, "synthetic", "b".repeat(64), "c".repeat(64))
  old.close()
  await prepareWriter(file, 3)
  const snapshot = file + ".before-v4/previous.sqlite"
  const current = new Relay(file, liveHost, provider, new Set([signer]))
  current.db.exec("UPDATE routes SET generation=2, target='rotated'")
  current.close()
  const out = join(dir, "closed")
  await rollbackClosed(file, snapshot, out)
  const restored = new DatabaseSync(join(out, "production.sqlite"), {readOnly:true})
  try {
    assert.equal(restored.prepare("PRAGMA user_version").get()?.user_version, 3)
    assert.equal(restored.prepare("SELECT 1 FROM public_routes").get(), undefined)
    assert.equal(restored.prepare("SELECT target FROM routes WHERE generation=2").get()?.target, "rotated")
    assert.throws(() => restored.prepare("SELECT expires_at FROM routes"))
  } finally {
    restored.close()
  }
  const admitted = new DatabaseSync(snapshot)
  admitted.exec("INSERT INTO public_routes SELECT id FROM routes")
  admitted.close()
  await assert.rejects(rollbackClosed(file, snapshot, join(dir, "refused")), /Outside closed migration/)
})
