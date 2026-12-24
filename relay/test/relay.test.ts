import { recover } from "../src/recovery.ts"
import { backup } from "node:sqlite"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
import assert from "node:assert/strict"
import { createHash, generateKeyPairSync, randomBytes, sign, ECDH } from "node:crypto"
import { Relay } from "../src/services/relay.ts"
import { request, type Registration } from "../src/services/push.ts"
import { createRoutes } from "../src/routes/http.ts"
import type { Challenge, Outcome } from "../src/apns/provider.ts"

import { connectServer } from "../src/beat/server.ts"
import { createConnection } from "node:net"
import WebSocket from "ws"
import { once } from "node:events"

const host = "relay.example"
const id = randomBytes(16).toString("hex")
const path = "/v1/enrollments"
const scope = { v: 1, platform: "ios", transport: "apns_relay" }
const claim = { ...scope, registration: { token: "ab".repeat(32) } }
const blob = "01".repeat(100)
const sha = (s: string) => createHash("sha256").update(Buffer.from(s, "hex")).digest("hex")
function key() {
  const pair = generateKeyPairSync("ec", { namedCurve: "prime256v1" })
  const { x, y } = pair.publicKey.export({ format: "jwk" })
  const pub = ECDH.convertKey(
    "04" + Buffer.from(x!, "base64url").toString("hex") + Buffer.from(y!, "base64url").toString("hex"),
    "prime256v1",
    "hex",
    "hex",
    "compressed",
  ) as string
  return {
    pub,
    signature: (bytes: Buffer) =>
      sign("sha256", bytes, { key: pair.privateKey, dsaEncoding: "ieee-p1363" }),
  }
}
const sender = key()
const other = key()
const fcm = { v: 1, platform: "android", transport: "fcm_relay" } as const
function fixture(platform: Registration["platform"] = "ios", host = "relay.example", enabled?: boolean,
                 cap = 0, pinned = [sender.pub, other.pub]) {
  const scope = platform === "android" ? fcm : { v: 1, platform: "ios", transport: "apns_relay" }
  const claim = { ...scope, registration: { token: platform === "ios" ? "ab".repeat(32) : "fake:android-token" } }
  const provider = {
    platform,
    challenge: async (_: Registration, c: Challenge): Promise<Outcome> => {
      latest = c
      return { status: "accepted" }
    },
    push: async (_: Registration): Promise<Outcome> => ({ status: "accepted" }),
    check: async (): Promise<Outcome> => ({ status: "accepted" }),
  }
  let latest: Challenge
  let now = 1800000000
  const relay = new Relay(":memory:", host, provider, new Set(pinned), () => now, enabled, cap)
  const api = createRoutes(relay)
  function call(
    url: string,
    value?: unknown,
    method = "POST",
    who?: typeof sender,
    token?: string,
    origin = host,
    nonce = randomBytes(16),
    stamp = now,
  ) {
    const body = value === undefined ? undefined : JSON.stringify(value)
    const headers: Record<string, string> = { "Content-Type": "application/json", Host: host }
    if (token) headers.authorization = "Bearer " + token
    if (who) {
      headers["X-SO-Key"] = who.pub
      headers["X-SO-Time"] = String(stamp)
      headers["X-SO-Nonce"] = nonce.toString("hex")
      headers["X-SO-Signature"] = who
        .signature(request(origin, method, url, stamp, nonce, Buffer.from(body ?? "")))
        .toString("hex")
    }
    return api.request("https://" + host + url, { method, body, headers }, { source: "client" })
  }
  const current = path + "/" + id
  const open = () => call(path, { ...scope, id }, "POST", sender)
  const start = () => call(current + "/claim", claim)
  const finish = async (approved = true) => {
    assert.equal((await open()).status, 201)
    assert.equal((await start()).status, 202)
    const response = await call(current + "/complete", { nonce: latest.nonce, blob })
    assert.equal(response.status, 201)
    const data = (await response.json()) as Record<string, string>
    const status = await call(current, undefined, "GET", sender)
    assert.equal(status.status, 200)
    assert.ok(!(await status.text()).includes(claim.registration.token))
    assert.equal(
      (
        await call(
          current + "/finish",
          { route_id: data.route_id, blob_sha256: sha(blob), approved },
          "POST",
          sender,
        )
      ).status,
      204,
    )
    return data
  }
  return {
    relay,
    api,
    call,
    open,
    start,
    current,
    finish,
    provider,
    latest: () => latest,
    advance: (n: number) => {
      now += n
    },
  }
}

test("signature, replay, size, host and time checks", async () => {
  const f = fixture()
  const nonce = randomBytes(16)
  const make = (origin = host, stamp = 1800000000) =>
    f.call(path, { ...scope, id }, "POST", sender, undefined, origin, nonce, stamp)
  assert.equal((await make("other.example")).status, 404)
  assert.equal((await make(host, 1799999699)).status, 404)
  assert.equal((await f.call(path, { data: "a".repeat(8193) })).status, 413)
  assert.equal((await make()).status, 201)
  assert.equal((await make()).status, 404)
  assert.equal((await f.call(f.current, undefined, "GET", other)).status, 404)
  f.relay.close()
})

test("one time challenge, limit, expiry, cancellation and isolation", async () => {
  const f = fixture()
  await f.open()
  for (let i = 0; i < 3; i++) assert.equal((await f.start()).status, 202)
  assert.equal((await f.start()).status, 429)
  const complete = (nonce: string) => f.call(f.current + "/complete", { nonce, blob })
  assert.equal((await complete("00".repeat(32))).status, 404)
  assert.equal((await complete(f.latest().nonce)).status, 201)
  assert.equal((await complete(f.latest().nonce)).status, 404)
  f.advance(601)
  f.relay.sweep()
  assert.equal((await f.call(f.current, undefined, "GET", sender)).status, 404)
  assert.equal(f.relay.active(sender.pub), false)
  const cancelled = await f.finish(false)
  assert.equal(f.relay.active(sender.pub), false)
  assert.equal(f.relay.route(sender.pub, cancelled.route_id), undefined)
  const data = await f.finish()
  assert.ok(f.relay.active(sender.pub))
  assert.equal(f.relay.route(other.pub, data.route_id), undefined)
  f.relay.close()
})

test("challenge before token replacement, generation check and route scoped deletion", async () => {
  const f = fixture()
  const { route_id, deletion_token, renewal_token } = await f.finish()
  const target = "/v1/routes/" + route_id
  const renew = target + "/registrations"
  const replacement = { ...claim, registration: { token: "de".repeat(32) }, generation: 1 }
  const begin = () => f.call(renew, replacement, "POST", undefined, renewal_token)
  const attempt = (await (await begin()).json()) as { attempt: string }
  assert.equal(f.relay.route(sender.pub, route_id)?.generation, 1)
  const complete = () =>
    f.call(
      renew + "/" + attempt.attempt + "/complete",
      { nonce: f.latest().nonce, generation: 1 },
      "POST",
      undefined,
      renewal_token,
    )
  assert.equal((await complete()).status, 204)
  assert.equal((await complete()).status, 404)
  assert.equal(f.relay.route(sender.pub, route_id)?.generation, 2)
  const missed = await begin()
  assert.equal(missed.status, 409)
  assert.deepEqual(await missed.json(), { generation: 2 })
  assert.equal((await f.call(renew, replacement, "POST", undefined, deletion_token)).status, 404)
  assert.equal((await f.call(renew, { ...replacement, generation: 2 }, "POST", undefined, renewal_token)).status, 202)
  assert.equal(f.relay.route(sender.pub, route_id)?.generation, 2)
  const remove = (token: string) => f.call(target, undefined, "DELETE", undefined, token)
  assert.equal((await remove(renewal_token)).status, 404)
  assert.equal((await remove(deletion_token)).status, 204)
  assert.equal(f.relay.active(sender.pub), false)
  f.relay.close()
})

function frame(type: number, n: number, body: Buffer = Buffer.alloc(0)) {
  const f = randomBytes(1280)
  f[0] = type
  f.writeBigUInt64BE(BigInt(n), 1)
  body.copy(f, 9)
  return f
}
function notice(id: string, type = 1, seconds = 600) {
  const route = Buffer.from(id, "hex"),
    sealed = randomBytes(1072)
  const sig = sender.signature(Buffer.concat([Buffer.from("squirrelops-push-msg/1"), route, sealed]))
  const f = frame(type, 2, Buffer.concat([route, Buffer.alloc(21), sealed, sig]))
  f.writeUInt32BE(1900000000, 42)
  f.writeUInt32BE(seconds, 1182)
  return f
}

test("real WebSocket acknowledges before provider completion and reports results on the following slot", async (t) => {
  const f = fixture()
  const { route_id } = await f.finish()
  let clock = 0
  const socket = connectServer(f.relay, false, () => clock)
  socket.listener.listen(0, "127.0.0.1")
  await once(socket.listener, "listening")
  const where = socket.listener.address() as { port: number }
  const ws = new WebSocket("ws://127.0.0.1:" + where.port + "/v1/beat", {
    headers: { Host: host },
    perMessageDeflate: false,
  })
  t.after(() => {
    ws.terminate()
    socket.close()
    f.relay.close()
  })
  const [challenge] = await once(ws, "message")
  assert.equal(challenge.length, 64)
  const sig = sender.signature(
    Buffer.concat([Buffer.from("squirrelops-beat/1"), challenge.subarray(0, 32)]),
  )
  const slot = async (buf: Buffer) => {
    clock += 10000
    ws.send(buf)
    const [ack] = await once(ws, "message")
    assert.equal(ack.length, 64)
    return ack
  }
  const hello = await slot(frame(16, 1, Buffer.concat([Buffer.from(sender.pub, "hex"), sig])))
  assert.equal(hello[17], 0)
  const wait = Promise.withResolvers<Outcome>()
  f.provider.push = () => wait.promise
  const ack = await slot(notice(route_id))
  assert.equal(ack[17], 0)
  wait.resolve({ status: "accepted" })
  const next = await slot(frame(0, 3))
  assert.equal(next.readBigUInt64BE(9), 2n)
  assert.equal(next[17], 1)
  // One early frame fits the jitter allowance, sustained fast traffic does not.
  clock += 3000
  ws.send(frame(0, 4))
  await once(ws, "message")
  clock += 3000
  ws.send(frame(0, 5))
  await once(ws, "close")
})

test("limits, held notice, reconnect and sender isolation", async () => {
  const f = fixture()
  const { route_id } = await f.finish()
  let sent = 0
  f.provider.push = async () => {
    sent++
    return { status: "accepted" }
  }
  for (const type of [1, 2, 3, 4])
    assert.equal((await f.relay.handle(other.pub, notice(route_id, type))).status, "refused")
  await f.relay.handle(sender.pub, notice(route_id, 2))
  f.advance(599)
  await f.relay.sweep()
  assert.equal(sent, 0)
  f.advance(1)
  await f.relay.sweep()
  await f.relay.sweep()
  assert.equal(sent, 1)
  assert.equal(f.relay.reconnect(sender.pub), 600)
  assert.equal(f.relay.reconnect(sender.pub), 0)
  const data = notice(route_id)
  for (let i = 0; i < 29; i++) assert.equal((await f.relay.handle(sender.pub, data)).status, "accepted")
  assert.equal((await f.relay.handle(sender.pub, data)).status, "slow_down")
  assert.equal(f.relay.totals.route_limit, 1)
  f.relay.close()
})

test("proxy protocol handles split headers and rejects unframed requests", async (t) => {
  const f = fixture()
  const server = connectServer(f.relay)
  server.listener.listen(0, "127.0.0.1")
  await once(server.listener, "listening")
  const where = server.listener.address() as { port: number }
  t.after(() => {
    server.close()
    f.relay.close()
  })
  for (const ok of [true, false]) {
    const conn = createConnection(where.port, "127.0.0.1")
    let body = ""
    conn.on("data", (part) => {
      body += part
    })
    if (ok) conn.write("PROXY TCP4 192.0.2.")
    conn.write(
      (ok ? "1 192.0.2.2 34567 443\r\n" : "") +
        "GET /health HTTP/1.1\r\nHost: relay.example\r\nConnection: close\r\n\r\n",
    )
    await once(conn, "close")
    assert.equal(body.startsWith("HTTP/1.1 200"), ok)
  }
})

test("a phone can revoke a pending claim before approval", async () => {
  const f = fixture()
  await f.open()
  await f.start()
  const complete = await f.call(f.current + "/complete", { nonce: f.latest().nonce, blob })
  const { route_id, deletion_token } = (await complete.json()) as Record<string, string>
  assert.equal(
    (await f.call("/v1/routes/" + route_id, undefined, "DELETE", undefined, deletion_token)).status,
    204,
  )
  assert.equal(
    (
      await f.call(
        f.current + "/finish",
        { route_id, blob_sha256: sha(blob), approved: true },
        "POST",
        sender,
      )
    ).status,
    404,
  )
  assert.ok(!f.relay.active(sender.pub))
  f.relay.close()
})

test("a late invalidation cannot delete a renewed registration", async () => {
  const f = fixture()
  const data = await f.finish()
  const pending = Promise.withResolvers<Outcome>()
  f.provider.push = () => pending.promise
  const result = f.relay.handle(sender.pub, notice(data.route_id))
  const renew = "/v1/routes/" + data.route_id + "/registrations"
  const response = await f.call(
    renew,
    { ...claim, generation: 1 },
    "POST",
    undefined,
    data.renewal_token,
  )
  const { attempt } = (await response.json()) as { attempt: string }
  const complete = await f.call(
    renew + "/" + attempt + "/complete",
    { nonce: f.latest().nonce, generation: 1 },
    "POST",
    undefined,
    data.renewal_token,
  )
  assert.equal(complete.status, 204)
  pending.resolve({ status: "gone" })
  assert.equal((await result).status, "refused")
  assert.equal(f.relay.route(sender.pub, data.route_id)?.generation, 2)
  f.relay.close()
})

test("SQLite backup restores only after a cold start silence grace period", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "relay-test-"))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const f = fixture()
  const { route_id } = await f.finish()
  await f.relay.handle(sender.pub, notice(route_id, 2))
  const file = join(dir, "test.sqlite")
  await backup(f.relay.db, file)
  f.relay.close()
  f.advance(7200)
  const restored = new Relay(file, host, f.provider, new Set([sender.pub]), f.relay.now)
  let deliveries = 0
  f.provider.push = async () => {
    deliveries++
    return { status: "accepted" }
  }
  await restored.sweep()
  assert.equal(deliveries, 0)
  f.advance(601)
  await restored.sweep()
  assert.equal(deliveries, 1)
  restored.close()
})

test("expired and cleared held notices stay silent, daily quota survives repeated windows", async () => {
  const f = fixture()
  const { route_id } = await f.finish()
  let sent = 0
  f.provider.push = async () => {
    sent++
    return { status: "accepted" }
  }
  await f.relay.handle(sender.pub, notice(route_id, 2))
  await f.relay.handle(sender.pub, notice(route_id, 2, 0))
  f.advance(601)
  await f.relay.sweep()
  const expired = notice(route_id, 2)
  expired.writeUInt32BE(f.relay.now() + 300, 42)
  await f.relay.handle(sender.pub, expired)
  f.advance(601)
  await f.relay.sweep()
  assert.equal(sent, 0)
  const item = notice(route_id)
  for (let i = 0; i < 200; i++) {
    if (i && i % 30 === 0) f.advance(601)
    assert.equal((await f.relay.handle(sender.pub, item)).status, "accepted")
  }
  assert.equal((await f.relay.handle(sender.pub, item)).status, "slow_down")
  assert.equal(sent, 200)
  f.relay.close()
})

test("store failure prevents provider dispatch", async () => {
  const f = fixture()
  const { route_id } = await f.finish()
  let calls = 0
  f.provider.push = async () => {
    calls++
    return { status: "accepted" }
  }
  f.relay.close()
  await assert.rejects(f.relay.handle(sender.pub, notice(route_id)))
  assert.equal(calls, 0)
  assert.equal((await f.call("/health", undefined, "GET")).status, 503)
})

test("signed sender cleanup is scoped, replay protected and idempotent without a beat", async () => {
  const f = fixture()
  const { route_id } = await f.finish()
  const path = "/v1/sender/routes/" + route_id
  assert.equal((await f.call(path, undefined, "DELETE")).status, 404)
  assert.equal((await f.call(path, undefined, "DELETE", other)).status, 204)
  const active = async (who: typeof sender) => (await f.call(path, undefined, "GET", who)).json()
  assert.deepEqual(await active(other), { active: false })
  assert.deepEqual(await active(sender), { active: true })
  const nonce = randomBytes(16)
  const remove = () => f.call(path, undefined, "DELETE", sender, undefined, host, nonce)
  assert.equal((await remove()).status, 204)
  assert.equal((await remove()).status, 404)
  assert.equal((await f.call(path, undefined, "DELETE", sender)).status, 204)
  assert.deepEqual(await active(sender), { active: false })
  f.relay.close()
})

test("silence retries honor the provider delay and keep the attempt limit after restart", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "relay-retry-"))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const f = fixture()
  const { route_id } = await f.finish()
  let attempts = 0
  f.provider.push = async () => {
    attempts++
    return { status: "slow_down", seconds: attempts === 1 ? 1200 : 1 }
  }
  await f.relay.handle(sender.pub, notice(route_id, 2))
  f.advance(600)
  await f.relay.sweep()
  const file = join(dir, "retry.sqlite")
  await backup(f.relay.db, file)
  f.relay.close()
  const restored = new Relay(file, host, f.provider, new Set([sender.pub]), f.relay.now)
  t.after(() => restored.close())
  for (const [index, wait] of [1200, 60, 120].entries()) {
    f.advance(wait - 1)
    await restored.sweep()
    assert.equal(attempts, index + 1)
    f.advance(1)
    await restored.sweep()
    assert.equal(attempts, index + 2)
  }
  f.advance(600)
  await restored.sweep()
  assert.equal(attempts, 4)
  assert.equal(restored.reconnect(sender.pub), 0)
  await restored.handle(sender.pub, notice(route_id, 2))
  f.advance(600)
  await restored.sweep()
  assert.equal(attempts, 5)
})

test("a refused warning stops without revoking the route or blocking a new deposit", async () => {
  const f = fixture()
  const { route_id } = await f.finish()
  let attempts = 0
  f.provider.push = async () => {
    attempts++
    return { status: "refused" }
  }
  await f.relay.handle(sender.pub, notice(route_id, 2))
  f.advance(600)
  await f.relay.sweep()
  f.advance(601)
  await f.relay.sweep()
  assert.equal(attempts, 1)
  assert.equal(f.relay.reconnect(sender.pub), 0)
  f.provider.push = async () => ({ status: "accepted" })
  assert.equal((await f.relay.handle(sender.pub, notice(route_id))).status, "accepted")
  await f.relay.handle(sender.pub, notice(route_id, 2))
  f.advance(600)
  await f.relay.sweep()
  assert.equal(f.relay.reconnect(sender.pub), 600)
})

test("a late provider delay cannot postpone a replacement warning", async () => {
  const f = fixture()
  const { route_id } = await f.finish()
  const pending = Promise.withResolvers<Outcome>()
  f.provider.push = () => pending.promise
  await f.relay.handle(sender.pub, notice(route_id, 2))
  f.advance(600)
  const sweep = f.relay.sweep()
  f.relay.reconnect(sender.pub)
  await f.relay.handle(sender.pub, notice(route_id, 2))
  pending.resolve({ status: "slow_down", seconds: 3600 })
  await sweep
  f.provider.push = async () => ({ status: "accepted" })
  f.advance(600)
  await f.relay.sweep()
  assert.equal(f.relay.reconnect(sender.pub), 600)
})

test("v1 migration retains the pending warning, sender and registration", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "relay-upgrade-"))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const f = fixture()
  const { route_id } = await f.finish()
  await f.relay.handle(sender.pub, notice(route_id, 2))
  f.relay.db.exec(`ALTER TABLE routes DROP COLUMN expires_at;
    ALTER TABLE routes DROP COLUMN notice_attempts;
    ALTER TABLE routes DROP COLUMN notice_retry;
    PRAGMA user_version=1;`)
  const file = join(dir, "v1.sqlite")
  await backup(f.relay.db, file)
  f.relay.close()
  const restored = new Relay(file, host, f.provider, new Set([sender.pub]), f.relay.now)
  t.after(() => restored.close())
  assert.equal(restored.db.prepare("PRAGMA user_version").get()!.user_version, 4)
  f.advance(600)
  await restored.sweep()
  assert.equal(restored.reconnect(sender.pub), 600)
  assert.equal((await restored.handle(sender.pub, notice(route_id))).status, "accepted")
})

test("retry causes stay in aggregate counts and out of the response", async () => {
  const f = fixture()
  const { route_id } = await f.finish()
  for (const cause of ["provider_429", "provider_5xx", "transport_timeout",
                       "transport_error", "transport_backoff"] as const) {
    f.provider.push = async () => ({ status: "slow_down", seconds: 30, cause })
    assert.deepEqual(await f.relay.handle(sender.pub, notice(route_id)), {
      status: "slow_down", seconds: 30,
    })
    assert.equal(f.relay.totals[cause], 1)
  }
  assert.equal(f.relay.totals.slow_down, 5)
  assert.equal(f.relay.totals.route_limit, 0)
})

for (const platform of ["ios", "android"] as const) {
  test(`${platform} provider scope, expiry, renewal, failures and cleanup`, async (t) => {
    const f = fixture(platform)
    t.after(() => f.relay.close())
    const isApple = platform === "ios"
    const correct = isApple ? scope : fcm
    const wrong = isApple ? fcm : scope
    // Both schemas accept this token, so scope alone must reject the wrong adapter.
    const registration = { token: "ef".repeat(32) }
    assert.equal((await f.call(path, { ...wrong, id }, "POST", sender)).status, 400)
    await f.open()
    assert.equal((await f.call(f.current + "/claim", { ...wrong, registration })).status, 400)
    assert.equal(f.latest(), undefined)
    assert.equal((await f.start()).status, 202)
    assert.equal(f.latest().platform, platform)
    assert.equal(f.latest().transport, correct.transport)
    f.advance(601)
    assert.equal((await f.call(f.current + "/complete", { nonce: f.latest().nonce, blob })).status, 404)
    f.relay.sweep()
    const { route_id, renewal_token } = await f.finish()
    const renew = "/v1/routes/" + route_id + "/registrations"
    const replace = (selected: typeof scope | typeof fcm) =>
      f.call(renew, { ...selected, registration, generation: 1 }, "POST", undefined, renewal_token)
    assert.equal((await replace(wrong)).status, 400)
    const ok = f.provider.challenge
    f.provider.challenge = async () => ({ status: "refused" })
    assert.equal((await replace(correct)).status, 503)
    assert.equal(f.relay.route(sender.pub, route_id)?.generation, 1)
    f.provider.challenge = ok
    const attempt = (await (await replace(correct)).json()) as { attempt: string }
    assert.equal(f.latest().platform, platform)
    const complete = () => f.call(renew + "/" + attempt.attempt + "/complete",
      { nonce: f.latest().nonce, generation: 1 }, "POST", undefined, renewal_token)
    assert.equal((await complete()).status, 204)
    assert.equal((await complete()).status, 404)
    assert.equal(f.relay.route(sender.pub, route_id)?.generation, 2)
    assert.equal(f.relay.route(other.pub, route_id), undefined)
    for (const outcome of [{ status: "accepted" }, { status: "slow_down", seconds: 37 },
                            { status: "refused" }, { status: "gone" }] as const) {
      f.provider.push = async (target: Registration) => {
        assert.deepEqual(target, { ...correct, registration })
        return outcome
      }
      assert.deepEqual(await f.relay.handle(sender.pub, notice(route_id)), outcome)
    }
    assert.equal(f.relay.active(sender.pub), false)
    if (!isApple) {
      assert.throws(() => new Relay("disabled.db", host, f.provider, new Set()), /Android delivery disabled/)
    }
  })
}

test("production enrollment is opt-in and signed for its own host", async (t) => {
  const host = "push.squirrelops.io"
  const disabled = fixture("ios", host)
  const enabled = fixture("ios", host, true)
  t.after(() => { disabled.relay.close(); enabled.relay.close() })
  assert.equal((await disabled.open()).status, 503)
  assert.equal((await disabled.start()).status, 503)
  const mixed = await enabled.call(path, { ...scope, id }, "POST", sender, undefined,
    "push-sandbox.squirrelops.io")
  assert.equal(mixed.status, 404)
  await enabled.finish()
  assert.equal(enabled.relay.active(sender.pub), true)
})

const production = "push.squirrelops.io"
test("self-service needs both switches, sender proof, phone proof and approval", async t => {
  const closed = fixture("ios", production, false, 2, [])
  const pinned = fixture("ios", production, true, 0, [])
  const f = fixture("ios", production, true, 2, [])
  t.after(() => { for (const x of [closed, pinned, f]) x.relay.close() })
  assert.equal((await closed.open()).status, 503)
  assert.equal((await pinned.open()).status, 503)
  assert.throws(() => fixture("ios", host, true, 1))
  assert.equal((await f.call(path, { ...scope, id })).status, 404)
  assert.equal((await f.open()).status, 201)
  assert.equal((await f.call(f.current, undefined, "GET", other)).status, 404)
  assert.equal((await f.start()).status, 202)
  const complete = (nonce: string) => f.call(f.current + "/complete", { nonce, blob })
  assert.equal((await complete("00".repeat(32))).status, 404)
  const response = await complete(f.latest().nonce)
  const result = await response.json() as Record<string,string>
  assert.equal(f.relay.active(sender.pub), false)
  const body = { approved: true, route_id: result.route_id, blob_sha256: sha(blob) }
  assert.equal((await f.call(f.current + "/finish", body, "POST", other)).status, 404)
  assert.equal((await f.call(f.current + "/finish", body, "POST", sender)).status, 204)
  assert.equal(f.relay.active(sender.pub), true)
  assert.equal(f.relay.active(other.pub), false)
  assert.equal((await f.relay.handle(sender.pub, notice(result.route_id, 2))).status, "accepted")
  const url = "/v1/sender/routes/" + result.route_id
  await f.call(url, undefined, "DELETE", other)
  assert.equal(f.relay.active(sender.pub), true)
  assert.equal((await f.call(url, undefined, "DELETE", sender)).status, 204)
  assert.equal((await f.call(url, undefined, "DELETE", sender)).status, 204)
  assert.equal(f.relay.active(sender.pub), false)
  assert.equal(f.relay.db.prepare("SELECT 1 FROM public_routes").get(), undefined)
})

test("last slot is checked at approval even for completed concurrent requests", async t => {
  const f = fixture("ios", production, true, 1, [])
  t.after(() => f.relay.close())
  const second = randomBytes(16).toString("hex")
  const pending = path + "/" + second
  assert.equal((await f.call(path, { ...scope, id: second }, "POST", other)).status, 201)
  assert.equal((await f.call(pending + "/claim", claim)).status, 202)
  const response = await f.call(pending + "/complete", { nonce: f.latest().nonce, blob })
  const data = await response.json() as Record<string,string>
  const first = await f.finish()
  const approve = () => f.call(pending + "/finish",
    { approved: true, route_id: data.route_id, blob_sha256: sha(blob) }, "POST", other)
  assert.equal((await approve()).status, 429)
  assert.equal(f.relay.active(other.pub), false)
  assert.equal((await f.call(path, { ...scope, id }, "POST", other)).status, 429)
  await f.call("/v1/routes/" + first.route_id, undefined, "DELETE", undefined, first.deletion_token)
  assert.equal((await approve()).status, 204)
})

test("closing signups preserves approved public routes but never converts removed pinned keys", async t => {
  const dir = mkdtempSync(join(tmpdir(), "relay-public-"))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  for (const pinned of [true, false]) {
    const f = fixture("ios", production, true, 5, pinned ? [sender.pub] : [])
    const data = await f.finish()
    const file = join(dir, String(pinned))
    await backup(f.relay.db, file)
    f.relay.close()
    const restored = new Relay(file, production, f.provider, new Set(), f.relay.now, false, 0)
    assert.equal(restored.active(sender.pub), !pinned)
    assert.equal((await restored.handle(sender.pub, notice(data.route_id, 2))).status,
      pinned ? "refused" : "accepted")
    restored.close()
  }
})

test("production challenge budget follows token across invitations", async t => {
  const f = fixture("ios", production, true, 2, [])
  t.after(() => f.relay.close())
  for (let i = 0; i < 3; i++) {
    const next = randomBytes(16).toString("hex")
    assert.equal((await f.call(path, { ...scope, id: next }, "POST", key())).status, 201)
    for (let j = 0; j < 3; j++)
      assert.equal((await f.call(path + "/" + next + "/claim", claim)).status, i === 2 ? 429 : 202)
  }
})

test("offline recovery preserves approved identities, quotas and replay protection only", async t => {
  const dir = mkdtempSync(join(tmpdir(), "relay-recover-"))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const f = fixture("ios", production, true, 5, [])
  const {route_id} = await f.finish()
  const old = join(dir,"raw"), current = join(dir,"current")
  await backup(f.relay.db, old)
  const db = f.relay.db
  const now = Math.floor(Date.now()/1000)
  db.prepare("INSERT INTO pushes VALUES(?,?)").run(route_id, now)
  db.prepare("INSERT INTO nonces VALUES(?,?,?)").run(sender.pub,"a".repeat(32),now+600)
  await backup(db,current)
  f.relay.close()
  const out = join(dir,"recovered")
  assert.throws(() => recover(old,out,old))
  assert.deepEqual(recover(old,out,current), {retained:1,discarded:0,missing:0})
  assert.throws(() => recover(old,out,current))
  const restored = new Relay(join(out,"production.sqlite"),production,f.provider,new Set())
  assert.ok(restored.active(sender.pub))
  for (const table of ["changes","enrollments"])
    assert.equal(restored.db.prepare("SELECT 1 FROM "+table).get(), undefined)
  assert.ok(restored.db.prepare("SELECT 1 FROM pushes").get())
  assert.ok(restored.db.prepare("SELECT 1 FROM nonces WHERE nonce=?").get("a".repeat(32)))
  restored.close()
  const sandbox = fixture()
  const bad = join(dir,"sandbox")
  await backup(sandbox.relay.db,bad)
  sandbox.relay.close()
  assert.throws(() => recover(bad,join(dir,"wrong")))
  assert.throws(() => recover(old,join(dir,"wrong"),bad))
})

// Exercise the proposed launch ceiling on loopback. Synthetic PROXY addresses
// model separate homes behind the Fly edge. No provider or internet traffic.
test("100 independently signed public senders receive fixed 64-byte acknowledgments", { timeout: 30000 }, async t => {
  let clock = 0
  const f = fixture("ios", production, true, 100, [])
  const server = connectServer(f.relay, true, () => clock)
  const sockets: WebSocket[] = []
  t.after(() => {
    for (const ws of sockets) ws.terminate()
    server.close()
    f.relay.close()
  })
  server.listener.listen(0, "127.0.0.1")
  await once(server.listener, "listening")
  const {port} = server.listener.address() as {port:number}
  const send = async (ws: WebSocket, packet: Buffer) => {
    const answer = once(ws,"message")
    ws.send(packet)
    const [ack] = await answer
    assert.equal(ack.length,64)
    assert.equal(ack.readBigUInt64BE(1),packet.readBigUInt64BE(1))
  }
  const enroll = async (i: number) => {
    const owner = key()
    const route = randomBytes(16).toString("hex")
    f.relay.db.prepare("INSERT INTO routes(id,sender,target,deletion,renewal,expires_at) VALUES(?,?,?,?,?,?)")
      .run(route, owner.pub, "fixture", "a".repeat(64), "b".repeat(64), f.relay.now()+86400)
    f.relay.db.prepare("INSERT INTO public_routes VALUES(?)").run(route)
    const ws = new WebSocket("ws://127.0.0.1:" + port + "/v1/beat", {
      headers: {Host: production}, perMessageDeflate:false,
      createConnection: () => {
        const connection = createConnection(port, "127.0.0.1")
        connection.write("PROXY TCP4 192.0.2." + (i+1) + " 198.51.100.1 50000 443\r\n")
        return connection
      },
    })
    sockets.push(ws)
    const [challenge] = await once(ws,"message")
    const sig = owner.signature(Buffer.concat([Buffer.from("squirrelops-beat/1"),challenge.subarray(0,32)]))
    await send(ws, frame(16,1,Buffer.concat([Buffer.from(owner.pub,"hex"),sig])))
  }
  await Promise.all(Array.from({length:100}, (_,i) => enroll(i)))
  for (let sequence=2; sequence<=11; sequence++) {
    clock += 10000
    await Promise.all(sockets.map(ws => send(ws,frame(0,sequence))))
  }
  assert.equal(f.relay.totals.frames,1100)
  assert.throws(() => f.relay.checkCapacity(key().pub))
  f.relay.pauseEnrollment()
  assert.equal((await f.open()).status,503)
  // A last route removal terminates even an idle, authenticated sender.
  f.relay.db.exec("DELETE FROM routes")
  clock += 10000
  const stopped = sockets.map(ws => once(ws,"close"))
  for (const ws of sockets) ws.send(frame(0,12))
  await Promise.all(stopped)
})

test("replication preflight and outage pause new approvals without disabling delivery", async t => {
  const f = fixture("ios", production, true, 4, [])
  const closed = fixture("ios", production, false, 4, [])
  t.after(() => { f.relay.close(); closed.relay.close() })
  const synced = f.relay.waitForReplica()
  assert.equal((await f.open()).status, 503)
  synced()
  const current = await f.finish()
  assert.equal((await f.open()).status, 201)
  const late = f.relay.waitForReplica()
  f.relay.pauseEnrollment()
  late()
  assert.equal((await f.start()).status, 503)
  assert.equal((await f.relay.handle(sender.pub, notice(current.route_id, 2))).status, "accepted")
  closed.relay.waitForReplica()()
  assert.equal((await closed.open()).status, 503)
})

test("abandoned routes expire even before the sweep and no longer occupy a public slot", async t => {
  const f = fixture("ios", production, true, 1, [])
  t.after(() => f.relay.close())
  const receipt = await f.finish()
  const db = f.relay.db
  const deadline = () => Number(db.prepare("SELECT expires_at FROM routes").get()?.expires_at)
  const initial = deadline()
  assert.ok(initial >= f.relay.now()+30*86400 && initial < f.relay.now()+30*86400+3600)
  f.advance(20*86400)
  f.relay.touch(sender.pub)
  assert.equal(deadline(), initial + 20*86400)
  f.advance(deadline() - f.relay.now() - 1)
  const renewal = () => f.call("/v1/routes/"+receipt.route_id+"/registrations",
    {...claim, generation:1}, "POST", undefined, receipt.renewal_token)
  assert.equal((await renewal()).status, 202)
  assert.equal(f.relay.active(sender.pub), true)
  f.advance(1)
  assert.equal((await renewal()).status, 404)
  f.relay.touch(sender.pub)
  assert.equal(f.relay.active(sender.pub), false)
  assert.equal((await f.relay.handle(sender.pub, notice(receipt.route_id))).status, "refused")
  assert.equal((await f.call(path, { ...scope, id }, "POST", other)).status, 201)
  for (const table of ["routes","changes","public_routes","pushes"])
    assert.equal(db.prepare("SELECT 1 FROM "+table).get(), undefined)
})

test("restart and recovery cannot extend the authoritative expiry", async t => {
  const dir = mkdtempSync(join(tmpdir(), "relay-expiry-"))
  const f = fixture("ios", production, true, 4, [])
  t.after(() => { f.relay.close(); rmSync(dir, {recursive:true, force:true}) })
  await f.finish()
  const old = join(dir, "raw"), active = join(dir,"active"), expired = join(dir,"expired")
  await backup(f.relay.db, old)
  const until = Math.floor(Date.now()/1000)+3600
  f.relay.db.prepare("UPDATE routes SET expires_at=?").run(until)
  await backup(f.relay.db, active)
  f.relay.db.prepare("UPDATE routes SET expires_at=1").run()
  await backup(f.relay.db, expired)
  const out = join(dir, "out")
  assert.equal(recover(old,out,active).retained, 1)
  assert.equal(recover(old,join(dir,"discarded"),expired).retained, 0)
  const open = (now: number) => new Relay(join(out,"production.sqlite"),production,
    f.provider,new Set(),() => now)
  const first = open(until-1)
  assert.ok(first.active(sender.pub))
  first.close()
  const second = open(until)
  assert.equal(second.db.prepare("SELECT 1 FROM routes").get(), undefined)
  second.close()
})

test("sender cleanup cancels its pending approval and a late finish cannot revive it", async t => {
  const f = fixture()
  t.after(() => f.relay.close())
  assert.equal((await f.open()).status, 201)
  assert.equal((await f.start()).status, 202)
  const completed = await f.call(f.current + "/complete", { nonce: f.latest().nonce, blob })
  assert.equal(completed.status, 201)
  const { route_id } = await completed.json() as { route_id: string }
  const remove = (owner: typeof sender) =>
    f.call("/v1/sender/routes/" + route_id, undefined, "DELETE", owner)
  assert.equal((await remove(other)).status, 204)
  assert.equal((await f.call(f.current, undefined, "GET", sender)).status, 200)
  assert.equal((await remove(sender)).status, 204)
  const approval = { route_id, blob_sha256: sha(blob), approved: true }
  assert.equal((await f.call(f.current + "/finish", approval, "POST", sender)).status, 404)
  assert.equal(f.relay.route(sender.pub, route_id), undefined)
  assert.equal((await remove(sender)).status, 204)
})
