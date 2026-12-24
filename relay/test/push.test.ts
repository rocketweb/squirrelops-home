import assert from "node:assert/strict"
import { generateKeyPairSync, verify } from "node:crypto"
import { readFileSync } from "node:fs"
import { test } from "node:test"
import { CipherSuite, HkdfSha256 } from "@hpke/core"
import { DhkemX25519HkdfSha256 } from "@hpke/dhkem-x25519"
import { Chacha20Poly1305 } from "@hpke/chacha20poly1305"
import {
  registration,
  readPush,
  appleBody,
  androidData,
  request,
  validSignature,
} from "../src/services/push.ts"
import { AppleProvider, result, type Post } from "../src/apns/provider.ts"

const v = JSON.parse(readFileSync(new URL("../../wire/vectors/v1.json", import.meta.url), "utf8"))
const bytes = (field: string) => Buffer.from(v[field], "hex")
const sender = bytes("sender")
const ios = { v: 1, platform: "ios", transport: "apns_relay", registration: { token: "af".repeat(32) } }
const android = {
  v: 1,
  platform: "android",
  transport: "fcm_relay",
  registration: { token: "fake:abc-1" },
}
const push = () => readPush(bytes("frame"), 2n, sender, bytes("route"), 1800000000)

test("registration scope and fixed provider destination", () => {
  for (const entry of [ios, android]) {
    assert.ok(registration.safeParse(entry).success)
    assert.ok(!registration.safeParse({ ...entry, topic: "other" }).success)
    assert.ok(!registration.safeParse({ ...entry, registration: { token: "" } }).success)
  }
  assert.ok(!registration.safeParse({ ...ios, transport: "fcm_relay" }).success)
  assert.ok(!registration.safeParse({ ...android, platform: "ios" }).success)
})

test("Python signed request binds the exact host, method, path, nonce and body", () => {
  const make = (host: string) =>
    request(host, "POST", "/v1/enrollments", 1800000000, bytes("route"), bytes("body"))
  assert.deepEqual(make("relay.example"), bytes("signed"))
  assert.ok(validSignature(sender, make("relay.example"), bytes("request_signature")))
  assert.ok(!validSignature(sender, make("other.example"), bytes("request_signature")))
})

test("the signed Python push opens with independent HPKE and renders only generic APNs text", async () => {
  const notice = push()
  const payload = appleBody(notice)
  assert.ok(!JSON.stringify(payload).includes(v.alert.title))
  assert.equal(payload.aps["mutable-content"], 1)
  assert.equal(payload.so.c, bytes("cipher").toString("base64"))
  assert.equal(payload.so.s, bytes("signature").toString("base64"))
  assert.deepEqual(androidData(notice), { ...payload.so, v: "1" })
  const suite = new CipherSuite({
    kem: new DhkemX25519HkdfSha256(),
    kdf: new HkdfSha256(),
    aead: new Chacha20Poly1305(),
  })
  const raw = (x: Buffer) => new Uint8Array(x).buffer
  const ciphertext = bytes("cipher")
  const recipient = await suite.createRecipientContext({
    recipientKey: await suite.kem.deserializePrivateKey(raw(bytes("device"))),
    enc: raw(ciphertext.subarray(0, 32)),
    info: raw(Buffer.concat([Buffer.from("squirrelops-push/1"), bytes("route")])),
  })
  assert.deepEqual(Buffer.from(await recipient.open(raw(ciphertext.subarray(32)))), bytes("padded"))
})

test("reject sequence, route, expiry, signature, ciphertext and length errors", () => {
  const parse = (frame: Buffer) => readPush(frame, 2n, sender, bytes("route"), 1800000000)
  for (const offset of [0, 8, 9, 47, 1160]) {
    const frame = bytes("frame")
    frame[offset] ^= 1
    assert.throws(() => parse(frame))
  }
  assert.throws(() => parse(bytes("frame").subarray(0, 1279)))
  assert.throws(() => readPush(bytes("frame"), 2n, sender, bytes("route"), 1900000000))
})

test("fake APNs verifies ES256, cache lifetime, destination and no Android dispatch", async () => {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" })
  let now = 1800000000
  const tokens: string[] = []
  const send: Post = async (headers, body) => {
    assert.equal(headers["apns-topic"], "io.squirrelops.iphone")
    assert.equal(headers[":path"], "/3/device/" + ios.registration.token)
    assert.deepEqual(JSON.parse(body), appleBody(push()))
    const jwt = headers.authorization.slice(7)
    const [header, claims, sig] = jwt.split(".")
    assert.ok(
      verify(
        "sha256",
        Buffer.from(header + "." + claims),
        { key: publicKey, dsaEncoding: "ieee-p1363" },
        Buffer.from(sig, "base64url"),
      ),
    )
    tokens.push(jwt)
    return { status: "accepted" }
  }
  const apple = new AppleProvider(
    {
      environment: "sandbox",
      team: "FIXTURE123",
      kid: "FIXTURE456",
      key: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    },
    send,
    () => now,
  )
  for (const delta of [0, 2399, 1]) {
    now += delta
    assert.equal((await apple.push(registration.parse(ios), push())).status, "accepted")
  }
  assert.equal(tokens[0], tokens[1])
  assert.notEqual(tokens[1], tokens[2])
  assert.equal((await apple.push(registration.parse(android), push())).status, "refused")
  assert.equal(tokens.length, 3)
})

test("provider responses have bounded retry behavior", () => {
  assert.equal(result(410).status, "gone")
  for (const reason of ["BadDeviceToken", "DeviceTokenNotForTopic", "BadTopic"]) {
    assert.equal(result(400, reason).status, "refused")
  }
  assert.equal(result(403).status, "refused")
  assert.deepEqual(result(500), { status: "slow_down", seconds: 60, cause: "provider_5xx" })
  assert.deepEqual(result(502, "", "180"), { status: "slow_down", seconds: 180, cause: "provider_5xx" })
  assert.equal(result(503).status, "slow_down")
  assert.deepEqual(result(429, "", "999999"), { status: "slow_down", seconds: 3600, cause: "provider_429" })
})
