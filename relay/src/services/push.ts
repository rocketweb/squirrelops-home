import { createHash, createPublicKey, ECDH, verify } from "node:crypto"
import { z } from "zod"

export const registration = z.discriminatedUnion("platform", [
  z.strictObject({
    v: z.literal(1),
    platform: z.literal("ios"),
    transport: z.literal("apns_relay"),
    registration: z.strictObject({ token: z.string().regex(/^(?:[0-9a-f]{2}){1,256}$/) }),
  }),
  z.strictObject({
    v: z.literal(1),
    platform: z.literal("android"),
    transport: z.literal("fcm_relay"),
    registration: z.strictObject({ token: z.string().regex(/^[!-~]{1,4096}$/) }),
  }),
])
export type Registration = z.infer<typeof registration>

export function validSignature(sender: Buffer, message: Buffer, signature: Buffer): boolean {
  if (sender.length !== 33 || signature.length !== 64) return false
  try {
    const point = ECDH.convertKey(sender, "prime256v1", undefined, undefined, "uncompressed")
    const key = createPublicKey({
      format: "jwk",
      key: {
        kty: "EC",
        crv: "P-256",
        x: point.subarray(1, 33).toString("base64url"),
        y: point.subarray(33).toString("base64url"),
      },
    })
    return verify("sha256", message, { key, dsaEncoding: "ieee-p1363" }, signature)
  } catch {
    return false
  }
}

export function request(
  host: string,
  method: string,
  path: string,
  time: number,
  nonce: Buffer,
  body: Buffer,
) {
  return Buffer.from(
    [
      "squirrelops-relay-req/1",
      host,
      method,
      path,
      String(time),
      nonce.toString("hex"),
      createHash("sha256").update(body).digest("hex"),
    ].join("\n"),
  )
}

// The caller supplies a route loaded by (authenticated sender, route ID).
export function readPush(data: Buffer, sequence: bigint, sender: Buffer, route: Buffer, now: number) {
  if (
    data.length !== 1280 ||
    data[0] !== 1 ||
    sequence <= 1n ||
    data.readBigUInt64BE(1) !== sequence ||
    !data.subarray(9, 25).equals(route) ||
    data[25] > 1 ||
    data.readUInt32BE(42) <= now
  ) {
    throw new Error("invalid frame")
  }
  const sealed = data.subarray(46, 1118)
  const sig = data.subarray(1118, 1182)
  const signed = Buffer.concat([Buffer.from("squirrelops-push-msg/1"), route, sealed])
  if (!validSignature(sender, signed, sig)) throw new Error("invalid signature")
  return {
    urgent: data[25] === 1,
    collapse: data.subarray(26, 42).toString("hex"),
    expires: data.readUInt32BE(42),
    so: { v: 1, r: route.toString("base64"), c: sealed.toString("base64"), s: sig.toString("base64") },
  }
}

export type Notice = ReturnType<typeof readPush>

export function appleBody(notice: Notice) {
  return {
    aps: {
      alert: { title: "SquirrelOps", body: "Open SquirrelOps to check your sensor." },
      "mutable-content": 1,
      "interruption-level": notice.urgent ? "time-sensitive" : "active",
    },
    so: notice.so,
  }
}

// FCM data contract for the test adapter. There is no production FCM sender.
export function androidData(notice: Notice) {
  return { ...notice.so, v: "1" }
}
