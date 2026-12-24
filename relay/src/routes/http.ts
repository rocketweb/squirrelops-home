import { Hono } from "hono"
import { z } from "zod"
import { registration, request, validSignature } from "../services/push.ts"
import { liveHost } from "../environment.ts"
import { expiryAfter, Relay, Failure, randomID, digest, matches } from "../services/relay.ts"

const hex = (bytes: number) => z.string().regex(new RegExp("^[0-9a-f]{" + bytes * 2 + "}$"))
const id = hex(16)
const generation = z.number().int().positive().max(2147483647)
const path = "/v1/enrollments"
const route = "/v1/routes/:id"
const absent = () => new Response(null, { status: 404 })

export function createRoutes(relay: Relay) {
  const db = relay.db
  const targetSchema = relay.platform === "ios" ? registration.options[0] : registration.options[1]
  const enrollment = targetSchema.omit({ registration: true }).extend({ id })
  const renewal = targetSchema.extend({ generation })
  const challenge = relay.platform === "ios"
    ? { v: 1, platform: "ios", transport: "apns_relay" } as const
    : { v: 1, platform: "android", transport: "fcm_relay" } as const
  const app = new Hono<{ Bindings: { source: string }; Variables: { sender: string; body: unknown } }>()
  app.onError((err, c) =>
    c.body(null, err instanceof Failure ? err.status : err instanceof z.ZodError ? 400 : 503),
  )
  app.notFound(absent)
  app.get("/health", (c) => {
    db.prepare("SELECT 1 FROM routes LIMIT 1").get()
    return c.body(null, 200)
  })
  app.use("/v1/*", async (c, next) => {
    c.header("Cache-Control", "no-store")
    const req = c.req
    if (req.header("host") !== relay.host || new URL(req.url).search || !c.env.source)
      throw new Failure()
    relay.limit("requests:" + c.env.source, 180, 60)
    // Read the exact signed bytes, including chunked uploads. Never reconstruct
    // a Request from the Node adapter for bodyless DELETE or GET messages.
    if (Number(req.header("content-length")) > 8192) return c.body(null, 413)
    const reader = req.raw.body?.getReader()
    const parts: Uint8Array[] = []
    let size = 0
    if (reader) {
      for (;;) {
        const chunk = await reader.read()
        if (chunk.done) break
        size += chunk.value.byteLength
        if (size > 8192) {
          void reader.cancel().catch(() => {})
          return c.body(null, 413)
        }
        parts.push(chunk.value)
      }
    }
    const raw = Buffer.concat(parts, size)
    if (req.method === "POST" && req.header("content-type")?.split(";")[0] !== "application/json")
      return c.body(null, 415)
    if (req.method !== "POST" && raw.length) return c.body(null, 400)
    if (req.path === path || req.path.endsWith("/finish") || req.method === "GET" ||
        req.method === "DELETE" && req.path.startsWith("/v1/sender/")) {
      const sender = req.header("x-so-key") ?? ""
      const time = req.header("x-so-time") ?? ""
      const nonce = req.header("x-so-nonce") ?? ""
      const sig = req.header("x-so-signature") ?? ""
      if (
        !/^0[23][0-9a-f]{64}$/.test(sender) ||
        (!relay.allowed.has(sender) && relay.host !== liveHost) ||
        !/^[0-9]{10}$/.test(time) ||
        Math.abs(+time - relay.now()) > 300 ||
        !hex(16).safeParse(nonce).success ||
        !hex(64).safeParse(sig).success ||
        !validSignature(
          Buffer.from(sender, "hex"),
          request(relay.host, req.method, req.path, +time, Buffer.from(nonce, "hex"), raw),
          Buffer.from(sig, "hex"),
        )
      )
        throw new Failure()
      if (!relay.allowed.has(sender)) {
        // Unknown keys may only start an opt-in invitation, inspect or
        // finish their own request, or reconcile their own route IDs.
        const own = req.path.match(/^\/v1\/enrollments\/([0-9a-f]{32})(?:\/finish)?$/)
        if (req.path === path) {
          relay.checkCapacity(sender)
        } else if (own) {
          if (relay.invite(own[1]).sender !== sender) throw new Failure()
        } else if (!/^\/v1\/sender\/routes\/[0-9a-f]{32}$/.test(req.path)) {
          throw new Failure()
        }
        relay.limit("public:signed", 1200, 60)
      }
      if (
        !db.prepare("INSERT OR IGNORE INTO nonces VALUES(?,?,?)").run(sender, nonce, relay.now() + 601)
          .changes
      )
        throw new Failure()
      c.set("sender", sender)
    }
    if (raw.length) {
      try {
        c.set("body", JSON.parse(new TextDecoder("utf8", { fatal: true }).decode(raw)))
      } catch {
        return c.body(null, 400)
      }
    }
    await next()
  })
  app.post(path, (c) => {
    if (!relay.enrollment) throw new Failure(503)
    const input = enrollment.parse(c.get("body"))
    relay.limit("open:" + c.env.source, 30, 3600)
    const sender = c.get("sender")
    relay.clean()
    const count = db
      .prepare("SELECT count(*) AS total,count(*) FILTER (WHERE sender=?) AS own FROM enrollments")
      .get(sender)!
    if (Number(count.total) >= 256 || Number(count.own) >= 5) throw new Failure(429)
    const expires = relay.now() + 600
    if (
      !db
        .prepare("INSERT OR IGNORE INTO enrollments(id,sender,expiry) VALUES(?,?,?)")
        .run(input.id, sender, expires).changes
    )
      throw new Failure()
    return c.json({ expires_at: expires }, 201)
  })
  app.post(path + "/:id/claim", async (c) => {
    if (!relay.enrollment) throw new Failure(503)
    const item = relay.invite(id.parse(c.req.param("id")))
    relay.checkCapacity(item.sender)
    if (item.route) throw new Failure()
    if (item.attempts >= 3) throw new Failure(429)
    const target = targetSchema.parse(c.get("body"))
    relay.limitChallenge(target)
    const nonce = randomID(32)
    db.prepare("UPDATE enrollments SET attempts=attempts+1,target=?,challenge=? WHERE id=?").run(
      JSON.stringify(target),
      digest(nonce),
      item.id,
    )
    const result = await relay.provider.challenge(target, {
      ...challenge,
      nonce,
      id: item.id,
      expires_at: item.expiry,
    })
    if (result.status !== "accepted") {
      db.prepare("UPDATE enrollments SET challenge=NULL,target=NULL WHERE id=? AND challenge=?").run(
        item.id,
        digest(nonce),
      )
      throw new Failure(503)
    }
    return c.body(null, 202)
  })
  app.post(path + "/:id/complete", (c) => {
    if (!relay.enrollment) throw new Failure(503)
    const item = relay.invite(id.parse(c.req.param("id")))
    relay.checkCapacity(item.sender)
    const input = z
      .strictObject({ nonce: hex(32), blob: z.string().regex(/^(?:[0-9a-f]{2}){29,2048}$/) })
      .parse(c.get("body"))
    if (!matches(input.nonce, item.challenge) || item.route) throw new Failure()
    const result = {
      route_id: randomID(),
      deletion_token: randomID(32),
      renewal_token: randomID(32),
      generation: 1,
    }
    db.prepare(
      "UPDATE enrollments SET route=?,blob=?,challenge=NULL,deletion=?,renewal=? WHERE id=?",
    ).run(
      result.route_id,
      input.blob,
      digest(result.deletion_token),
      digest(result.renewal_token),
      item.id,
    )
    return c.json(result, 201)
  })
  app.get(path + "/:id", (c) => {
    const item = relay.invite(id.parse(c.req.param("id")))
    if (item.sender !== c.get("sender")) throw new Failure()
    return c.json({ expires_at: item.expiry, route_id: item.route, blob: item.blob })
  })
  app.post(path + "/:id/finish", (c) => {
    const item = relay.invite(id.parse(c.req.param("id")))
    if (item.sender !== c.get("sender")) throw new Failure()
    const data = z
      .strictObject({ approved: z.boolean(), route_id: id.nullable(), blob_sha256: hex(32).nullable() })
      .parse(c.get("body"))
    if (data.route_id !== item.route || data.blob_sha256 !== (item.blob ? digest(item.blob) : null))
      throw new Failure()
    relay.transaction(() => {
      if (data.approved) {
        if (!relay.enrollment) throw new Failure(503)
        if (!item.route || !item.blob) throw new Failure()
        relay.checkCapacity(item.sender)
        if (
          Number(db.prepare("SELECT count(*) AS n FROM routes WHERE sender=? AND expires_at>?").get(item.sender, relay.now())!.n) >= 8
        )
          throw new Failure(429)
        db.prepare(
          "INSERT INTO routes(id,sender,target,deletion,renewal,expires_at) SELECT route,sender,target,deletion,renewal,? FROM enrollments WHERE id=?",
        ).run(expiryAfter(relay.now()), item.id)
        if (!relay.allowed.has(item.sender))
          db.prepare("INSERT INTO public_routes(id) VALUES(?)").run(item.route)
        relay.touch(item.sender)
      }
      db.prepare("DELETE FROM enrollments WHERE id=?").run(item.id)
    })
    return c.body(null, 204)
  })
  const authorize = (input: string, header?: string, remove = false) => {
    const row = db
      .prepare("SELECT generation,deletion,renewal FROM routes WHERE id=? AND expires_at>?")
      .get(id.parse(input), relay.now())
    const token = header?.match(/^Bearer ([0-9a-f]{64})$/)?.[1]
    if (!row || !token || !matches(token, String(remove ? row.deletion : row.renewal)))
      throw new Failure()
    return Number(row.generation)
  }
  // Independent of the beat. Never reveal whether another sender owns this id.
  const ownedRoute = "/v1/sender/routes/:id"
  app.get(ownedRoute, (c) => {
    const sender = c.get("sender")
    if (!sender) throw new Failure()
    return c.json({ active: !!relay.route(sender, id.parse(c.req.param("id"))) })
  })
  app.delete(ownedRoute, (c) => {
    const sender = c.get("sender")
    if (!sender) throw new Failure()
    const rid = id.parse(c.req.param("id"))
    relay.transaction(() => {
      // A cancelled approval may still be in transit. Retire either state
      // under the same sender before acknowledging the sensor's cleanup.
      db.prepare("DELETE FROM enrollments WHERE sender=? AND route=?").run(sender, rid)
      db.prepare("DELETE FROM routes WHERE sender=? AND id=?").run(sender, rid)
    })
    return c.body(null, 204)
  })
  app.delete(route, (c) => {
    const rid = id.parse(c.req.param("id"))
    const pending = db.prepare("SELECT deletion FROM enrollments WHERE route=?").get(rid)
    if (pending) {
      const token = c.req.header("authorization")?.match(/^Bearer ([0-9a-f]{64})$/)?.[1]
      if (!token || !matches(token, String(pending.deletion))) throw new Failure()
      db.prepare("DELETE FROM enrollments WHERE route=?").run(rid)
      return c.body(null, 204)
    }
    authorize(rid, c.req.header("authorization"), true)
    db.prepare("DELETE FROM routes WHERE id=?").run(rid)
    return c.body(null, 204)
  })
  app.post(route + "/registrations", async (c) => {
    const rid = id.parse(c.req.param("id"))
    const version = authorize(rid, c.req.header("authorization"))
    const { generation: expected, ...target } = renewal.parse(c.get("body"))
    // The previous completion may have committed before its response was lost.
    // Only the authenticated renewal client can reconcile a single missed step.
    if (expected + 1 === version) return c.json({ generation: version }, 409)
    if (expected !== version) throw new Failure()
    relay.limit("replace:" + rid, 3, 600)
    relay.limitChallenge(target)
    const attempt = randomID(),
      nonce = randomID(32),
      expiry = relay.now() + 600
    db.prepare("INSERT OR REPLACE INTO changes VALUES(?,?,?,?,?,?)").run(
      rid,
      attempt,
      version,
      JSON.stringify(target),
      digest(nonce),
      expiry,
    )
    const result = await relay.provider.challenge(target, {
      ...challenge,
      nonce,
      id: rid,
      attempt,
      generation: version,
      expires_at: expiry,
    })
    if (result.status !== "accepted") {
      db.prepare("DELETE FROM changes WHERE id=? AND attempt=?").run(rid, attempt)
      throw new Failure(503)
    }
    return c.json({ attempt }, 202)
  })
  app.post(route + "/registrations/:attempt/complete", (c) => {
    const rid = id.parse(c.req.param("id"))
    const version = authorize(rid, c.req.header("authorization"))
    const input = z.strictObject({ nonce: hex(32), generation }).parse(c.get("body"))
    const row = db
      .prepare("SELECT * FROM changes WHERE id=? AND attempt=? AND generation=? AND expiry>?")
      .get(rid, id.parse(c.req.param("attempt")), version, relay.now())
    if (!row || input.generation !== version || !matches(input.nonce, String(row.challenge)))
      throw new Failure()
    relay.transaction(() => {
      db.prepare("UPDATE routes SET target=?,generation=generation+1 WHERE id=?").run(row.target, rid)
      db.prepare("DELETE FROM changes WHERE id=?").run(rid)
    })
    return c.body(null, 204)
  })
  return app
}
