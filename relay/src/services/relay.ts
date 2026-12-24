import { liveHost } from "../environment.ts"
import { createHash, randomBytes, timingSafeEqual } from "node:crypto"
import { DatabaseSync } from "node:sqlite"
import type { AppleProvider, Outcome } from "../apns/provider.ts"
import { readPush, registration, type Registration } from "./push.ts"

type Provider = Pick<AppleProvider, "push" | "challenge" | "check"> & {
  readonly platform?: Registration["platform"]
}
export const randomID = (n = 16) => randomBytes(n).toString("hex")
export const digest = (value: string) =>
  createHash("sha256").update(Buffer.from(value, "hex")).digest("hex")
export function matches(token: string, hash: string) {
  return (
    /^[a-f0-9]{64}$/.test(token) &&
    !!hash &&
    timingSafeEqual(Buffer.from(digest(token)), Buffer.from(hash))
  )
}
export class Failure extends Error {
  status: 404 | 429 | 503
  constructor(status: 404 | 429 | 503 = 404) {
    super("unavailable")
    this.status = status
  }
}
type Invitation = {
  id: string
  sender: string
  expiry: number
  attempts: number
  challenge: string
  target: string
  blob: string
  route: string
}
export type Route = {
  id: string
  sender: string
  target: string
  generation: number
  deletion: string
  renewal: string
  held: string | null
  after_s: number
  delivered: number
  notice_expiry: number
  notice_attempts: number
  notice_retry: number
}

// Keep one coarse deadline per route. Only sensor contact or initial
// approval extends it. A busy sensor causes at most one lease write per hour.
export function expiryAfter(now: number) {
  return Math.ceil(now / 3600) * 3600 + 30 * 86400
}

export class Relay {
  readonly db: DatabaseSync
  readonly host: string
  private accepting: boolean
  private waiting = false
  get enrollment() { return this.accepting && !this.waiting }
  pauseEnrollment() { this.accepting = false }
  waitForReplica() {
    this.waiting = true
    return () => { this.waiting = false }
  }
  readonly publicLimit: number
  readonly provider: Provider
  readonly platform: Registration["platform"]
  readonly allowed: ReadonlySet<string>
  readonly now: () => number
  private last = new Map<string, number>()
  private pending = new Set<string>()
  private limits = new Map<string, number[]>()
  private start: number
  readonly totals = {
    frames: 0, accepted: 0, gone: 0, refused: 0, slow_down: 0, absence: 0,
    route_limit: 0, provider_429: 0, provider_5xx: 0, transport_timeout: 0,
    transport_error: 0, transport_backoff: 0, unspecified: 0,
  }
  constructor(
    file: string,
    host: string,
    provider: Provider,
    allowed: ReadonlySet<string>,
    now = () => Math.floor(Date.now() / 1000),
    enrollment = host !== liveHost,
    publicLimit = 0,
  ) {
    this.host = host
    if (!Number.isInteger(publicLimit) || publicLimit < 0 || publicLimit > 100 ||
        (publicLimit && (host !== liveHost || provider.platform === "android")))
      throw new Error("Invalid public enrollment scope")
    this.publicLimit = publicLimit
    this.accepting = enrollment
    // Deployment scope comes from the adapter, never the request. FCM is
    // exercised only with an isolated in-memory provider until certified.
    this.platform = provider.platform ?? "ios"
    if (this.platform !== "ios" && file !== ":memory:") throw new Error("Android delivery disabled")
    this.provider = provider
    this.allowed = allowed
    this.now = now
    this.start = now()
    this.db = new DatabaseSync(file)
    // A renamed sandbox backup must never become a production token store.
    // Existing sandbox stores have application_id zero. Claim only an empty
    // new database for production. Reject a production backup in sandbox.
    const liveID = 0x534f5052
    const id = this.db.prepare("PRAGMA application_id").get()!.application_id
    const fresh = !this.db.prepare("SELECT 1 FROM sqlite_schema LIMIT 1").get()
    if (host === liveHost && fresh && id === 0) {
      this.db.exec("PRAGMA application_id=" + liveID)
    } else if (id !== (host === liveHost ? liveID : 0)) {
      this.db.close()
      throw new Error("Relay database environment mismatch")
    }
    this.db.exec(
      "PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA secure_delete=ON; PRAGMA busy_timeout=2000",
    )
    const version = this.db.prepare("PRAGMA user_version").get()!.user_version
    if (version === 0) this.db.exec(migration)
    if (version === 0 || version === 1) this.db.exec(noticeRetries)
    else if (version !== 2 && version !== 3 && version !== 4) throw new Error("unknown database version")
    if (Number(version) < 4) this.transaction(() => {
      if (Number(version) < 3) this.db.exec(admission)
      // Give existing installations a full grace period exactly once.
      this.db.exec("ALTER TABLE routes ADD COLUMN expires_at INTEGER NOT NULL DEFAULT 0")
      this.db.prepare("UPDATE routes SET expires_at=?").run(expiryAfter(this.start))
      this.db.exec("PRAGMA user_version=4")
    })
    this.clean()
  }

  close() {
    this.db.close()
  }
  transaction<T>(work: () => T) {
    this.db.exec("BEGIN IMMEDIATE")
    try {
      const result = work()
      this.db.exec("COMMIT")
      return result
    } catch (error) {
      this.db.exec("ROLLBACK")
      throw error
    }
  }

  limit(key: string, max: number, period: number) {
    const now = this.now()
    const times = (this.limits.get(key) ?? []).filter((n) => n > now - period)
    if (times.length >= max || (!times.length && this.limits.size >= 4096)) throw new Failure(429)
    times.push(now)
    this.limits.set(key, times)
  }

  clean() {
    const now = this.now()
    this.db.prepare("DELETE FROM routes WHERE expires_at<=?").run(now)
    this.db.prepare("DELETE FROM enrollments WHERE expiry<=?").run(now)
    this.db.prepare("DELETE FROM nonces WHERE expires<=?").run(now)
    this.db.prepare("DELETE FROM changes WHERE expiry<=?").run(now)
    this.db.prepare("DELETE FROM pushes WHERE stamp<=?").run(now - 86400)
    this.db
      .prepare("UPDATE routes SET held=NULL,after_s=0 WHERE held IS NOT NULL AND notice_expiry<=?")
      .run(now)
    for (const sender of this.last.keys()) if (!this.active(sender)) this.last.delete(sender)
    for (const [k, times] of this.limits) if (times.at(-1)! <= now - 3600) this.limits.delete(k)
  }

  invite(id: string) {
    const item = this.db.prepare("SELECT * FROM enrollments WHERE id=? AND expiry>?").get(id, this.now())
    if (!item) throw new Failure()
    return item as Invitation
  }

  // A public sender has no standing grant. Authority is tied to each
  // approved route, and disappears with its final deletion. Older routes
  // never become public when an operator removes a pinned sender.
  authorized(sender: string, id: string) {
    return this.allowed.has(sender) || (this.host === liveHost &&
      !!this.db.prepare("SELECT 1 FROM public_routes WHERE id=?").get(id))
  }

  active(sender: string) {
    if (this.allowed.has(sender))
      return !!this.db.prepare("SELECT 1 FROM routes WHERE sender=? AND expires_at>? LIMIT 1").get(sender, this.now())
    return this.host === liveHost && !!this.db.prepare(
      "SELECT 1 FROM routes JOIN public_routes USING(id) WHERE sender=? AND expires_at>? LIMIT 1"
    ).get(sender, this.now())
  }

  // Check both at open and inside the approval transaction. An unverified
  // invitation cannot reserve a slot. Allow another phone on a full sensor.
  checkCapacity(sender: string) {
    if (this.allowed.has(sender)) return
    if (!this.enrollment || !this.publicLimit) throw new Failure(503)
    if (!this.active(sender) && Number(this.db.prepare(
      "SELECT count(DISTINCT sender) AS n FROM routes WHERE expires_at>?"
    ).get(this.now())!.n) >= this.publicLimit) throw new Failure(429)
  }

  limitChallenge(target: Registration) {
    if (this.host !== liveHost || target.platform !== "ios") return
    this.limit("challenge:" + digest(target.registration.token), 6, 600)
    this.limit("challenges", 120, 60)
  }

  route(sender: string, id: string) {
    return this.db.prepare("SELECT * FROM routes WHERE sender=? AND id=? AND expires_at>?").get(sender, id, this.now()) as
      | Route
      | undefined
  }

  touch(sender: string) {
    const now = this.now()
    const deadline = expiryAfter(now)
    if (expiryAfter(this.last.get(sender) ?? 0) !== deadline) {
      this.db.prepare(`UPDATE routes SET expires_at=? WHERE sender=? AND expires_at>? AND expires_at<?
        AND (?=1 OR id IN (SELECT id FROM public_routes))`)
        .run(deadline, sender, now, deadline, Number(this.allowed.has(sender)))
    }
    this.last.set(sender, now)
  }
  reconnect(sender: string) {
    const notice = this.db
      .prepare("SELECT 1 FROM routes WHERE sender=? AND delivered>0 LIMIT 1")
      .get(sender)
    const elapsed = Math.max(0, this.now() - (this.last.get(sender) ?? this.start))
    if (notice)
      this.db
        .prepare("UPDATE routes SET delivered=0,held=NULL,after_s=0 WHERE sender=? AND delivered>0")
        .run(sender)
    this.touch(sender)
    return notice ? Math.max(1, elapsed) : 0
  }

  private async dispatch(
    row: Route,
    send: (registration: Registration) => Promise<Outcome>,
  ): Promise<Outcome> {
    const now = this.now()
    const counts = this.db
      .prepare("SELECT stamp FROM pushes WHERE id=? AND stamp>? ORDER BY stamp")
      .all(row.id, now - 86400)
    for (const [limit, window] of [
      [30, 600],
      [200, 86400],
    ]) {
      if (counts.length >= limit) {
        const seconds = Number(counts[counts.length - limit].stamp) + window - now
        if (seconds > 0) {
          this.totals.route_limit++
          return { status: "slow_down", seconds }
        }
      }
    }
    this.db.prepare("INSERT INTO pushes(id,stamp) VALUES(?,?)").run(row.id, now)
    const target = registration.parse(JSON.parse(row.target))
    if (target.platform !== this.platform) return { status: "refused" }
    const outcome = await send(target)
    this.totals[outcome.status]++
    if (outcome.status === "slow_down") {
      this.totals[outcome.cause ?? "unspecified"]++
      return { status: outcome.status, seconds: outcome.seconds }
    }
    if (outcome.status === "gone") {
      const deleted = this.db
        .prepare("DELETE FROM routes WHERE id=? AND sender=? AND generation=?")
        .run(row.id, row.sender, row.generation)
      if (!deleted.changes) return { status: "refused" }
    }
    return outcome
  }

  async handle(sender: string, frame: Buffer): Promise<Outcome> {
    const refused = { status: "refused" } as const
    const id = frame.subarray(9, 25).toString("hex")
    const row = this.route(sender, id)
    if (!row || !this.authorized(sender, id)) return refused
    if (frame[0] === 4) {
      this.db.prepare("DELETE FROM routes WHERE id=? AND sender=?").run(id, sender)
      return { status: "accepted" }
    }
    if (frame[0] === 3) return this.dispatch(row, (t) => this.provider.check(t))
    const notice = this.parse(frame, row)
    if (frame[0] === 2) {
      const seconds = frame.readUInt32BE(1182)
      if (seconds !== 0 && (seconds < 60 || seconds > 86400)) return refused
      this.db
        .prepare(
          `UPDATE routes SET held=?,after_s=?,notice_expiry=?,delivered=0,
            notice_attempts=0,notice_retry=0 WHERE id=? AND sender=?`,
        )
        .run(
          seconds ? frame.subarray(0, 1182).toString("hex") : null,
          seconds,
          notice.expires,
          id,
          sender,
        )
      return { status: "accepted" }
    }
    return this.dispatch(row, (t) => this.provider.push(t, notice))
  }

  private parse(frame: Buffer, row: Route) {
    const copy = Buffer.alloc(1280)
    frame.copy(copy)
    if (copy[0] === 2) copy[0] = 1
    return readPush(
      copy,
      copy.readBigUInt64BE(1),
      Buffer.from(row.sender, "hex"),
      Buffer.from(row.id, "hex"),
      this.now(),
    )
  }

  async sweep() {
    this.clean()
    const now = this.now()
    const due = this.db
      .prepare(
        `SELECT * FROM routes WHERE held IS NOT NULL AND delivered=0 AND notice_expiry>?
         AND notice_attempts<4 AND notice_retry<=?`,
      )
      .all(now, now) as Route[]
    await Promise.all(
      due.map(async (row) => {
        if (
          !this.authorized(row.sender, row.id) ||
          this.pending.has(row.id) ||
          now - (this.last.get(row.sender) ?? this.start) < row.after_s
        )
          return
        this.pending.add(row.id)
        try {
          const notice = this.parse(Buffer.from(row.held!, "hex"), row)
          // Reserve the attempt before handing off to the provider. A restart
          // must not replenish the budget for an existing encrypted notice.
          const identity = [row.sender, row.id, row.generation, row.held] as const
          const match = "WHERE sender=? AND id=? AND generation=? AND held=? AND delivered=0"
          const backoff = 30 * 2 ** row.notice_attempts
          this.db
            .prepare(`UPDATE routes SET notice_attempts=notice_attempts+1,notice_retry=? ${match}`)
            .run(now + backoff, ...identity)
          const outcome = await this.dispatch(row, (t) => this.provider.push(t, notice))
          if (outcome.status === "accepted") {
            const saved = this.db
              .prepare(`UPDATE routes SET delivered=? ${match}`)
              .run(now, ...identity)
            if (saved.changes) this.totals.absence++
          } else if (outcome.status === "slow_down") {
            this.db
              .prepare(`UPDATE routes SET notice_retry=? ${match}`)
              .run(this.now() + Math.max(backoff, outcome.seconds), ...identity)
          } else if (outcome.status === "refused") {
            // Do not consume the route's alert quota on a permanent refusal.
            this.db.prepare(`UPDATE routes SET held=NULL,after_s=0 ${match}`).run(...identity)
          }
        } finally {
          this.pending.delete(row.id)
        }
      }),
    )
  }
}

const migration = `
BEGIN IMMEDIATE;
CREATE TABLE enrollments (
 id TEXT PRIMARY KEY, sender TEXT NOT NULL, expiry INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
 challenge TEXT, target TEXT, blob TEXT, route TEXT UNIQUE, deletion TEXT, renewal TEXT
) STRICT;
CREATE TABLE routes (
 id TEXT PRIMARY KEY, sender TEXT NOT NULL, target TEXT NOT NULL, generation INTEGER NOT NULL DEFAULT 1,
 deletion TEXT NOT NULL, renewal TEXT NOT NULL, held TEXT, after_s INTEGER DEFAULT 0, delivered INTEGER DEFAULT 0,
 notice_expiry INTEGER DEFAULT 0
) STRICT;
CREATE INDEX owners ON routes(sender);
CREATE TABLE changes (
 id TEXT PRIMARY KEY REFERENCES routes(id) ON DELETE CASCADE, attempt TEXT NOT NULL,
 generation INTEGER NOT NULL, target TEXT NOT NULL, challenge TEXT NOT NULL, expiry INTEGER NOT NULL
) STRICT;
CREATE TABLE nonces (sender TEXT, nonce TEXT, expires INTEGER NOT NULL, PRIMARY KEY(sender,nonce)) STRICT;
CREATE TABLE pushes (id TEXT REFERENCES routes(id) ON DELETE CASCADE, stamp INTEGER NOT NULL) STRICT;
CREATE INDEX recent ON pushes(id,stamp);
PRAGMA user_version=1;
COMMIT;
`

const noticeRetries = `
BEGIN IMMEDIATE;
ALTER TABLE routes ADD COLUMN notice_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE routes ADD COLUMN notice_retry INTEGER NOT NULL DEFAULT 0;
PRAGMA user_version=2;
COMMIT;
`

const admission = `
CREATE TABLE IF NOT EXISTS public_routes (
 id TEXT PRIMARY KEY REFERENCES routes(id) ON DELETE CASCADE
) STRICT;
`
