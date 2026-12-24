import { createPrivateKey, sign, type KeyObject } from "node:crypto"
import { connect, type ClientHttp2Session } from "node:http2"
import { appleBody, registration, type Notice, type Registration } from "../services/push.ts"

export type Challenge = (
  | { v: 1; platform: "ios"; transport: "apns_relay" }
  | { v: 1; platform: "android"; transport: "fcm_relay" }
) & {
  id: string
  nonce: string
  expires_at: number
  attempt?: string
  generation?: number
}
// Closed set for aggregate counters. Never log provider text or a device identifier.
type Slowdown = "provider_429" | "provider_5xx" | "transport_timeout" | "transport_error" | "transport_backoff"
export type Outcome =
  | { status: "accepted" | "gone" | "refused" }
  | { status: "slow_down"; seconds: number; cause?: Slowdown }
export type Post = (headers: Record<string, string>, body: string) => Promise<Outcome>
type Options = { environment: "sandbox" | "production"; team: string; kid: string; key: string }

export function result(code: number, _reason?: string, retry?: string): Outcome {
  if (code === 200) return { status: "accepted" }
  // BadDeviceToken can also indicate a provider environment mismatch.
  // Only a 410 establishes that the token is no longer active for this topic.
  if (code === 410) return { status: "gone" }
  if (code === 429 || (code >= 500 && code < 600)) {
    const wait = retry && /^\d+$/.test(retry) ? Number(retry) : 60
    return {
      status: "slow_down",
      seconds: Math.max(1, Math.min(3600, wait)),
      cause: code === 429 ? "provider_429" : "provider_5xx",
    }
  }
  return { status: "refused" }
}

const encode = (object: object) => Buffer.from(JSON.stringify(object)).toString("base64url")

export class AppleProvider {
  private readonly key: KeyObject
  private readonly team: string
  private readonly kid: string
  private readonly host: string
  private readonly send: Post
  private readonly clock: () => number
  private cached?: { issued: number; token: string }
  private session?: ClientHttp2Session
  private retryAt = 0
  private backoff = 1

  constructor(options: Options, post?: Post, clock = () => Math.floor(Date.now() / 1000)) {
    if (
      !/^[A-Z0-9]{10}$/.test(options.team) ||
      !/^[A-Z0-9]{10}$/.test(options.kid) ||
      !["sandbox", "production"].includes(options.environment)
    )
      throw new Error("invalid APNs configuration")
    this.key = createPrivateKey(options.key)
    if (
      this.key.asymmetricKeyType !== "ec" ||
      this.key.asymmetricKeyDetails?.namedCurve !== "prime256v1"
    ) {
      throw new Error("invalid APNs key")
    }
    this.host =
      options.environment === "sandbox"
        ? "https://api.sandbox.push.apple.com"
        : "https://api.push.apple.com"
    this.team = options.team
    this.kid = options.kid
    this.send = post ?? this.post.bind(this)
    this.clock = clock
  }

  private jwt(now: number) {
    if (!this.cached || now - this.cached.issued >= 2400 || now < this.cached.issued) {
      const input = encode({ alg: "ES256", kid: this.kid }) + "." + encode({ iss: this.team, iat: now })
      const signature = sign("sha256", Buffer.from(input), { key: this.key, dsaEncoding: "ieee-p1363" })
      this.cached = { issued: now, token: input + "." + signature.toString("base64url") }
    }
    return this.cached.token
  }

  async challenge(target: Registration, challenge: Challenge): Promise<Outcome> {
    if (challenge.platform !== "ios" || challenge.transport !== "apns_relay") return { status: "refused" }
    return this.submit(
      target,
      {
        aps: {
          alert: { title: "SquirrelOps", body: "Confirm notification setup in SquirrelOps." },
          "mutable-content": 1,
        },
        so_challenge: challenge,
      },
      challenge.expires_at,
      challenge.attempt ?? challenge.id,
    )
  }

  async check(target: Registration): Promise<Outcome> {
    return this.submit(target, { aps: { "content-available": 1 } }, this.clock() + 60, "check", true)
  }

  async push(target: Registration, notice: Notice): Promise<Outcome> {
    return this.submit(target, appleBody(notice), notice.expires, notice.collapse)
  }

  private async submit(
    target: Registration,
    payload: object,
    expires: number,
    collapse: string,
    background = false,
  ): Promise<Outcome> {
    const now = this.clock()
    const parsed = registration.safeParse(target)
    if (!parsed.success || parsed.data.platform !== "ios" || expires <= now) return { status: "refused" }
    const body = JSON.stringify(payload)
    if (Buffer.byteLength(body) > 4096) return { status: "refused" }
    return this.send(
      {
        ":method": "POST",
        ":path": "/3/device/" + parsed.data.registration.token,
        authorization: "bearer " + this.jwt(now),
        "content-type": "application/json",
        "apns-push-type": background ? "background" : "alert",
        "apns-priority": background ? "5" : "10",
        "apns-topic": "io.squirrelops.iphone",
        "apns-collapse-id": collapse,
        "apns-expiration": String(expires),
      },
      body,
    )
  }

  private async post(headers: Record<string, string>, body: string): Promise<Outcome> {
    const wait = this.retryAt - this.clock()
    if (wait > 0) return { status: "slow_down", seconds: wait, cause: "transport_backoff" }
    if (!this.session || this.session.closed || this.session.destroyed) {
      const session = connect(this.host)
      this.session = session
      session.on("error", () => {
        if (this.session === session) {
          this.session = undefined
          this.retryAt = this.clock() + this.backoff
          this.backoff = Math.min(60, this.backoff * 2)
        }
        session.destroy()
      })
      session.once("goaway", () => session.close())
    }
    const session = this.session
    const connectionError: Outcome = { status: "slow_down", seconds: 30, cause: "transport_error" }
    return new Promise<Outcome>((resolve) => {
      const stream = session.request(headers)
      let status = 0
      let retry: string | undefined
      let response = ""
      const timeout = setTimeout(() => {
        resolve({ status: "slow_down", seconds: 30, cause: "transport_timeout" })
        session.destroy(new Error("APNs timeout"))
      }, 10000)
      stream.setEncoding("utf8")
      stream.once("response", (h) => {
        status = Number(h[":status"])
        retry = h["retry-after"]
        this.backoff = 1
      })
      stream.on("data", (part: string) => {
        if (response.length < 4096) response += part
      })
      stream.once("end", () => {
        clearTimeout(timeout)
        let reason: string | undefined
        try {
          reason = JSON.parse(response).reason
        } catch {
          /* success has no response body */
        }
        resolve(status ? result(status, reason, retry) : connectionError)
      })
      stream.on("error", () => resolve(connectionError))
      stream.once("close", () => {
        clearTimeout(timeout)
        resolve(connectionError)
      })
      stream.end(body)
    }).catch(() => connectionError)
  }

  close() {
    this.session?.close()
  }
}
