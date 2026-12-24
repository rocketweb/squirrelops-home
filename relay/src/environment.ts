import { z } from "zod"

export const liveHost = "push.squirrelops.io"
export const testHost = "push-sandbox.squirrelops.io"
const identifier = z.string().regex(/^[A-Z0-9]{10}$/)
const sender = z.string().regex(/^0[23][a-f0-9]{64}$/)
const key = z.string().min(128).max(8192).base64()
const common = {
  APNS_TOPIC: z.literal("io.squirrelops.iphone"),
  SLOT_SECONDS: z.literal("10"),
}
const sandbox = z.object({
  ...common,
  APNS_ENV: z.literal("sandbox"),
  RELAY_HOST: z.literal(testHost),
  FLY_APP_NAME: z.literal("squirrelops-push-sandbox").optional(),
  DB_PATH: z.literal("/data/relay.sqlite"),
  APNS_TEAM_ID: identifier,
  APNS_KEY_ID: identifier,
  APNS_KEY_BASE64: key,
  SANDBOX_SENDER: sender,
  SANDBOX_LINUX_SENDER: sender.optional(),
})
const production = z.object({
  ...common,
  APNS_ENV: z.literal("production"),
  RELAY_HOST: z.literal(liveHost),
  FLY_APP_NAME: z.literal("squirrelops-push-production"),
  DB_PATH: z.literal("/data/production.sqlite"),
  PRODUCTION_REPLICA_BUCKET: z.string().regex(/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/).optional(),
  PRODUCTION_REPLICA_KEY_ID: z.string().min(8).max(256).optional(),
  PRODUCTION_REPLICA_SECRET: z.string().min(16).max(512).optional(),
  PRODUCTION_APNS_TEAM_ID: identifier,
  PRODUCTION_APNS_KEY_ID: identifier,
  PRODUCTION_APNS_KEY_BASE64: key,
  PRODUCTION_UPGRADE_FROM: z.enum(["2", "3"]).optional(),
  PRODUCTION_SENDERS: z.string().max(8575).transform(s => s.split(","))
    .pipe(z.array(sender).min(1).max(128)),
  // An omitted cap keeps existing allowlist-only deployments private.
  PRODUCTION_PUBLIC_LIMIT: z.string().regex(/^(?:0|[1-9][0-9]?|100)$/).default("0").transform(Number),
  PRODUCTION_ENROLLMENT: z.enum(["disabled", "enabled"]).default("disabled"),
})

// No fallback between environments. Never include process.env or validation
// details in exceptions; they may contain provider signing material.
export function configuration(env: NodeJS.ProcessEnv) {
  const parsed = z.discriminatedUnion("APNS_ENV", [sandbox, production]).safeParse(env)
  const fail = () => new Error("Invalid relay environment")
  if (!parsed.success) throw fail()
  const c = parsed.data
  const live = c.APNS_ENV === "production"
  const incompatible = live ? /^(SANDBOX_|APNS_(KEY|TEAM)_)/ : /^PRODUCTION_/
  if (Object.keys(env).some(name => incompatible.test(name))) throw fail()
  const senders = live ? c.PRODUCTION_SENDERS :
    [c.SANDBOX_SENDER, ...(c.SANDBOX_LINUX_SENDER ? [c.SANDBOX_LINUX_SENDER] : [])]
  if (live && new Set(senders).size !== senders.length) throw fail()
  const replica = live && c.PRODUCTION_REPLICA_BUCKET && c.PRODUCTION_REPLICA_KEY_ID && c.PRODUCTION_REPLICA_SECRET
    ? { bucket: c.PRODUCTION_REPLICA_BUCKET, access: c.PRODUCTION_REPLICA_KEY_ID, secret: c.PRODUCTION_REPLICA_SECRET }
    : undefined
  if (live && !replica && (c.PRODUCTION_REPLICA_BUCKET || c.PRODUCTION_REPLICA_KEY_ID ||
      c.PRODUCTION_REPLICA_SECRET || (c.PRODUCTION_PUBLIC_LIMIT && c.PRODUCTION_ENROLLMENT === "enabled"))) throw fail()
  const upgradeFrom = live && c.PRODUCTION_UPGRADE_FROM ? Number(c.PRODUCTION_UPGRADE_FROM) : undefined
  if (live && upgradeFrom && (replica || c.PRODUCTION_PUBLIC_LIMIT || c.PRODUCTION_ENROLLMENT !== "disabled"))
    throw fail()
  return {
    upgradeFrom,
    replica,
    host: c.RELAY_HOST,
    file: c.DB_PATH,
    senders: new Set(senders),
    publicLimit: live ? c.PRODUCTION_PUBLIC_LIMIT : 0,
    enrollment: !live || c.PRODUCTION_ENROLLMENT === "enabled",
    apple: {
      environment: c.APNS_ENV,
      team: live ? c.PRODUCTION_APNS_TEAM_ID : c.APNS_TEAM_ID,
      kid: live ? c.PRODUCTION_APNS_KEY_ID : c.APNS_KEY_ID,
      key: Buffer.from(live ? c.PRODUCTION_APNS_KEY_BASE64 : c.APNS_KEY_BASE64, "base64").toString("utf8"),
    },
  }
}
