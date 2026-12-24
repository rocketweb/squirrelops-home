// No external traffic. Only synthetic challenges and ciphertext go to the test pipe.
import { generateKeyPairSync } from "node:crypto"
import { createInterface } from "node:readline"
import { AppleProvider } from "../src/apns/provider.ts"
import { Relay } from "../src/services/relay.ts"
import { connectServer } from "../src/beat/server.ts"

import { liveHost, testHost } from "../src/environment.ts"

const live = process.argv[2] === "production"
const key = generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey
const provider = new AppleProvider(
  {
    environment: live ? "production" : "sandbox",
    team: "FIXTURE123",
    kid: "FIXTURE456",
    key: key.export({ format: "pem", type: "pkcs8" }).toString(),
  },
  async (_, body) => {
    process.stdout.write(body + "\n")
    return { status: "accepted" }
  },
)
createInterface({ input: process.stdin }).once("line", (pub) => {
  const relay = new Relay(":memory:", live ? liveHost : testHost, provider, new Set(live ? [] : [pub]), undefined, true, live ? 10 : 0)
  let tick = 0
  const server = connectServer(relay, false, () => {
    tick += 10000
    return tick
  })
  server.listener.listen(0, "127.0.0.1", () => {
    const where = server.listener.address() as { port: number }
    process.stdout.write(String(where.port) + "\n")
  })
})
setTimeout(() => process.exit(1), 20000)
