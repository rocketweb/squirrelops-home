import { mkdirSync, chownSync, chmodSync } from "node:fs"

// The Fly volume is root-owned on first attachment. Drop privileges before
// importing any third-party packages, accepting requests or opening SQLite.
process.umask(0o077)
mkdirSync("/data", { recursive: true })
chownSync("/data", 1000, 1000)
chmodSync("/data", 0o700)
process.setgroups([])
process.setgid(1000)
process.setuid(1000)
await import("./src/index.ts")
