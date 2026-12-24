// Offline only. Never point the serving process at raw replica files.
import { chmodSync, mkdirSync, renameSync, statSync } from "node:fs"
import { join } from "node:path"
import { DatabaseSync } from "node:sqlite"
import { Relay } from "./services/relay.ts"
import { liveHost } from "./environment.ts"

const unavailable = async (): Promise<never> => { throw new Error("offline") }

function inspect(file: string) {
  const db = new DatabaseSync(file, { readOnly: true })
  try {
    db.exec("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN")
    if (db.prepare("PRAGMA application_id").get()?.application_id !== 0x534f5052 ||
        db.prepare("PRAGMA user_version").get()?.user_version !== 4 ||
        db.prepare("PRAGMA integrity_check").get()?.integrity_check !== "ok" ||
        db.prepare("PRAGMA foreign_key_check").get() ||
        db.prepare("SELECT 1 FROM sqlite_schema WHERE type IN ('view','trigger')").get())
      throw new Error("Invalid production database")
    return db
  } catch (error) {
    db.close()
    throw error
  }
}

// The second input must be independent, authoritative and frozen until cutover.
// An older backup cannot prove that a registration is still valid. Without
// that authority we carry over no tokens, even from an intact replica.
export function recover(replica: string, output: string, current?: string) {
  if (current) {
    const a = statSync(replica), b = statSync(current)
    if (a.dev === b.dev && a.ino === b.ino) throw new Error("Independent source required")
  }
  const source = inspect(replica)
  let truth: DatabaseSync | undefined
  try {
    const count = (db: DatabaseSync) => Number(db.prepare("SELECT count(*) n FROM routes").get()!.n)
    const original = count(source)
    if (current) truth = inspect(current)
    mkdirSync(output, { mode: 0o700 }) // no reuse, no overwriting a running store
    const tmp = join(output, "incomplete.sqlite")
    const rebuilt = new Relay(tmp, liveHost, {
      push: unavailable, challenge: unavailable, check: unavailable,
    }, new Set())
    let retained = 0
    try {
      const db = rebuilt.db
      const now = rebuilt.now()
      rebuilt.transaction(() => {
        if (!truth) return
        const columns = "id,sender,target,generation,deletion,renewal"
        const fields = columns + ",EXISTS(SELECT 1 FROM public_routes p WHERE p.id=r.id) public FROM routes r"
        const select = "SELECT " + fields
        const check = truth.prepare("SELECT expires_at," + fields + " WHERE id=? AND expires_at>?")
        const insert = db.prepare("INSERT INTO routes(" + columns + ",expires_at) VALUES(?,?,?,?,?,?,?)")
        for (const row of source.prepare(select).iterate()) {
          const latest = check.get(row.id, now)
          if (!latest || Object.keys(row).some(k => row[k] !== latest[k])) continue
          insert.run(row.id, row.sender, row.target, row.generation, row.deletion, row.renewal, latest.expires_at)
          if (row.public) db.prepare("INSERT INTO public_routes VALUES(?)").run(row.id)
          for (const event of truth.prepare("SELECT stamp FROM pushes WHERE id=? AND stamp>?").iterate(row.id, now - 86400))
            db.prepare("INSERT INTO pushes VALUES(?,?)").run(row.id, event.stamp)
          retained++
        }
        for (const row of truth.prepare("SELECT sender,nonce,expires FROM nonces WHERE expires>?").iterate(now))
          db.prepare("INSERT INTO nonces VALUES(?,?,?)").run(row.sender, row.nonce, row.expires)
        // Discard in-progress enrollments, token changes and cached outage notices.
        // The sender must refresh its notice before silence checking can resume.
      })
      db.exec("PRAGMA wal_checkpoint(TRUNCATE)")
    } finally {
      rebuilt.close()
    }
    inspect(tmp).close()
    chmodSync(tmp, 0o600)
    renameSync(tmp, join(output, "production.sqlite"))
    return { retained, discarded: original - retained, missing: truth ? count(truth) - retained : null }
  } finally {
    truth?.close()
    source.close()
  }
}

if (import.meta.main) {
  process.umask(0o077)
  const [source, output, mode, current, ...extra] = process.argv.slice(2)
  if (!source || !output || extra.length ||
      !(mode === "--discard-routes" && !current || mode === "--frozen-current" && current)) {
    console.error("Usage: node src/recovery.ts REPLICA NEW_DIRECTORY (--discard-routes | --frozen-current TRUSTED_DB)")
    process.exitCode = 2
  } else {
    try {
      console.log(JSON.stringify(recover(source, output, current)))
    } catch {
      console.error("Recovery failed. Quarantine any incomplete output and verify the inputs.")
      process.exitCode = 1
    }
  }
}
