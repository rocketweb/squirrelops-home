import { chmodSync, lstatSync, mkdirSync, renameSync } from "node:fs"
import { backup, DatabaseSync } from "node:sqlite"
import { join } from "node:path"

function inspect(db: DatabaseSync) {
  db.exec("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON")
  if (db.prepare("PRAGMA application_id").get()?.application_id !== 0x534f5052 ||
      db.prepare("PRAGMA integrity_check").get()?.integrity_check !== "ok" ||
      db.prepare("PRAGMA foreign_key_check").get() ||
      db.prepare("SELECT 1 FROM sqlite_schema WHERE type IN ('trigger','view')").get())
    throw new Error("Invalid writer database")
  return {
    version: Number(db.prepare("PRAGMA user_version").get()?.user_version),
    count: Number(db.prepare("SELECT count(*) AS n FROM routes").get()?.n),
  }
}

// Run before opening a listener or starting the replica. A missing volume
// must never turn into an empty replacement writer. No automatic restore.
export async function prepareWriter(file: string, upgradeFrom?: number) {
  const meta = lstatSync(file)
  if (!meta.isFile() || meta.nlink !== 1 || !meta.size) throw new Error("Recovery required")
  const db = new DatabaseSync(file, { readOnly: true })
  try {
    const {version, count} = inspect(db)
    if (version === 4) return
    if ((version !== 2 && version !== 3) || version !== upgradeFrom)
      throw new Error("Explicit migration required")

    // A previous partial attempt or rollback copy requires operator review.
    const folder = file + ".before-v4"
    mkdirSync(folder, { mode: 0o700 })
    const snapshot = join(folder, "previous.sqlite")
    await backup(db, snapshot)
    chmodSync(snapshot, 0o600)
    const saved = new DatabaseSync(snapshot, { readOnly: true })
    try {
      const copy = inspect(saved)
      if (copy.version !== version || copy.count !== count)
        throw new Error("Incomplete migration backup")
    } finally {
      saved.close()
    }
    console.log('{"event":"migration_backup_verified"}')
  } finally {
    db.close()
  }
}

// Offline rollback of the closed migration only. Build from current state,
// never by re-serving old tokens from the pre-migration snapshot.
export async function rollbackClosed(current: string, previous: string, output: string) {
  const db = new DatabaseSync(current, {readOnly:true})
  try {
    if (inspect(db).version !== 4) throw new Error("Expected frozen v4 writer")
    mkdirSync(output, {mode:0o700})
    const tmp = join(output,"incomplete.sqlite")
    await backup(db,tmp)
    chmodSync(tmp,0o600)
    const copy = new DatabaseSync(tmp)
    try {
      if (inspect(copy).version !== 4) throw new Error("Invalid copy")
      const original = new DatabaseSync(previous, {readOnly:true})
      let version: number
      try {
        version = inspect(original).version
        if ((version !== 2 && version !== 3) ||
            copy.prepare("SELECT 1 FROM public_routes").get() ||
            (version === 3 && original.prepare("SELECT 1 FROM public_routes").get()))
          throw new Error("Outside closed migration")
        const match = original.prepare("SELECT 1 FROM routes WHERE id=? AND sender=? AND generation<=?")
        for (const route of copy.prepare("SELECT id,sender,generation FROM routes").iterate()) {
          if (!match.get(route.id,route.sender,route.generation)) throw new Error("Unexpected grant")
        }
      } finally {
        original.close()
      }
      copy.exec(`PRAGMA query_only=OFF; PRAGMA secure_delete=ON; PRAGMA foreign_keys=ON;
        BEGIN IMMEDIATE;
        DELETE FROM routes WHERE expires_at<=unixepoch();
        DELETE FROM enrollments;
        DELETE FROM changes;
        ${version === 2 ? "DROP TABLE public_routes;" : ""}
        ALTER TABLE routes DROP COLUMN expires_at;
        PRAGMA user_version=${version};
        COMMIT;
        PRAGMA wal_checkpoint(TRUNCATE)`)
      if (inspect(copy).version !== version) throw new Error("Invalid rollback")
    } finally {
      copy.close()
    }
    renameSync(tmp,join(output,"production.sqlite"))
  } finally {
    db.close()
  }
}

if (import.meta.main) {
  process.umask(0o077)
  const [option,current,previous,output,...rest] = process.argv.slice(2)
  if (option !== "--rollback-closed" || !current || !previous || !output || rest.length) {
    console.error("Usage: node src/writer.ts --rollback-closed FROZEN_V4 PREVIOUS_V2_OR_V3 NEW_DIRECTORY")
    process.exitCode = 2
  } else {
    try {
      await rollbackClosed(current,previous,output)
      console.log("Offline rollback copy verified")
    } catch {
      console.error("Rollback failed. Quarantine any incomplete output and verify the inputs.")
      process.exitCode = 1
    }
  }
}
