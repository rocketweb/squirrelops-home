import { execFile, spawn } from "node:child_process"
import { existsSync } from "node:fs"
import { createInterface } from "node:readline"

export type Replica = { bucket: string; access: string; secret: string }

// No APNs signing material or inherited cloud configuration in the child.
// The restore operation runs offline, never as part of service startup.
export function replicaConfig(file: string, bucket: string) {
  return {
    snapshot: { interval: "24h", retention: "168h" },
    dbs: [{ path: file, replica: {
      type: "s3", bucket, path: "production/v1", region: "auto",
      endpoint: "fly.storage.tigris.dev", "sync-interval": "60s",
      "sign-payload": true, "require-content-md5": false,
    } }],
  }
}

// Ask the running daemon to flush and report both positions. The control
// socket sits next to the private database, never on the network. Neither
// arguments nor output from the daemon are forwarded to the relay log.
export function caughtUp(file: string, output: string) {
  try {
    const result = JSON.parse(output)
    return result.db_path === file && Number.isSafeInteger(result.txid) &&
      result.txid > 0 && result.replica_txid === result.txid
  } catch {
    return false
  }
}

export function watchSync(binary: string, file: string, socket: string,
                          ready: () => void, fail: () => void, interval = 60000) {
  let closed = false
  let verified = false
  let probe: ReturnType<typeof execFile> | undefined
  let timer: NodeJS.Timeout
  const started = performance.now()
  function check() {
    if (closed) return
    if (!existsSync(socket)) {
      if (!verified && performance.now() - started < 30000) timer = setTimeout(check, 250)
      else fail()
      return
    }
    const start = performance.now()
    probe = execFile(binary, ["sync", "-wait", "-timeout", "20", "-socket", socket, "-json", file], {
      timeout: 25000, killSignal: "SIGKILL", env: { GOMEMLIMIT: "32MiB" },
      maxBuffer: 16384, encoding: "utf8",
    }, (error, stdout) => {
      probe = undefined
      if (closed) return
      if (error || !caughtUp(file, stdout)) return fail()
      if (!verified) {
        verified = true
        ready()
      }
      timer = setTimeout(check, Math.max(0, interval - (performance.now() - start)))
    })
  }
  check()
  return () => {
    closed = true
    clearTimeout(timer)
    probe?.kill("SIGKILL")
  }
}

// Run only fixed binaries and a fixed config. The first sync must finish
// before opening new admissions. Failure leaves already approved routes live.
export function supervise(
  file: string, replica: Replica, ready: () => void, unhealthy: () => void,
) {
  const config = replicaConfig(file, replica.bucket)
  const binary = "/usr/local/bin/litestream"
  const socket = file + ".sock"
  let cancel: (() => void) | undefined
  let stopping = false
  let failed = false
  function fail() {
    if (failed || stopping) return
    cancel?.()
    failed = true
    unhealthy()
    console.error('{"event":"replication_check_required"}')
  }
  function launch(first: boolean) {
    const args = ["replicate", "-config", "-", "-no-expand-env"]
    if (first) args.push("-once")
    const settings = JSON.stringify(first ? config : {
      ...config, socket: { enabled: true, path: socket },
    })
    const child = spawn(binary, args, {
      env: {
        AWS_ACCESS_KEY_ID: replica.access,
        AWS_SECRET_ACCESS_KEY: replica.secret,
        SSL_CERT_FILE: "/etc/ssl/certs/ca-certificates.crt",
        GOMEMLIMIT: "48MiB",
      },
      stdio: ["pipe", "pipe", "pipe"],
    })
    const deadline = first ? setTimeout(() => { fail(); child.kill("SIGTERM") }, 90000) : undefined
    child.on("error", fail)
    child.on("close", code => {
      clearTimeout(deadline)
      if (stopping) return
      if (!first || code !== 0 || failed) return fail()
      current = launch(false)
      current.once("spawn", () => {
        if (stopping || failed) return
        cancel = watchSync(binary, file, socket, () => {
          if (stopping || failed) return
          console.log('{"event":"replication_verified"}')
          ready()
        }, fail)
      })
    })
    child.stdin.on("error", fail)
    child.stdin.end(settings)
    // Never forward provider errors, bucket names or object keys to Fly logs.
    for (const input of [child.stdout, child.stderr]) {
      createInterface({ input }).on("line", line => {
        if (/level=(?:ERROR|FATAL)\b/.test(line)) fail()
      })
    }
    return child
  }
  let current = launch(true)
  return () => {
    stopping = true
    cancel?.()
    current.kill("SIGTERM")
  }
}
