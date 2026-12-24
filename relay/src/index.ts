import { prepareWriter } from "./writer.ts"
import { supervise } from "./replication.ts"
import { configuration } from "./environment.ts"
import { Relay } from "./services/relay.ts"
import { AppleProvider } from "./apns/provider.ts"
import { connectServer } from "./beat/server.ts"

// Operators can pause signups independently of serving established routes.
async function main() {
  process.umask(0o077)
  const config = configuration(process.env)
  if (config.apple.environment === "production") await prepareWriter(config.file, config.upgradeFrom)
  const apple = new AppleProvider(config.apple)
  const relay = new Relay(config.file, config.host, apple, config.senders, undefined, config.enrollment, config.publicLimit)
  const stopReplica = config.replica && supervise(
    config.file, config.replica, relay.waitForReplica(), () => relay.pauseEnrollment(),
  )
  const service = connectServer(relay)
  service.listener.listen(8080, "0.0.0.0", () => console.log('{"event":"ready"}'))
  let closing = false
  const stop = () => {
    if (closing) return
    closing = true
    service.close()
    apple.close()
    setTimeout(() => {
      relay.close()
      stopReplica?.()
      // Let Litestream finish its shutdown sync before exiting the container.
      if (stopReplica) setTimeout(() => process.exit(1), 15000).unref()
      else process.exit(0)
    }, 12000)
  }
  process.on("SIGINT", stop)
  process.on("SIGTERM", stop)
}

function fatal() {
  console.error('{"event":"relay_failed"}')
  process.exit(1)
}
process.on("uncaughtException", fatal)
process.on("unhandledRejection", fatal)
try {
  await main()
} catch {
  fatal()
}
