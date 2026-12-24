import { createServer as http, type IncomingMessage } from "node:http"
import { createServer, isIP, type Socket } from "node:net"
import { randomBytes } from "node:crypto"
import { getRequestListener } from "@hono/node-server"
import { WebSocket, WebSocketServer } from "ws"
import { createRoutes } from "../routes/http.ts"
import { Relay } from "../services/relay.ts"
import { validSignature } from "../services/push.ts"
import type { Outcome } from "../apns/provider.ts"

type Result = { seq: bigint; outcome: Outcome }
const status = { accepted: 1, gone: 2, slow_down: 3, refused: 4 }
function ack(seq: bigint, result?: Result, silence = 0) {
  const bytes = randomBytes(64)
  bytes[0] = silence ? 1 : 0
  bytes.writeBigUInt64BE(seq, 1)
  bytes.writeBigUInt64BE(result?.seq ?? 0n, 9)
  bytes[17] = result ? status[result.outcome.status] : 0
  bytes.writeUInt32BE(result?.outcome.status === "slow_down" ? result.outcome.seconds : 0, 18)
  bytes.writeUInt32BE(silence, 22)
  return bytes
}

function attach(ws: WebSocket, relay: Relay, peers: Map<string, WebSocket>, clock: () => number) {
  const challenge = randomBytes(64)
  let last = -Infinity,
    sequence = 0n,
    sender = "",
    inFlight = 0
  let earliest = -Infinity
  const queue: Result[] = []
  const drop = () => ws.terminate()
  const deadline = setTimeout(drop, 15000)
  ws.once("close", () => {
    clearTimeout(deadline)
    if (sender && peers.get(sender) === ws) peers.delete(sender)
  })
  ws.on("error", drop)
  ws.on("ping", drop)
  ws.on("pong", drop)
  ws.on("message", (frame, binary) => {
    try {
      const stamp = clock()
      if (
        !binary ||
        !Buffer.isBuffer(frame) ||
        frame.length !== 1280 ||
        // Maintain a ten-second average while tolerating network jitter.
        stamp - last < 1000 || stamp < earliest - 8000 ||
        frame.readBigUInt64BE(1) !== ++sequence ||
        (sequence === 1n ? frame[0] !== 16 : frame[0] > 4) ||
        ws.bufferedAmount > 1024
      )
        return drop()
      earliest = Math.max(stamp, earliest) + 10000
      last = stamp
      relay.totals.frames++
      let silence = 0
      if (sequence === 1n) {
        const pub = frame.subarray(9, 42)
        sender = pub.toString("hex")
        if (
          !relay.active(sender) ||
          !validSignature(
            pub,
            Buffer.concat([Buffer.from("squirrelops-beat/1"), challenge.subarray(0, 32)]),
            frame.subarray(42, 106),
          )
        )
          return drop()
        silence = relay.reconnect(sender)
        peers.get(sender)?.terminate()
        peers.set(sender, ws)
      } else if (peers.get(sender) !== ws || !relay.active(sender)) return drop()
      deadline.refresh()
      relay.touch(sender)
      const seq = sequence
      ws.send(ack(seq, queue.shift(), silence), { binary: true, compress: false })
      if (frame[0] === 0 || frame[0] === 16) return
      if (inFlight + queue.length >= 16) return drop()
      inFlight++
      setImmediate(async () => {
        try {
          if (peers.get(sender) !== ws) return
          queue.push({ seq, outcome: await relay.handle(sender, frame) })
        } catch {
          queue.push({ seq, outcome: { status: "refused" } })
        } finally {
          inFlight--
        }
      })
    } catch {
      drop()
    }
  })
  ws.send(challenge, { binary: true, compress: false })
}

export function connectServer(relay: Relay, proxy = true, clock = () => performance.now()) {
  const app = createRoutes(relay)
  const peers = new Map<string, WebSocket>()
  const sources = new WeakMap<Socket, string>()
  const ws = new WebSocketServer({
    noServer: true,
    perMessageDeflate: false,
    maxPayload: 1280,
    autoPong: false,
  })
  const source = (req: IncomingMessage) => sources.get(req.socket) ?? ""
  const handler = getRequestListener(
    (req, env) => app.fetch(req, { source: source(env.incoming as IncomingMessage) }),
    { overrideGlobalObjects: false, errorHandler: () => new Response(null, { status: 400 }) },
  )
  const server = http(
    { maxHeaderSize: 8192, headersTimeout: 10000, requestTimeout: 15000 },
    (req, res) => {
      if (req.headers.host !== relay.host && req.url !== "/health") {
        res.writeHead(404).end()
        return
      }
      void handler(req, res)
    },
  )
  server.on("clientError", (_err, s) => s.destroy())
  server.on("upgrade", (req, s, head) => {
    if (
      req.url !== "/v1/beat" ||
      req.headers.host !== relay.host ||
      req.headers.origin ||
      req.headers["sec-websocket-protocol"] ||
      req.headers["sec-websocket-extensions"] ||
      ws.clients.size >= 128 ||
      !source(req)
    ) {
      s.destroy()
      return
    }
    try {
      relay.limit("ws:" + source(req), 60, 60)
      ws.handleUpgrade(req, s, head, (client) => attach(client, relay, peers, clock))
    } catch {
      s.destroy()
    }
  })
  const sockets = new Set<Socket>()
  const listener = createServer((socket) => {
    sockets.add(socket)
    socket.once("close", () => sockets.delete(socket))
    socket.on("error", () => socket.destroy())
    const accept = (ip: string, rest?: Buffer) => {
      socket.pause()
      socket.setTimeout(0)
      sources.set(socket, ip)
      if (rest?.length) socket.unshift(rest)
      server.emit("connection", socket)
      socket.resume()
    }
    if (!proxy) {
      accept(socket.remoteAddress ?? "")
      return
    }
    socket.setTimeout(5000)
    const expire = () => socket.destroy()
    socket.once("timeout", expire)
    let prefix = Buffer.alloc(0)
    const parse = (chunk: Buffer) => {
      prefix = Buffer.concat([prefix, chunk])
      const end = prefix.indexOf("\r\n")
      if (end === -1 && prefix.length <= 108) return
      socket.off("data", parse)
      socket.off("timeout", expire)
      const match = /^PROXY TCP([46]) ([0-9a-fA-F:.]+) ([0-9a-fA-F:.]+) \d{1,5} \d{1,5}$/.exec(
        prefix.subarray(0, end).toString("latin1"),
      )
      if (end < 0 || end > 106 || !match || isIP(match[2]) !== Number(match[1])) {
        socket.destroy()
        return
      }
      accept(match[2], prefix.subarray(end + 2))
    }
    socket.on("data", parse)
  })
  listener.maxConnections = 256
  const sweep = setInterval(() => {
    void relay.sweep().catch(() => console.error('{"event":"sweep_failed"}'))
  }, 30000)
  sweep.unref()
  const metrics = setInterval(
    () =>
      console.log(
        JSON.stringify({
          event: "counters",
          connections: peers.size,
          ...relay.totals,
        }),
      ),
    60000,
  )
  metrics.unref()
  function close() {
    clearInterval(sweep)
    clearInterval(metrics)
    listener.close()
    for (const client of ws.clients) client.close(1000)
    server.closeAllConnections()
    setTimeout(() => {
      for (const s of sockets) s.destroy()
    }, 1000).unref()
  }
  return { listener, close }
}
