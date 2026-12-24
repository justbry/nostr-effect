/**
 * Load smoke (BE-10) against a running `alchemy dev` relay: does a burst of
 * maximum-size uploads, served by the front Worker, leave the tenant's relay
 * object responsive? Run by scripts/verify-cf.sh:
 *
 *   tsx scripts/cf-media-load.ts http://127.0.0.1:8788
 *
 * One NIP-42-authenticated WebSocket on its own tenant (`cf-media-load.test`)
 * sends a REQ every 200 ms and times each EOSE, first alone (baseline), then
 * while 4 PUT /upload of distinct 32 MiB bodies (MEDIA_MAX_BYTES default) start
 * at once, each retrying its 429s after Retry-After. The bodies are opaque
 * bytes, which the generic route `/upload` stores as application/octet-stream
 * (the legacy `/media/upload` takes images and video only).
 *
 * The bodies are deterministic and stored once, unmeasured, before the socket
 * opens ("prime"), so runs reuse the same 128 MiB of local R2 instead of adding
 * to it, and the measured burst is the work placement moved out of the object:
 * receiving, buffering and hashing 32 MiB, then finding the blob already stored.
 * A fresh 32 MiB put is left out of the measurement on purpose: local R2 is a
 * simulator inside the same workerd process, and one such put alone stalls that
 * process for about 200 ms, which says nothing about production.
 *
 * Uploads send `Expect: 100-continue`, as a large-upload client should: a
 * refusal answered before the body is read (the 429) then arrives whole. Without
 * it, workerd closes the connection on the unread body and the client may see a
 * reset (EPIPE / ECONNRESET) instead of the 429.
 *
 * Asserts: the socket is never closed or reset, every REQ gets its EOSE, p95
 * EOSE latency under load stays below LOAD_P95_MS (default 250, see below), and each
 * upload ends 200 or 429, never a 5xx or a reset, with at least one 200. The 429
 * is the per-isolate upload budget: an upload is charged twice its declared size,
 * so the 96 MiB default holds one 32 MiB upload at a time.
 */
import { createCipheriv, createHash } from "node:crypto"
import WebSocket from "ws"
import { authEvent, blossomAuth, check, newKey, originFromArgv, request, sha256Hex, tenantHost, type Target } from "./cf-media-common.js"

const BODY_BYTES = 32 * 1024 * 1024
const UPLOADS = 4
const ATTEMPTS = 4
const REQ_EVERY_MS = 200
const BASELINE_MS = 2_000
const TAIL_MS = 1_000
const EOSE_TIMEOUT_MS = 10_000
/**
 * 250 ms. Measured on local workerd (a busy laptop, load average about 10):
 * idle p95 2-6 ms; under the burst p95 3-43 ms, worst single EOSE 145 ms. One
 * REQ queued behind a whole 32 MiB upload would wait 300-600 ms here, so the
 * limit catches an object stalled by an upload while staying clear of noise.
 * It is a liveness bound, not a placement proof: on local workerd the same burst
 * with `MEDIA_VIA_OBJECT=true` (uploads served by the object) also stays under
 * 20 ms p95 once the blobs are stored; only a fresh put into the in-process
 * R2 simulator showed about 200 ms, which is why the bodies are primed.
 */
const P95_LIMIT_MS = Number(process.env.LOAD_P95_MS ?? "250")

/** Deterministic opaque bytes: AES-256-CTR keystream of a fixed key per index. */
const body = (index: number): Uint8Array => {
  const key = createHash("sha256").update(`cf-media-load ${index}`).digest()
  const cipher = createCipheriv("aes-256-ctr", key, Buffer.alloc(16))
  const bytes = cipher.update(Buffer.alloc(BODY_BYTES))
  // A fixed ASCII prefix no sniffer recognises, so the body is a generic file.
  bytes.write(`CFLOAD-${index}`, 0, "ascii")
  return bytes
}

const percentile = (sorted: number[], p: number): number =>
  sorted.length === 0 ? Number.NaN : sorted[Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)]!

const stats = (values: number[]): { n: number; p50: number; p95: number; max: number } => {
  const sorted = [...values].sort((a, b) => a - b)
  return { n: sorted.length, p50: percentile(sorted, 50), p95: percentile(sorted, 95), max: sorted[sorted.length - 1] ?? Number.NaN }
}

const fmt = (s: ReturnType<typeof stats>): string =>
  `n=${s.n} p50=${s.p50.toFixed(1)}ms p95=${s.p95.toFixed(1)}ms max=${s.max.toFixed(1)}ms`

const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms))

/** Open the socket and complete NIP-42 AUTH. */
const connect = (t: Target): Promise<WebSocket> =>
  new Promise((resolve, reject) => {
    const relayUrl = `ws://${t.host}`
    const ws = new WebSocket(`ws://${t.origin}`, { headers: { host: t.host } })
    const key = newKey()
    let authId: string | undefined
    const timer = setTimeout(() => reject(new Error("NIP-42 AUTH did not complete in 10 s")), 10_000)
    const onMessage = (raw: WebSocket.RawData): void => {
      const msg = JSON.parse(String(raw)) as unknown[]
      if (msg[0] === "AUTH" && typeof msg[1] === "string" && authId === undefined) {
        const event = authEvent(key, relayUrl, msg[1])
        authId = event.id
        ws.send(JSON.stringify(["AUTH", event]))
      } else if (msg[0] === "OK" && msg[1] === authId) {
        clearTimeout(timer)
        ws.off("message", onMessage)
        if (msg[2] === true) resolve(ws)
        else reject(new Error(`NIP-42 AUTH refused: ${String(msg[3])}`))
      }
    }
    ws.on("message", onMessage)
    ws.once("error", (e) => reject(e))
  })

interface Upload {
  readonly index: number
  readonly status: number | "reset"
  readonly ms: number
  readonly detail: string
}

/** One PUT /upload; an error before any answer (EPIPE, ECONNRESET) is a reset. */
const attempt = async (t: Target, index: number, bytes: Uint8Array, sha: string): Promise<Upload> => {
  const key = newKey()
  const started = performance.now()
  try {
    const res = await request(t, "PUT", "/upload", {
      authorization: blossomAuth(key, "upload", sha),
      "x-sha-256": sha,
      "content-type": "application/octet-stream",
      expect: "100-continue",
    }, bytes)
    let detail = res.body.toString().slice(0, 160)
    if (res.status === 200) {
      const d = JSON.parse(res.body.toString()) as { sha256?: string; size?: number; type?: string }
      check(d.sha256 === sha && d.size === BODY_BYTES, `upload ${index}: descriptor ${detail} does not describe the body`)
      detail = d.type ?? "?"
    }
    return { index, status: res.status, ms: performance.now() - started, detail }
  } catch (error) {
    return { index, status: "reset", ms: performance.now() - started, detail: error instanceof Error ? error.message : String(error) }
  }
}

/**
 * Upload `bytes`, retrying a 429 after its Retry-After up to {@link ATTEMPTS}
 * times, so the four uploads keep the budget busy for several seconds instead
 * of three of them bouncing off it at once. Returns every attempt.
 */
const upload = async (t: Target, index: number, bytes: Uint8Array): Promise<Upload[]> => {
  const sha = sha256Hex(bytes)
  const attempts: Upload[] = []
  for (let i = 0; i < ATTEMPTS; i++) {
    const a = await attempt(t, index, bytes, sha)
    attempts.push(a)
    if (a.status !== 429) break
    let retryAfter = 2
    try {
      retryAfter = Number((JSON.parse(a.detail) as { retry_after_secs?: unknown }).retry_after_secs) || 2
    } catch {
      // keep the default
    }
    await sleep(1000 * retryAfter)
  }
  return attempts
}

const main = async (): Promise<void> => {
  const origin = originFromArgv()
  const t: Target = { origin, host: tenantHost(origin, "cf-media-load.test") }
  console.log(`cf-media-load: tenant ${t.host} via ${origin}`)
  const bodies = Array.from({ length: UPLOADS }, (_, i) => body(i))
  // Prime: store each body once, one at a time (a no-op after the first run).
  for (const [i, b] of bodies.entries()) {
    const run = await upload(t, i, b)
    const last = run[run.length - 1]!
    check(last.status === 200, `prime upload ${i}: want 200, got ${last.status} (${last.detail})`)
  }

  const ws = await connect(t)
  let closed: string | undefined
  ws.on("close", (code, reason) => (closed ??= `closed ${code} ${reason.toString()}`))
  ws.on("error", (e) => (closed ??= `error ${e.message}`))

  const pending = new Map<string, { sent: number; phase: "baseline" | "load" }>()
  const latencies = { baseline: [] as number[], load: [] as number[] }
  const refusals: string[] = []
  ws.on("message", (raw) => {
    const msg = JSON.parse(String(raw)) as unknown[]
    const id = typeof msg[1] === "string" ? msg[1] : ""
    const req = pending.get(id)
    if (req === undefined) return
    if (msg[0] === "EOSE") {
      pending.delete(id)
      latencies[req.phase].push(performance.now() - req.sent)
      ws.send(JSON.stringify(["CLOSE", id]))
    } else if (msg[0] === "CLOSED") {
      pending.delete(id)
      refusals.push(`${id}: ${String(msg[2])}`)
    }
  })

  let phase: "baseline" | "load" = "baseline"
  let seq = 0
  const ticker = setInterval(() => {
    if (closed !== undefined) return
    const id = `load-${seq++}`
    pending.set(id, { sent: performance.now(), phase })
    ws.send(JSON.stringify(["REQ", id, { kinds: [1], limit: 5 }]))
  }, REQ_EVERY_MS)

  await sleep(BASELINE_MS)
  phase = "load"
  const started = performance.now()
  const runs = await Promise.all(bodies.map((b, i) => upload(t, i, b)))
  const uploads = runs.flat()
  const uploadMs = performance.now() - started
  await sleep(TAIL_MS)
  clearInterval(ticker)

  // Every REQ must be answered: wait out the stragglers.
  const deadline = performance.now() + EOSE_TIMEOUT_MS
  while (pending.size > 0 && performance.now() < deadline && closed === undefined) await sleep(50)
  const unanswered = pending.size
  const socketState = closed
  ws.close()

  const base = stats(latencies.baseline)
  const load = stats(latencies.load)
  console.log(`  baseline EOSE: ${fmt(base)}`)
  console.log(`  under load EOSE: ${fmt(load)}`)
  for (const run of runs) {
    console.log(`  upload ${run[0]!.index}: ${run.map((u) => `${u.status} in ${u.ms.toFixed(0)}ms`).join(", then ")} (${run[run.length - 1]!.detail.slice(0, 60)})`)
  }

  check(socketState === undefined, `the WebSocket did not survive the upload burst: ${socketState}`)
  check(refusals.length === 0, `REQs were refused: ${refusals.slice(0, 3).join("; ")}`)
  check(unanswered === 0, `${unanswered} REQ(s) never got EOSE within ${EOSE_TIMEOUT_MS} ms`)
  check(load.n >= 3, `only ${load.n} REQs were answered while uploading; the burst was too short to measure`)
  check(load.p95 < P95_LIMIT_MS, `p95 EOSE under load ${load.p95.toFixed(1)}ms >= ${P95_LIMIT_MS}ms (LOAD_P95_MS)`)
  for (const u of uploads) {
    check(u.status === 200 || u.status === 429, `upload ${u.index} answered ${u.status} (${u.detail}); want 200 or 429`)
  }
  const ok = runs.filter((run) => run[run.length - 1]!.status === 200).length
  const refused = uploads.filter((u) => u.status === 429).length
  check(ok >= 1, "no upload succeeded: nothing was loaded")
  console.log(
    `cf-media-load OK: ${seq} REQs all answered, socket open, p95 ${load.p95.toFixed(1)}ms under load ` +
      `(baseline ${base.p95.toFixed(1)}ms, limit ${P95_LIMIT_MS}ms); uploads ${ok}/${UPLOADS} stored, ${refused} budget 429s on the way, in ${(uploadMs / 1000).toFixed(1)}s`
  )
}

main().catch((error: unknown) => {
  console.error(`cf-media-load FAILED: ${error instanceof Error ? error.message : String(error)}`)
  process.exit(1)
})
