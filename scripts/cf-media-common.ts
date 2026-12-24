/**
 * Shared bits of scripts/cf-media-smoke.ts and scripts/cf-media-load.ts: plain
 * HTTP with a chosen Host header (every host is its own tenant, so each script
 * talks to a throwaway tenant and never touches the one the Buzz e2e uses),
 * kind 24242 Blossom tokens and NIP-42 AUTH, signed with nostr-effect's own pure.ts.
 */
import { createHash } from "node:crypto"
import http from "node:http"
import { finalizeEvent, generateSecretKey, getPublicKey } from "../src/wrappers/pure.js"

export interface Reply {
  readonly status: number
  readonly headers: http.IncomingHttpHeaders
  readonly body: Buffer
}

export interface Target {
  /** `127.0.0.1:<port>`: where the relay listens. */
  readonly origin: string
  /** `Host` header sent, i.e. the tenant. */
  readonly host: string
}

/** The relay origin from argv[2] (`http://127.0.0.1:8788`). */
export const originFromArgv = (): string => {
  const raw = process.argv[2]
  if (raw === undefined) throw new Error("usage: tsx <script> http://127.0.0.1:<port>")
  return new URL(raw).host
}

/** A tenant host on the relay's port, e.g. `cf-media-smoke.test:8788`. */
export const tenantHost = (origin: string, name: string): string => `${name}:${origin.split(":")[1] ?? "80"}`

export const request = (
  target: Target,
  method: string,
  path: string,
  headers: Record<string, string> = {},
  body?: Uint8Array
): Promise<Reply> =>
  new Promise((resolve, reject) => {
    const [hostname, port] = target.origin.split(":")
    const req = http.request(
      {
        hostname,
        port: Number(port),
        method,
        path,
        headers: {
          host: target.host,
          ...(body === undefined ? {} : { "content-length": String(body.byteLength) }),
          ...headers,
        },
      },
      (res) => {
        const chunks: Buffer[] = []
        res.on("data", (c: Buffer) => chunks.push(c))
        res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks) }))
        res.on("error", reject)
      }
    )
    req.on("error", reject)
    const payload = body === undefined ? undefined : Buffer.from(body.buffer, body.byteOffset, body.byteLength)
    // With `Expect: 100-continue` the body goes only once the server asks for it
    // (workerd does when the Worker starts reading), so a refusal answered before
    // the body is read arrives whole instead of racing a reset of the upload.
    if (payload !== undefined && headers.expect === "100-continue") req.on("continue", () => req.end(payload))
    else req.end(payload)
  })

export const sha256Hex = (bytes: Uint8Array): string => createHash("sha256").update(bytes).digest("hex")

export interface Key {
  readonly sk: Uint8Array
  readonly pk: string
}

export const newKey = (): Key => {
  const sk = generateSecretKey()
  return { sk, pk: getPublicKey(sk) }
}

const now = (): number => Math.floor(Date.now() / 1000)

/** `Authorization: Nostr <base64>` for a kind 24242 token scoped to `sha256`. */
export const blossomAuth = (key: Key, verb: "upload" | "get" | "delete", sha256: string, extra: string[][] = []): string => {
  const event = finalizeEvent(
    {
      kind: 24242,
      created_at: now(),
      content: verb === "upload" ? "Upload blob" : verb === "get" ? "Get blob" : "Delete blob",
      tags: [
        ["t", verb],
        ["x", sha256],
        ["expiration", String(now() + 600)],
        ...extra,
      ],
    },
    key.sk
  )
  return `Nostr ${Buffer.from(JSON.stringify(event)).toString("base64")}`
}

/** A signed event template, e.g. a kind 9040 ban. */
export const signed = (key: Key, kind: number, tags: string[][], content = ""): ReturnType<typeof finalizeEvent> =>
  finalizeEvent({ kind, created_at: now(), content, tags }, key.sk)

/** NIP-42 AUTH answer for `challenge` on relay URL `relay`. */
export const authEvent = (key: Key, relay: string, challenge: string): ReturnType<typeof finalizeEvent> =>
  signed(key, 22242, [
    ["relay", relay],
    ["challenge", challenge],
  ])

/** Throw with `message` unless `ok`. */
export function check(ok: boolean, message: string): asserts ok {
  if (!ok) throw new Error(message)
}
