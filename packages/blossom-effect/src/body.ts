/**
 * Upload body helpers: bounded buffering and SHA-256. Moved verbatim from
 * src/relay/backends/cloudflare/DoMedia.ts (stage 1). Uses only web-standard
 * globals (`ReadableStream`, `crypto.subtle`).
 */
import { MediaError } from "./errors.js"

/** Lowercase hex SHA-256 of `bytes`. */
export const sha256Hex = async (bytes: Uint8Array): Promise<string> => {
  const digest = await crypto.subtle.digest("SHA-256", bytes)
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("")
}

/**
 * Buffer a request body, giving up past `maxBytes`. The cap holds while
 * reading, so a lying or absent Content-Length cannot grow memory unbounded.
 */
export const readBounded = async (body: ReadableStream<Uint8Array> | null, maxBytes: number): Promise<Uint8Array> => {
  if (body === null) return new Uint8Array(0)
  const reader = body.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    total += value.byteLength
    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined)
      throw new MediaError(413, "file too large")
    }
    chunks.push(value)
  }
  const out = new Uint8Array(total)
  let at = 0
  for (const chunk of chunks) {
    out.set(chunk, at)
    at += chunk.byteLength
  }
  return out
}
