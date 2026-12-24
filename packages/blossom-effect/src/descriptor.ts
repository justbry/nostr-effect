/**
 * The Buzz `BlobDescriptor` an upload answers with, and the headers a stored
 * blob is served with. Moved verbatim from
 * src/relay/backends/cloudflare/DoMedia.ts (stage 1).
 */
import { mediaBase } from "./paths.js"
import { serveInline } from "./validate/file.js"

/** Buzz `BlobDescriptor`: the JSON an upload answers with. */
export interface BlobDescriptor {
  url: string
  sha256: string
  size: number
  type: string
  uploaded: number
  dim?: string
  duration?: number
}

/** Build the descriptor of `<sha256>.<ext>` from its stored metadata. */
export const descriptorFrom = (url: URL, sha256: string, ext: string, meta: Record<string, string>): BlobDescriptor => {
  const descriptor: BlobDescriptor = {
    url: `${mediaBase(url)}/${sha256}.${ext}`,
    sha256,
    size: Number(meta.size ?? 0),
    type: meta.mime ?? "application/octet-stream",
    uploaded: Number(meta.uploaded ?? 0),
  }
  if (meta.dim) descriptor.dim = meta.dim
  if (meta.duration) descriptor.duration = Number(meta.duration)
  return descriptor
}

/** Response headers for a served blob of `mime`, after `extra` (CORS). */
export const blobHeaders = (mime: string, extra: Record<string, string>): Record<string, string> => ({
  ...extra,
  "Content-Type": mime,
  "Content-Disposition": serveInline(mime) ? "inline" : "attachment",
  "Cache-Control": "private, max-age=31536000, immutable",
  "Content-Security-Policy": "default-src 'none'",
  "X-Content-Type-Options": "nosniff",
  "Accept-Ranges": "bytes",
})
