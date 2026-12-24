/**
 * HTTP `Range: bytes=` parsing for media reads. Moved verbatim from
 * src/relay/backends/cloudflare/DoMedia.ts (stage 1).
 */

/** Parse a single `Range: bytes=` value against `total`; undefined if unsatisfiable. */
export const parseByteRange = (range: string, total: number): [number, number] | undefined => {
  const m = /^bytes=(\d*)-(\d*)$/.exec(range)
  if (m === null) return undefined
  const [, startStr = "", endStr = ""] = m
  if (startStr === "") {
    const n = Number(endStr)
    if (!Number.isFinite(n) || n === 0 || total === 0) return undefined
    return [Math.max(total - n, 0), total - 1]
  }
  const start = Number(startStr)
  const end = endStr === "" ? Number.MAX_SAFE_INTEGER : Number(endStr)
  if (start > end) return undefined
  return [start, end]
}

/** Largest bytes returned by one 206 response (16 MiB). */
export const MAX_RANGE_CHUNK = 16 * 1024 * 1024
