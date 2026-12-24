/**
 * Byte readers shared by the media validators. Out-of-range reads yield 0,
 * so a truncated header reads as zeros rather than throwing.
 */

export const byteAt = (bytes: Uint8Array, i: number): number => bytes[i] ?? 0

export const startsWith = (bytes: Uint8Array, sig: readonly number[], at = 0): boolean =>
  bytes.length >= at + sig.length && sig.every((v, i) => bytes[at + i] === v)

/** Bytes `[start, end)` as one char per byte (latin1), in 8 KiB `fromCharCode` chunks (linear time and memory). */
export const ascii = (bytes: Uint8Array, start: number, end: number): string => {
  // (A negative start reads as NULs, as the old char-by-char reader did.)
  if (start < 0) return "\0".repeat(Math.max(0, Math.min(0, end, bytes.length) - start)) + ascii(bytes, 0, end)
  const from = start
  const to = Math.min(end, bytes.length)
  if (to - from <= 0) return ""
  if (to - from <= 8192) return String.fromCharCode(...bytes.subarray(from, to))
  const parts: string[] = []
  for (let i = from; i < to; i += 8192) parts.push(String.fromCharCode(...bytes.subarray(i, Math.min(i + 8192, to))))
  return parts.join("")
}

export const be32 = (bytes: Uint8Array, i: number): number =>
  ((byteAt(bytes, i) << 24) | (byteAt(bytes, i + 1) << 16) | (byteAt(bytes, i + 2) << 8) | byteAt(bytes, i + 3)) >>> 0

export const le32 = (bytes: Uint8Array, i: number): number =>
  (byteAt(bytes, i) | (byteAt(bytes, i + 1) << 8) | (byteAt(bytes, i + 2) << 16) | (byteAt(bytes, i + 3) << 24)) >>> 0

export const le16 = (bytes: Uint8Array, i: number): number => byteAt(bytes, i) | (byteAt(bytes, i + 1) << 8)

export const be16 = (bytes: Uint8Array, i: number): number => (byteAt(bytes, i) << 8) | byteAt(bytes, i + 1)
