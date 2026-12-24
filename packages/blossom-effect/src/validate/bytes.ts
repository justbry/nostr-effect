/**
 * Byte readers shared by the media validators. Out-of-range reads yield 0,
 * so a truncated header reads as zeros rather than throwing.
 */

export const byteAt = (bytes: Uint8Array, i: number): number => bytes[i] ?? 0

export const startsWith = (bytes: Uint8Array, sig: readonly number[], at = 0): boolean =>
  bytes.length >= at + sig.length && sig.every((v, i) => bytes[at + i] === v)

export const ascii = (bytes: Uint8Array, start: number, end: number): string => {
  let out = ""
  for (let i = start; i < Math.min(end, bytes.length); i++) out += String.fromCharCode(byteAt(bytes, i))
  return out
}

export const be32 = (bytes: Uint8Array, i: number): number =>
  ((byteAt(bytes, i) << 24) | (byteAt(bytes, i + 1) << 16) | (byteAt(bytes, i + 2) << 8) | byteAt(bytes, i + 3)) >>> 0

export const le32 = (bytes: Uint8Array, i: number): number =>
  (byteAt(bytes, i) | (byteAt(bytes, i + 1) << 8) | (byteAt(bytes, i + 2) << 16) | (byteAt(bytes, i + 3) << 24)) >>> 0

export const le16 = (bytes: Uint8Array, i: number): number => byteAt(bytes, i) | (byteAt(bytes, i + 1) << 8)

export const be16 = (bytes: Uint8Array, i: number): number => (byteAt(bytes, i) << 8) | byteAt(bytes, i + 1)
