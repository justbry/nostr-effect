/**
 * Limits and the generic-file MIME policy.
 */
import { disallowed, tooLarge } from "../errors.js"
import { looksLikeIsoBmff, sniff, type Sniffed } from "./sniff.js"

/** Buzz's per-type caps (`BUZZ_MAX_*_BYTES` defaults). */
export const BUZZ_LIMITS = {
  image: 50 * 1024 * 1024,
  gif: 10 * 1024 * 1024,
  video: 500 * 1024 * 1024,
  file: 100 * 1024 * 1024,
} as const

/** Largest body the Worker buffers by default; bounds DO memory (128 MiB). */
export const DEFAULT_MAX_UPLOAD_BYTES = 32 * 1024 * 1024

/** Active-content and native-executable types refused on the generic path. */
export const BLOCKED_FILE_MIME_TYPES = new Set([
  "application/xhtml+xml",
  "image/svg+xml",
  "application/javascript",
  "text/javascript",
  "application/x-msdownload",
  "application/x-executable",
  "application/vnd.microsoft.portable-executable",
  "application/x-mach-binary",
  "application/x-sharedlib",
  "application/x-elf",
  "application/x-msi",
  "application/vnd.android.package-archive",
  "application/x-apple-diskimage",
])

/** Whether a stored blob renders inline (images and video) or downloads. */
export const serveInline = (mime: string): boolean => mime.startsWith("image/") || mime.startsWith("video/")

/** Whether a path-segment extension is a safe token (1-8 lowercase alphanumerics). */
export const isSafeExt = (ext: string): boolean => /^[a-z0-9]{1,8}$/.test(ext)

/**
 * Validate the generic-file path. Recognised image, video and audio must use
 * their own validators (or are refused), executables and active content are
 * denied, and anything without a signature is an opaque `octet-stream`.
 */
export const validateFileContent = (bytes: Uint8Array, maxBytes: number): Sniffed => {
  if (bytes.length > Math.min(maxBytes, BUZZ_LIMITS.file)) throw tooLarge()
  if (looksLikeIsoBmff(bytes)) throw disallowed(sniff(bytes)?.mime ?? "application/iso-bmff")
  const kind = sniff(bytes)
  if (kind === undefined) return { mime: "application/octet-stream", ext: "bin" }
  if (kind.mime.startsWith("image/") || kind.mime.startsWith("video/") || kind.mime.startsWith("audio/")) {
    throw disallowed(kind.mime)
  }
  if (BLOCKED_FILE_MIME_TYPES.has(kind.mime)) throw disallowed(kind.mime)
  return kind
}
