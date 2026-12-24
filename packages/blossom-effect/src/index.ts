/**
 * blossom-effect: a Blossom media server, client and media sanitizer on Effect v4.
 *
 * Stage 1 of docs/2026-12-24-blossom-effect-package.md is done: the
 * validators, auth, paths, range, body, descriptor and imeta rules moved here
 * from src/relay/backends/cloudflare/DoMedia*.ts without changing behaviour
 * (one intended deviation: a malformed auth event is 401, not 500). The DO
 * relay lane imports them through the subpath exports; this entry re-exports
 * the public surface of every module. Stage 2 wraps them in Effect services.
 *
 * Boundary (enforced by test/boundary.test.ts): no import of nostr-effect,
 * Cloudflare, ws, postgres or `node:` modules from src/. Hosts plug in through
 * Effect services instead.
 */
export {
  MediaError,
  RateLimitedError,
  disallowed,
  invalidImage,
  invalidVideo,
  metadataForbidden,
  tooLarge,
  unauthorized,
} from "./errors.js"
export {
  BUZZ_LIMITS,
  DEFAULT_MAX_UPLOAD_BYTES,
  classify,
  isSafeExt,
  looksLikeIsoBmff,
  looksLikeMp4,
  serveInline,
  sniff,
  validateFileContent,
  validateImage,
  validateMp4,
  type Classified,
  type Sniffed,
  type VideoMeta,
} from "./validate/index.js"
export {
  FUTURE_SKEW_SECS,
  PROOF_WINDOW_SECS,
  extractBlossomAuth,
  normalizeServerHost,
  verifyBlossomAuthEvent,
  verifyEventSignature,
  verifyGetScope,
  verifySchnorr,
  type AuthVerb,
  type BlossomAuthEvent,
} from "./auth/token.js"
export {
  extInMediaUrl,
  hasHex64,
  hashInMediaUrl,
  isLocalMediaUrl,
  isMediaRoute,
  mediaBase,
  mediaBasesFromRelayUrls,
  parseMediaPath,
} from "./paths.js"
export { MAX_RANGE_CHUNK, parseByteRange } from "./range.js"
export { readBounded, sha256Hex } from "./body.js"
export { blobHeaders, descriptorFrom, type BlobDescriptor } from "./descriptor.js"
export {
  ALLOWED_IMETA_KEYS,
  MEDIA_MIMES,
  MIME_EXT,
  SINGLETON_IMETA_KEYS,
  isWellFormedMime,
  validateImetaTags,
  verifyImetaBlobs,
  type ImetaBucket,
  type ImetaObjectHead,
} from "./imeta.js"
