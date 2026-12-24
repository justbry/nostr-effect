/**
 * blossom-effect: a Blossom media server, client and media sanitizer on Effect v4.
 *
 * Stage 1 of docs/2026-12-24-blossom-effect-package.md is done: the
 * validators, auth, paths, range, body, descriptor and imeta rules moved here
 * from src/relay/backends/cloudflare/DoMedia*.ts without changing behaviour
 * (one intended deviation: a malformed auth event is 401, not 500). The DO
 * relay lane imports them through the subpath exports; this entry re-exports
 * the public surface of every module. Stage 2 adds the Effect services: the
 * BlobStore and BlobIndex storage ports, the Hooks host port, the upload budget
 * and the host-agnostic handler (`makeHandler`, `toFetchHandler`). The BlobStore
 * contract suite (`blossom-effect/testing`) is not re-exported here: it imports
 * the test runner.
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
  locationForbidden,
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
export {
  METADATA_MODES,
  atLeast,
  effectiveMode,
  isMetadataMode,
  metadataTag,
  requestedMode,
  type MetadataMode,
} from "./metadata.js"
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
export {
  BlobStore,
  StoreError,
  type ByteRange,
  type StoredBody,
  type StoredHead,
} from "./store/BlobStore.js"
export { BlobIndex, BlobIndexFromStore, type IndexedBlob } from "./store/BlobIndex.js"
export { makeMemoryStore, type MemoryEntry, type MemoryStore } from "./store/memory.js"
export {
  Denied,
  GateResponse,
  HostUnavailable,
  Hooks,
  RateLimited,
  type Attestation,
  type AuthorizeError,
  type AuthorizeInput,
  type Authorized,
  type Verb,
} from "./server/Hooks.js"
export {
  BUDGET_RETRY_AFTER_SECS,
  DEFAULT_UPLOAD_BUDGET_BYTES,
  UploadBudget,
  budgetRefusal,
  uploadCost,
} from "./server/budget.js"
export { UnconfiguredStorage, makeHandler, type HandlerOptions } from "./server/handler.js"
export { toFetchHandler } from "./server/fetch.js"
export { sanitize, type SanitizeOptions, type Sanitized } from "./sanitize/index.js"
export {
  BLOSSOM_AUTH_KIND,
  BlossomClient,
  BlossomClientLive,
  BlossomForbidden,
  BlossomHttpError,
  BlossomInvalidInput,
  BlossomInvalidResponse,
  BlossomNetworkError,
  BlossomNotFound,
  BlossomRateLimited,
  BlossomServerError,
  BlossomSignerError,
  BlossomTooLarge,
  BlossomUnauthorized,
  BlossomUnprocessable,
  BlossomUnsupported,
  encodeAuthHeader,
  imetaTag,
  layerBlossomClient,
  makeBlossomClient,
  type BlobContent,
  type BlobHead,
  type BlobRange,
  type BlobRoute,
  type BlossomClientDeps,
  type BlossomError,
  type BlossomStatusError,
  type CallOptions,
  type DeleteOptions,
  type EventTemplate,
  type GetOptions,
  type RangeOptions,
  type SignedEvent,
  type Signer,
  type UploadOptions,
} from "./client/BlossomClient.js"
export {
  BLOSSOM_USER_SERVER_LIST_KIND,
  buildUserServerListTags,
  createUserServerListTemplate,
  parseUserServerList,
} from "./client/serverList.js"
