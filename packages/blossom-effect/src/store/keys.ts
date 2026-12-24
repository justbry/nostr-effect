/**
 * Bookkeeping keys next to the blobs (stage 3, BUD-12 delete). None of them
 * starts with a hex digit, so the `<sha256>.` prefix lists of reads and imeta
 * never see them.
 *
 * - `_uploads/<sha256>/<tenant>/<pubkey>`: an uploader marker, an empty
 *   object written by every accepted upload, the dedup short-circuit
 *   included. Hash first, so "does any tenant still hold this blob" is one
 *   list of `_uploads/<sha256>/`. The tenant is in every key, so one tenant's
 *   admin cannot take down what another tenant's members uploaded.
 * - `_trash/<sha256>.<ext>`: a soft-deleted blob, with its metadata. The
 *   bucket's lifecycle rule (owner's configuration) expires the prefix.
 */
export const UPLOADS_PREFIX = "_uploads/"
export const TRASH_PREFIX = "_trash/"

/** Every tenant's markers for a blob. */
export const blobMarkersPrefix = (sha256: string): string => `${UPLOADS_PREFIX}${sha256}/`
/** One tenant's markers for a blob. */
export const tenantMarkersPrefix = (sha256: string, tenant: string): string => `${blobMarkersPrefix(sha256)}${tenant}/`
/** One uploader's marker. */
export const uploaderMarkerKey = (sha256: string, tenant: string, pubkey: string): string =>
  `${tenantMarkersPrefix(sha256, tenant)}${pubkey}`
/** Where a soft-deleted blob key is kept. */
export const trashKey = (blobKey: string): string => `${TRASH_PREFIX}${blobKey}`
