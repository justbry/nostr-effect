/**
 * CORS headers of the relay's public HTTP surface: NIP-11, the HTTP bridge and
 * Blossom media. The relay object and the Worker's media path both send these,
 * so they cannot drift apart.
 */
export const RELAY_CORS_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "Accept, Content-Type, Authorization, X-Pubkey, X-Auth-Tag, X-SHA-256, Range",
  "Access-Control-Allow-Methods": "GET, HEAD, POST, PUT, DELETE, OPTIONS",
  "Access-Control-Expose-Headers": "Content-Length, Content-Range, Accept-Ranges, Retry-After",
})
