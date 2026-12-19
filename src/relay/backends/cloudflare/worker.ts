/**
 * Cloudflare Worker Entrypoint
 *
 * Multi-tenant routing: every request host is its own community, served by its
 * own NostrRelayDO (own SQLite store, relay signing key and NIP-29 groups).
 */
import { NostrRelayDO, type Env } from "./NostrRelayDO.js"
import { UNMAPPED_HEADER, parseAllowedHosts, tenantKeyFromUrl } from "./Tenant.js"
import { isInternalPath, stripInternal } from "./RelayAuthority.js"

// Re-export the Durable Object class for the Worker runtime
export { NostrRelayDO }

/** DO that answers the host-agnostic NIP-11 document for hosts that are not tenants. */
const UNMAPPED_TENANT = "!unmapped"

const NOT_FOUND = () => new Response("not found", { status: 404 })

export default {
  /**
   * Route the request to the Durable Object named after its host.
   * With `ALLOWED_HOSTS` set, other hosts fail closed (404, no DO created);
   * only the static `application/nostr+json` document is still served to them,
   * so NIP-11 cannot reveal which hosts exist.
   */
  async fetch(request: Request, env: Env): Promise<Response> {
    // Internal calls (the RelayAuthority entrypoint) never come in by HTTP.
    if (isInternalPath(new URL(request.url).pathname)) return NOT_FOUND()
    let tenant = tenantKeyFromUrl(request.url)
    let forwarded = stripInternal(request)
    // Only the Worker may say a request is unmapped: drop any client-sent copy.
    if (request.headers.has(UNMAPPED_HEADER)) {
      const headers = new Headers(request.headers)
      headers.delete(UNMAPPED_HEADER)
      forwarded = new Request(forwarded, { headers })
    }
    const allowed = parseAllowedHosts(env.ALLOWED_HOSTS)
    if (allowed !== undefined && !allowed.has(tenant)) {
      const wantsNip11 =
        request.method === "GET" &&
        !request.headers.get("upgrade") &&
        (request.headers.get("accept") ?? "").includes("application/nostr+json")
      if (!wantsNip11) return NOT_FOUND()
      tenant = UNMAPPED_TENANT
      const headers = new Headers(forwarded.headers)
      headers.set(UNMAPPED_HEADER, "1")
      forwarded = new Request(forwarded, { headers })
    }
    const stub = env.NOSTR_RELAY.get(env.NOSTR_RELAY.idFromName(tenant))
    return stub.fetch(forwarded)
  },
}
