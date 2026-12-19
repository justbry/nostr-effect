/**
 * Cloudflare Worker Entrypoint
 *
 * Multi-tenant routing: every request host is its own community, served by its
 * own NostrRelayDO (own SQLite store, relay signing key and NIP-29 groups).
 */
import { NostrRelayDO, type Env } from "./NostrRelayDO.js"
import { UNMAPPED_HEADER, parseAllowedHosts, tenantKeyFromUrl } from "./Tenant.js"
import { isInternalPath, stripInternal } from "./RelayAuthority.js"
import { stubFor } from "./Namespace.js"
import { handleImportDoor, isImportPath } from "./DoImport.js"

// Re-export the Durable Object class for the Worker runtime
export { NostrRelayDO }

/** DO that answers the host-agnostic NIP-11 document for hosts that are not tenants. */
const UNMAPPED_TENANT = "!unmapped"

const NOT_FOUND = () => new Response("not found", { status: 404 })

/** Paths of a tenant host that belong to the git gateway, not to the relay. */
const GIT_PREFIX = "/git/"

export default {
  /**
   * Route the request to the Durable Object named after its host.
   * With `ALLOWED_HOSTS` set, other hosts fail closed (404, no DO created);
   * only the static `application/nostr+json` document is still served to them,
   * so NIP-11 cannot reveal which hosts exist.
   *
   * Two things answer before the tenant's relay does: the import door
   * (`/__import/*`, token-gated, DoImport.ts) and, on a tenant host, the git
   * gateway (`/git/*`, forwarded through the optional `GIT` service binding).
   */
  async fetch(request: Request, env: Env): Promise<Response> {
    // Internal calls (the RelayAuthority entrypoint) never come in by HTTP.
    const { pathname } = new URL(request.url)
    if (isInternalPath(pathname)) return NOT_FOUND()
    if (isImportPath(pathname)) return handleImportDoor(request, env)
    let tenant = tenantKeyFromUrl(request.url)
    let forwarded = stripInternal(request)
    // Only the Worker may say a request is unmapped: drop any client-sent copy.
    if (request.headers.has(UNMAPPED_HEADER)) {
      // From `forwarded`, not `request`: the internal marker is already gone from it.
      const headers = new Headers(forwarded.headers)
      headers.delete(UNMAPPED_HEADER)
      forwarded = new Request(forwarded, { headers })
    }
    const allowed = parseAllowedHosts(env.ALLOWED_HOSTS)
    // Git of a tenant host goes to the gateway with the original URL and Host; the
    // internal and unmapped markers are already stripped from `forwarded`. Only a
    // host ALLOWED_HOSTS names: with the list unset every host would be a tenant.
    if (pathname.startsWith(GIT_PREFIX) && allowed !== undefined && allowed.has(tenant)) {
      return env.GIT === undefined ? new Response("git unavailable", { status: 503 }) : env.GIT.fetch(forwarded)
    }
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
    return stubFor(env, tenant).fetch(forwarded)
  },
}
