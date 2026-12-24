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
import { Layer } from "effect"
import { isBlossomRoute, UnconfiguredStorage } from "blossom-effect/server"
import { DEFAULT_UPLOAD_BUDGET_BYTES, UploadBudget } from "blossom-effect/server/budget"
import { toFetchHandler } from "blossom-effect/server/fetch"
import { BlobIndexFromStore } from "blossom-effect/store/index"
import { mediaMaxBytesOf, type MediaBucket } from "./DoMedia.js"
import { RELAY_CORS_HEADERS } from "./Cors.js"
import { metadataPolicyOf } from "./media/metadataPolicy.js"
import { R2BlobStoreLive } from "./media/R2Adapter.js"
import { WorkerHooksLive } from "./media/hooks.js"

// Re-export the Durable Object class for the Worker runtime
export { NostrRelayDO }

/** DO that answers the host-agnostic NIP-11 document for hosts that are not tenants. */
const UNMAPPED_TENANT = "!unmapped"

const NOT_FOUND = () => new Response("not found", { status: 404 })

/** Paths of a tenant host that belong to the git gateway, not to the relay. */
const GIT_PREFIX = "/git/"

/** Upload bytes this isolate buffers at once, across tenants. Sized on first use. */
let uploadBudget: UploadBudget | undefined
const budgetFor = (env: Env): UploadBudget => {
  if (uploadBudget === undefined) {
    const limit = Number.parseInt(env.MEDIA_UPLOAD_BUDGET_BYTES ?? "", 10)
    uploadBudget = new UploadBudget(limit > 0 ? limit : DEFAULT_UPLOAD_BUDGET_BYTES)
  }
  return uploadBudget
}

/**
 * The media handler: blossom-effect over R2, asking the request's tenant object
 * one authorize question per request (media/hooks.ts). One runtime per `env`,
 * shared by every tenant: the tenant is read from each request's URL, the same
 * key `fetch` computes, so the cache does not grow with the number of hosts.
 */
const mediaHandlers = new WeakMap<Env, (request: Request) => Promise<Response>>()
const mediaHandlerFor = (env: Env): ((request: Request) => Promise<Response>) => {
  let handler = mediaHandlers.get(env)
  if (handler === undefined) {
    const bucket = env.MEDIA as unknown as MediaBucket | undefined
    const storage =
      bucket === undefined ? UnconfiguredStorage : Layer.provideMerge(BlobIndexFromStore, R2BlobStoreLive(bucket))
    handler = toFetchHandler(
      {
        maxBytes: mediaMaxBytesOf(env.MEDIA_MAX_BYTES),
        extraHeaders: { ...RELAY_CORS_HEADERS },
        tenant: (url) => tenantKeyFromUrl(url.href),
        budget: budgetFor(env),
        metadataAllowed: metadataPolicyOf(env.MEDIA_METADATA),
        unconfigured: bucket === undefined,
      },
      Layer.mergeAll(storage, WorkerHooksLive(env))
    )
    mediaHandlers.set(env, handler)
  }
  return handler
}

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
   *
   * Blossom media (GET/HEAD/PUT of the media routes, and BUD-12 DELETE) of a
   * tenant host is served here, from R2, so uploads never run inside the relay
   * object; the object is asked exactly one authorize question per request.
   * `MEDIA_VIA_OBJECT=true` forwards media to the object instead, as before
   * (rollback; the object has no delete, so a DELETE there is not served).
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
    // Unmapped hosts never reach media: only their NIP-11 got this far.
    if (tenant !== UNMAPPED_TENANT && env.MEDIA_VIA_OBJECT !== "true" && isBlossomRoute(request.method, pathname)) {
      return mediaHandlerFor(env)(forwarded)
    }
    return stubFor(env, tenant).fetch(forwarded)
  },
}
