/**
 * Multi-tenant host routing for the Cloudflare backend.
 *
 * Every request host is its own community (Buzz's model): the Worker names the
 * Durable Object after the host, so each host owns an isolated SQLite store,
 * relay signing key and set of NIP-29 groups. Pure helpers, no Workers APIs.
 */

/** Tenant key shared by every loopback spelling, so single-host dev keeps working. */
export const LOOPBACK_TENANT = "localhost"

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]", "0.0.0.0"])

/** Most distinct host authorities (host:port) one tenant records for NIP-42. */
export const MAX_TENANT_AUTHORITIES = 16

/** Lowercase hostname of `host` (a `Host` header or URL authority), port stripped. */
export function hostnameOf(host: string): string {
  const h = host.trim().toLowerCase()
  if (h.startsWith("[")) {
    const end = h.indexOf("]")
    return end < 0 ? h : h.slice(0, end + 1)
  }
  const colon = h.indexOf(":")
  const name = colon < 0 ? h : h.slice(0, colon)
  return name.endsWith(".") ? name.slice(0, -1) : name
}

/** Tenant key for a hostname: itself, except loopback names which collapse to one. */
export function tenantKey(hostname: string): string {
  const name = hostnameOf(hostname)
  return LOOPBACK_HOSTS.has(name) ? LOOPBACK_TENANT : name
}

/** Tenant key for a request, derived from its URL host (never from client-chosen fields). */
export function tenantKeyFromUrl(url: string): string {
  return tenantKey(new URL(url).hostname)
}

/**
 * Header the Worker sets on requests it routes to the shared "unmapped" Durable
 * Object (a host outside `ALLOWED_HOSTS`). It is stripped from every other
 * request, so a client cannot send it to change what a tenant advertises.
 */
export const UNMAPPED_HEADER = "x-relay-unmapped"

/** Parse the optional `ALLOWED_HOSTS` env value. Undefined means every host is a tenant. */
export function parseAllowedHosts(value: string | undefined): ReadonlySet<string> | undefined {
  if (value === undefined) return undefined
  const hosts = value
    .split(",")
    .map((h) => tenantKey(h))
    .filter((h) => h.length > 0)
  return hosts.length === 0 ? undefined : new Set(hosts)
}

/** `host:port` authority of a URL, lowercased. */
export function authorityOf(url: string): string {
  return new URL(url).host.toLowerCase()
}

/**
 * Relay URLs a NIP-42 AUTH `relay` tag may name for `tenant`: the authorities
 * clients actually reached it on, plus the configured `RELAY_URLS` that belong
 * to the same tenant. URLs of other tenants are dropped, so one host's AUTH
 * never validates on another even when RELAY_URLS lists both.
 */
export function allowedRelayUrls(
  tenant: string,
  authorities: Iterable<string>,
  configured: readonly string[]
): string[] {
  const urls: string[] = []
  for (const authority of authorities) {
    if (tenantKey(authority) === tenant) urls.push(`ws://${authority}`)
  }
  for (const entry of configured) {
    try {
      if (tenantKey(new URL(entry).hostname) === tenant) urls.push(entry)
    } catch {
      // not a URL: cannot name any tenant
    }
  }
  return urls
}
