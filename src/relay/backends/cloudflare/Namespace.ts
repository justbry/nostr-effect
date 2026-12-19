/**
 * The one place a tenant's Durable Object namespace is chosen.
 *
 * A Durable Object's jurisdiction is part of its id and cannot change after the
 * object exists: `idFromName("t")` and `jurisdiction("us").idFromName("t")` name
 * two different objects with two different storages. So every caller has to
 * resolve the namespace the same way, and `DO_JURISDICTION` has to be set
 * before the first byte of a tenant is written. Nothing outside this file may
 * call `idFromName` on the relay namespace (see Namespace.test.ts).
 */
import type { Env } from "./NostrRelayDO.js"

/** What `DO_JURISDICTION` may hold. Unset and "none" both mean no jurisdiction. */
export const JURISDICTIONS = ["us", "none"] as const

/**
 * The namespace tenants live in: `NOSTR_RELAY.jurisdiction("us")` when
 * `DO_JURISDICTION` is "us", the plain namespace when it is unset or "none".
 * Anything else throws, empty string included: a mistyped value must stop the
 * Worker, not quietly create objects outside the jurisdiction.
 */
export const tenantNamespace = (env: Pick<Env, "NOSTR_RELAY" | "DO_JURISDICTION">): DurableObjectNamespace => {
  const jurisdiction = env.DO_JURISDICTION
  if (jurisdiction === undefined || jurisdiction === "none") return env.NOSTR_RELAY
  if (jurisdiction === "us") return env.NOSTR_RELAY.jurisdiction("us")
  throw new Error(`DO_JURISDICTION must be "us" or "none" (or unset), got ${JSON.stringify(jurisdiction)}`)
}

/** The Durable Object stub of `name` (a tenant key, or a mount's instance name) in {@link tenantNamespace}. */
export const stubFor = (
  env: Pick<Env, "NOSTR_RELAY" | "DO_JURISDICTION">,
  name: string
): DurableObjectStub => {
  const namespace = tenantNamespace(env)
  return namespace.get(namespace.idFromName(name))
}
