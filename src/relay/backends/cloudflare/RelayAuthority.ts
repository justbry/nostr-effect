/**
 * The relay's admission gate as a service call, for the git gateway.
 *
 * The gateway (`b4u-git`) asks, for one tenant and one key, whether the key may
 * use the relay: the relay-membership gate, then the community-ban gate, with
 * the key's NIP-OA tag judged at the `created_at` of its signed NIP-98 event.
 * `entry.ts` exposes {@link requestAdmission} as the `admission` method of the
 * named `RelayAuthority` WorkerEntrypoint, reachable only by service binding.
 *
 * The Durable Object is a plain class (no RPC), so the call is an internal
 * `fetch` to a path the public Worker never forwards (see {@link stripInternal}).
 * An unknown tenant, a bad argument or a failing Durable Object throws: the
 * caller answers 503 and caches nothing, it never reads an error as a refusal.
 */
import type { Admission, AttestationInput, Env } from "./NostrRelayDO.js"
import type { RepoAccess } from "./DoGitAccess.js"
import { isHexPubkey } from "./DoMembership.js"
import { parseAllowedHosts, tenantKey } from "./Tenant.js"

/** Path the Durable Object answers admission questions on. Never routable from outside. */
export const ADMISSION_PATH = "/__internal/admission"

/** Path the Durable Object answers git read-gate questions on. */
export const REPO_ACCESS_PATH = "/__internal/repo-access"

/** Marks a request as sent by the Worker's own entrypoint. The public paths delete it. */
export const INTERNAL_HEADER = "x-relay-internal"

/** What the gateway sends. `authTag` is the NIP-OA tag (array, or its JSON text). */
export interface AdmissionArgs {
  readonly tenant: string
  readonly pubkey: string
  readonly authTag?: readonly string[] | string | null
  /** `created_at` of the signed NIP-98 event the tag came with. Without it a tag is no credential. */
  readonly authCreatedAt?: number
}

/** A copy of `request` without the internal marker, or `request` itself when it has none. */
export const stripInternal = (request: Request): Request => {
  if (!request.headers.has(INTERNAL_HEADER)) return request
  const headers = new Headers(request.headers)
  headers.delete(INTERNAL_HEADER)
  return new Request(request, { headers })
}

/** Whether a public request names the internal path; the Worker answers these with 404. */
export const isInternalPath = (pathname: string): boolean => pathname.startsWith("/__internal/")

const asAttestation = (args: AdmissionArgs): AttestationInput | undefined => {
  const tag = args.authTag
  if (tag === undefined || tag === null) return undefined
  if (typeof tag === "string") return { tag, createdAt: args.authCreatedAt }
  if (!Array.isArray(tag) || !tag.every((v) => typeof v === "string")) {
    throw new Error("admission: authTag must be an array of strings or its JSON text")
  }
  return { tag, createdAt: args.authCreatedAt }
}

/** The arguments of {@link requestRepoAccess}: an admission question about one repo. */
export interface RepoAccessArgs extends AdmissionArgs {
  /** 64 hex pubkey of the 30617 author, from the clone URL. */
  readonly owner: string
  /** The repo name: the `d` tag of its announcement. */
  readonly repo: string
}

const askTenant = async (
  env: Pick<Env, "NOSTR_RELAY" | "ALLOWED_HOSTS">,
  args: AdmissionArgs,
  path: string,
  extra: Record<string, string>
): Promise<unknown> => {
  if (typeof args !== "object" || args === null) throw new Error("admission: arguments required")
  if (typeof args.tenant !== "string" || args.tenant.trim() === "") throw new Error("admission: tenant required")
  if (!isHexPubkey(args.pubkey)) throw new Error("admission: pubkey must be 64 lowercase hex")
  if (args.authCreatedAt !== undefined && !Number.isSafeInteger(args.authCreatedAt)) {
    throw new Error("admission: authCreatedAt must be an integer")
  }
  const attestation = asAttestation(args)

  const tenant = tenantKey(args.tenant)
  const allowed = parseAllowedHosts(env.ALLOWED_HOSTS)
  if (allowed !== undefined && !allowed.has(tenant)) throw new Error(`admission: unknown tenant ${tenant}`)

  const stub = env.NOSTR_RELAY.get(env.NOSTR_RELAY.idFromName(tenant))
  const response = await stub.fetch(
    new Request(`https://${tenant}${path}`, {
      method: "POST",
      headers: { [INTERNAL_HEADER]: "admission", "content-type": "application/json" },
      body: JSON.stringify({
        pubkey: args.pubkey,
        ...extra,
        ...(attestation === undefined ? {} : { authTag: attestation.tag, authCreatedAt: attestation.createdAt }),
      }),
    })
  )
  if (!response.ok) throw new Error(`admission: relay answered ${response.status}`)
  return response.json()
}

/** Validate `args` and ask the tenant's Durable Object. Throws on anything but an answer. */
export const requestAdmission = async (
  env: Pick<Env, "NOSTR_RELAY" | "ALLOWED_HOSTS">,
  args: AdmissionArgs
): Promise<Admission> => (await askTenant(env, args, ADMISSION_PATH, {})) as Admission

/**
 * The git read gate: admission first, then the live 30617 and the caller's role
 * in its channel. `null` is a denial (missing, deleted, unbound or broken
 * announcement, non-member, unknown role, not admitted, banned); a throw is an
 * error, never a denial.
 */
export const requestRepoAccess = async (
  env: Pick<Env, "NOSTR_RELAY" | "ALLOWED_HOSTS">,
  args: RepoAccessArgs
): Promise<RepoAccess | null> => {
  if (typeof args !== "object" || args === null) throw new Error("admission: arguments required")
  if (typeof args.owner !== "string" || !isHexPubkey(args.owner.toLowerCase())) {
    throw new Error("repoAccess: owner must be 64 hex")
  }
  if (typeof args.repo !== "string" || args.repo === "") throw new Error("repoAccess: repo required")
  return (await askTenant(env, args, REPO_ACCESS_PATH, { owner: args.owner, repo: args.repo })) as RepoAccess | null
}
