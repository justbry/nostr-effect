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
import { isActor, isValidRepoName, type BackfillResult, parseHeadArg, parseRefsArg, parseUpdatesArg, type RefUpdate } from "./DoGitRepos.js"
import { stubFor } from "./Namespace.js"
import { parseAllowedHosts, tenantKey } from "./Tenant.js"

/** Path the Durable Object answers admission questions on. Never routable from outside. */
export const ADMISSION_PATH = "/__internal/admission"

/**
 * Path the Durable Object answers the Worker's media authorization on: one call
 * per media request (media/hooks.ts). Never routable from outside.
 */
export const MEDIA_AUTHORIZE_PATH = "/__internal/media/authorize"

/** Header the object sets on a media gate refusal (import open, tenant not bindable); the Worker strips it. */
export const MEDIA_GATE_HEADER = "x-media-gate"

/** Path the Durable Object answers git read-gate questions on. */
export const REPO_ACCESS_PATH = "/__internal/repo-access"

/** Paths the Durable Object answers the git gateway's other calls on. Never routable from outside. */
export const REPO_CREATED_PATH = "/__internal/git/repo-created"
export const PUBLISH_REF_STATE_PATH = "/__internal/git/publish-ref-state"
export const APPEND_REF_LOG_PATH = "/__internal/git/append-ref-log"
export const LIST_BOUND_REPOS_PATH = "/__internal/git/list-bound-repos"
export const BACKFILL_BINDINGS_PATH = "/__internal/git/backfill-bindings"
export const GIT_CALL_PATHS: ReadonlySet<string> = new Set([
  BACKFILL_BINDINGS_PATH,
  REPO_CREATED_PATH,
  PUBLISH_REF_STATE_PATH,
  APPEND_REF_LOG_PATH,
  LIST_BOUND_REPOS_PATH,
])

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

/** The Durable Object stub of a tenant. A missing or unknown tenant throws, never defaults. */
const tenantStub = (env: Pick<Env, "NOSTR_RELAY" | "ALLOWED_HOSTS" | "DO_JURISDICTION">, rawTenant: unknown, label: string) => {
  if (typeof rawTenant !== "string" || rawTenant.trim() === "") throw new Error(`${label}: tenant required`)
  const tenant = tenantKey(rawTenant)
  const allowed = parseAllowedHosts(env.ALLOWED_HOSTS)
  if (allowed !== undefined && !allowed.has(tenant)) throw new Error(`${label}: unknown tenant ${tenant}`)
  return { tenant, stub: stubFor(env, tenant) }
}

/** POST `body` to an internal path of the tenant's Durable Object. Anything but a 2xx answer throws. */
const callTenant = async (
  env: Pick<Env, "NOSTR_RELAY" | "ALLOWED_HOSTS" | "DO_JURISDICTION">,
  rawTenant: unknown,
  path: string,
  body: Record<string, unknown>,
  label: string
): Promise<unknown> => {
  const { tenant, stub } = tenantStub(env, rawTenant, label)
  const response = await stub.fetch(
    new Request(`https://${tenant}${path}`, {
      method: "POST",
      headers: { [INTERNAL_HEADER]: "admission", "content-type": "application/json" },
      body: JSON.stringify(body),
    })
  )
  if (!response.ok) {
    const detail = await response.text().catch(() => "")
    throw new Error(`${label}: relay answered ${response.status}${detail === "" ? "" : ` ${detail.slice(0, 200)}`}`)
  }
  return response.json()
}

const askTenant = async (
  env: Pick<Env, "NOSTR_RELAY" | "ALLOWED_HOSTS" | "DO_JURISDICTION">,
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
  return callTenant(
    env,
    args.tenant,
    path,
    {
      pubkey: args.pubkey,
      ...extra,
      ...(attestation === undefined ? {} : { authTag: attestation.tag, authCreatedAt: attestation.createdAt }),
    },
    "admission"
  )
}

/** Validate `args` and ask the tenant's Durable Object. Throws on anything but an answer. */
export const requestAdmission = async (
  env: Pick<Env, "NOSTR_RELAY" | "ALLOWED_HOSTS" | "DO_JURISDICTION">,
  args: AdmissionArgs
): Promise<Admission> => (await askTenant(env, args, ADMISSION_PATH, {})) as Admission

/**
 * The git read gate: admission first, then the live 30617 and the caller's role
 * in its channel. `null` is a denial (missing, deleted, unbound or broken
 * announcement, no binding row, a 30617 naming another channel than the row,
 * non-member, unknown role, not admitted, banned); a throw is an
 * error, never a denial.
 */
export const requestRepoAccess = async (
  env: Pick<Env, "NOSTR_RELAY" | "ALLOWED_HOSTS" | "DO_JURISDICTION">,
  args: RepoAccessArgs
): Promise<RepoAccess | null> => {
  if (typeof args !== "object" || args === null) throw new Error("admission: arguments required")
  if (typeof args.owner !== "string" || !isHexPubkey(args.owner.toLowerCase())) {
    throw new Error("repoAccess: owner must be 64 hex")
  }
  if (typeof args.repo !== "string" || args.repo === "") throw new Error("repoAccess: repo required")
  return (await askTenant(env, args, REPO_ACCESS_PATH, { owner: args.owner, repo: args.repo })) as RepoAccess | null
}

/** What every git call besides admission carries. A call without a tenant throws. */
export interface GitRepoArgs {
  readonly tenant: string
  /** 64 hex pubkey of the 30617 author, from the clone URL. */
  readonly owner: string
  readonly repo: string
}

const checkRepo = (args: GitRepoArgs, label: string): { owner: string; repo: string } => {
  if (typeof args !== "object" || args === null) throw new Error(`${label}: arguments required`)
  if (typeof args.tenant !== "string" || args.tenant.trim() === "") throw new Error(`${label}: tenant required`)
  if (typeof args.owner !== "string" || !isHexPubkey(args.owner.toLowerCase())) throw new Error(`${label}: owner must be 64 hex`)
  if (typeof args.repo !== "string" || args.repo === "") throw new Error(`${label}: repo required`)
  if (!isValidRepoName(args.repo)) throw new Error(`${label}: repo name is not allowed`)
  return { owner: args.owner.toLowerCase(), repo: args.repo }
}

/**
 * Create-only entrypoint call: bind `(owner, repo)` to the channel its live
 * 30617 names now and claim the repo name for `owner`. Idempotent. Throws when
 * there is no live bound 30617, when the repo is already bound to another
 * channel (`channel_rebind`) and when another owner holds the name (`name_taken`).
 * It takes no actor: it can bind a repo, never act as someone.
 */
export const requestRepoCreated = async (
  env: Pick<Env, "NOSTR_RELAY" | "ALLOWED_HOSTS" | "DO_JURISDICTION">,
  args: GitRepoArgs
): Promise<void> => {
  const { owner, repo } = checkRepo(args, "repoCreated")
  await callTenant(env, args.tenant, REPO_CREATED_PATH, { owner, repo }, "repoCreated")
}

export interface PublishRefStateArgs extends GitRepoArgs {
  /** Ref name to object id. Only `refs/heads/*` and `refs/tags/*` are published. */
  readonly refs: Readonly<Record<string, string>>
  /** `refs/heads/<branch>` the symbolic HEAD points at. */
  readonly head?: string
  /** The pusher, for the `p` tag; the cron has none. */
  readonly actor?: string
}

/**
 * Sign and store the kind 30618 for `(owner, repo)` with the tenant's relay key.
 * Resolves the event id, or `null` when no live 30617 names the bound channel
 * (nothing is signed for a deleted or rebound repo). A repo with no binding row
 * throws (409), like `appendRefLog`. `actor`, when given, is trusted as the
 * pusher and written to a `p` tag, so this call is on the named entrypoint only.
 */
export const requestPublishRefState = async (
  env: Pick<Env, "NOSTR_RELAY" | "ALLOWED_HOSTS" | "DO_JURISDICTION">,
  args: PublishRefStateArgs
): Promise<string | null> => {
  const { owner, repo } = checkRepo(args, "publishRefState")
  let refs: Record<string, string>
  let head: string | undefined
  try {
    refs = parseRefsArg(args.refs)
    head = parseHeadArg(args.head)
  } catch (error) {
    throw new Error(`publishRefState: ${(error as Error).message}`)
  }
  if (args.actor !== undefined && !isActor(args.actor)) throw new Error("publishRefState: actor must be 64 lowercase hex")
  const answer = (await callTenant(
    env,
    args.tenant,
    PUBLISH_REF_STATE_PATH,
    { owner, repo, refs, ...(head === undefined ? {} : { head }), ...(args.actor === undefined ? {} : { actor: args.actor }) },
    "publishRefState"
  )) as { id: string | null }
  return answer.id
}

export interface AppendRefLogArgs extends GitRepoArgs {
  /** The key that pushed. Trusted as given, so this call is on the named entrypoint only. */
  readonly actor: string
  readonly updates: readonly Partial<RefUpdate>[]
}

/** Append one `git_ref_log` row per accepted ref update. Throws for an unbound repo or a bad update; nothing is written then. */
export const requestAppendRefLog = async (
  env: Pick<Env, "NOSTR_RELAY" | "ALLOWED_HOSTS" | "DO_JURISDICTION">,
  args: AppendRefLogArgs
): Promise<void> => {
  const { owner, repo } = checkRepo(args, "appendRefLog")
  if (!isActor(args.actor)) throw new Error("appendRefLog: actor must be 64 lowercase hex")
  let updates: RefUpdate[]
  try {
    updates = parseUpdatesArg(args.updates)
  } catch (error) {
    throw new Error(`appendRefLog: ${(error as Error).message}`)
  }
  await callTenant(env, args.tenant, APPEND_REF_LOG_PATH, { owner, repo, actor: args.actor, updates }, "appendRefLog")
}

/** One bound repo as the gateway's cron sees it. */
export interface BoundRepo {
  readonly owner: string
  readonly repo: string
  /** False when the 30617 is deleted (or now names another channel) but the binding row is kept. */
  readonly live: boolean
  readonly lastPublished: Readonly<Record<string, string>>
  readonly lastLogged: Readonly<Record<string, string>>
}

/** Every bound repo of the tenant, live or not. */
export const requestListBoundRepos = async (
  env: Pick<Env, "NOSTR_RELAY" | "ALLOWED_HOSTS" | "DO_JURISDICTION">,
  args: { readonly tenant: string }
): Promise<BoundRepo[]> => {
  if (typeof args !== "object" || args === null) throw new Error("listBoundRepos: arguments required")
  const answer = (await callTenant(env, args.tenant, LIST_BOUND_REPOS_PATH, {}, "listBoundRepos")) as { repos: BoundRepo[] }
  return answer.repos
}

/**
 * One-off: bind every kind 30617 the tenant's relay already holds, with the
 * ingest's checks. Resolves what was bound, what already was, and what was
 * skipped with the reason. Idempotent. Not on the create-only entrypoint and not
 * reachable from the public Worker.
 */
export const requestBackfillBindings = async (
  env: Pick<Env, "NOSTR_RELAY" | "ALLOWED_HOSTS" | "DO_JURISDICTION">,
  args: { readonly tenant: string }
): Promise<BackfillResult> => {
  if (typeof args !== "object" || args === null) throw new Error("backfillBindings: arguments required")
  return (await callTenant(env, args.tenant, BACKFILL_BINDINGS_PATH, {}, "backfillBindings")) as BackfillResult
}
