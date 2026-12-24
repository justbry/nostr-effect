/**
 * Hooks: what the host decides, in ONE call per request.
 *
 * The DO lane implements `authorize` as one internal POST to the tenant's relay
 * object. The handler always calls it exactly once per media request, before
 * it touches storage:
 *
 * - `pubkey` undefined: the request already failed a local check (bad path,
 *   bad token, missing X-SHA-256 ...). The host only answers its gate (for the
 *   DO lane: import in progress → 503, tenant not bindable → 404). If the gate
 *   passes, the handler answers its own local error. This keeps the stage 1
 *   order, where the object's gate came before every media check.
 * - `pubkey` set: gate, then admission (membership and bans), then, for
 *   `verb: "upload"`, one slot of the per-key upload rate limit; for
 *   `verb: "delete"`, consumption of the one-time token `tokenId`.
 *
 * `Authorized.role` is the signer's relay role. For `delete` it is the role
 * even on an open relay (the owner and stored admins), because takedown
 * depends on it.
 */
import { Context, Data, type Effect } from "effect"

export type Verb = "get" | "upload" | "delete"

export interface Attestation {
  /** The request's NIP-OA tag (`X-Auth-Tag` header), if any. */
  readonly tag: string | null
  /** `created_at` of the signed kind 24242 proof. */
  readonly createdAt: number
}

export interface AuthorizeInput {
  /** Tenant key, from the request host. */
  readonly tenant: string
  readonly verb: Verb
  readonly pubkey?: string
  readonly attestation?: Attestation
  /**
   * `verb: "delete"` only: the id of the signed kind 24242 token. The host
   * consumes it (BUD-12 delete tokens are one-time) and refuses a reused id.
   */
  readonly tokenId?: string
}

export interface Authorized {
  readonly role: "owner" | "admin" | "member" | "open"
}

/** The host's own refusal (its gate), answered to the client verbatim. */
export class GateResponse extends Data.TaggedError("GateResponse")<{ readonly response: Response }> {}
/** Admission refused (non-member, banned): answered as a MediaError with this status and message. */
export class Denied extends Data.TaggedError("Denied")<{ readonly status: number; readonly message: string }> {}
/** Upload rate limit: answered 429 with `Retry-After`. */
export class RateLimited extends Data.TaggedError("RateLimited")<{
  readonly message: string
  readonly retryAfterSecs: number
}> {}
/** The host could not answer. 503; never read as a refusal. */
export class HostUnavailable extends Data.TaggedError("HostUnavailable")<{ readonly cause: unknown }> {}

export type AuthorizeError = GateResponse | Denied | RateLimited | HostUnavailable

export interface Hooks {
  readonly authorize: (input: AuthorizeInput) => Effect.Effect<Authorized, AuthorizeError>
  /** Current unix time in seconds. */
  readonly now: Effect.Effect<number>
}

export const Hooks = Context.Service<Hooks>("blossom-effect/Hooks")
