/**
 * The Worker's `Hooks`: the relay object answers authorization, nothing else.
 *
 * `authorize` is exactly one internal POST to the tenant's object
 * ({@link MEDIA_AUTHORIZE_PATH}, answered by `NostrRelayDO`). Wire protocol:
 *
 *   request  `{verb: "get"|"upload"|"delete", pubkey?, authTag?, authCreatedAt?, tokenId?}`
 *            (`tokenId` with `verb: "delete"` and a pubkey: the object consumes it)
 *   gate     any status, `X-Media-Gate: refused`: the object's own refusal
 *            (503 import in progress, 404 tenant not bindable), sent on as is
 *   200      `{ok: true, role}` | `{ok: false, kind: "denied", status, message}`
 *            | `{ok: false, kind: "rate", message, retryAfterSecs}`
 *
 * Anything else (a non-2xx without the marker, bad JSON, a thrown fetch) is
 * `HostUnavailable`: the handler answers 503 and never reads it as a refusal.
 */
import { Effect, Layer } from "effect"
import {
  Denied,
  GateResponse,
  Hooks,
  HostUnavailable,
  RateLimited,
  type AuthorizeInput,
  type Authorized,
  type AuthorizeError,
} from "blossom-effect/server/hooks"
import type { Env } from "../NostrRelayDO.js"
import { stubFor } from "../Namespace.js"
import { INTERNAL_HEADER, MEDIA_AUTHORIZE_PATH, MEDIA_GATE_HEADER } from "../RelayAuthority.js"

/** The request body of {@link MEDIA_AUTHORIZE_PATH}. */
export interface MediaAuthorizeBody {
  readonly verb: "get" | "upload" | "delete"
  readonly pubkey?: string
  readonly authTag?: string
  readonly authCreatedAt?: number
  /** `verb: "delete"`: the one-time token's event id. */
  readonly tokenId?: string
}

/** The object's 200 answers. */
export type MediaAuthorizeAnswer =
  | { readonly ok: true; readonly role: Authorized["role"] }
  | { readonly ok: false; readonly kind: "denied"; readonly status: number; readonly message: string }
  | { readonly ok: false; readonly kind: "rate"; readonly message: string; readonly retryAfterSecs: number }

const ROLES: ReadonlySet<string> = new Set(["owner", "admin", "member", "open"])

const bodyOf = (input: AuthorizeInput): MediaAuthorizeBody => ({
  verb: input.verb,
  ...(input.pubkey === undefined ? {} : { pubkey: input.pubkey }),
  ...(input.attestation === undefined
    ? {}
    : {
        ...(input.attestation.tag === null ? {} : { authTag: input.attestation.tag }),
        authCreatedAt: input.attestation.createdAt,
      }),
  ...(input.tokenId === undefined ? {} : { tokenId: input.tokenId }),
})

/** `response` without the gate marker. */
const withoutMarker = (response: Response): Response => {
  const headers = new Headers(response.headers)
  headers.delete(MEDIA_GATE_HEADER)
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers })
}

const decode = (answer: unknown): Effect.Effect<Authorized, AuthorizeError> => {
  const a = answer as Record<string, unknown> | null
  if (typeof a === "object" && a !== null) {
    if (a.ok === true && typeof a.role === "string" && ROLES.has(a.role)) {
      return Effect.succeed({ role: a.role as Authorized["role"] })
    }
    if (a.ok === false && a.kind === "denied" && typeof a.status === "number" && typeof a.message === "string") {
      return Effect.fail(new Denied({ status: a.status, message: a.message }))
    }
    if (a.ok === false && a.kind === "rate" && typeof a.message === "string" && typeof a.retryAfterSecs === "number") {
      return Effect.fail(new RateLimited({ message: a.message, retryAfterSecs: a.retryAfterSecs }))
    }
  }
  return Effect.fail(new HostUnavailable({ cause: new Error("media authorize: unexpected answer") }))
}

/** One authorize call to the tenant's object. */
export const authorizeVia =
  (env: Pick<Env, "NOSTR_RELAY" | "DO_JURISDICTION">) =>
  (input: AuthorizeInput): Effect.Effect<Authorized, AuthorizeError> =>
    Effect.tryPromise({
      try: () =>
        stubFor(env, input.tenant).fetch(
          new Request(`https://${input.tenant}${MEDIA_AUTHORIZE_PATH}`, {
            method: "POST",
            headers: { [INTERNAL_HEADER]: "admission", "content-type": "application/json" },
            body: JSON.stringify(bodyOf(input)),
          })
        ),
      catch: (cause) => new HostUnavailable({ cause }),
    }).pipe(
      Effect.flatMap((response): Effect.Effect<Authorized, AuthorizeError> => {
        if (response.headers.get(MEDIA_GATE_HEADER) === "refused") {
          return Effect.fail(new GateResponse({ response: withoutMarker(response) }))
        }
        if (response.status !== 200) {
          response.body?.cancel().catch(() => undefined)
          return Effect.fail(new HostUnavailable({ cause: new Error(`media authorize: relay answered ${response.status}`) }))
        }
        return Effect.tryPromise({
          try: () => response.json() as Promise<unknown>,
          catch: (cause) => new HostUnavailable({ cause }),
        }).pipe(Effect.flatMap(decode))
      })
    )

/** The Worker's `Hooks` layer. */
export const WorkerHooksLive = (env: Pick<Env, "NOSTR_RELAY" | "DO_JURISDICTION">): Layer.Layer<Hooks> =>
  Layer.succeed(Hooks, {
    authorize: authorizeVia(env),
    now: Effect.sync(() => Math.floor(Date.now() / 1000)),
  })
