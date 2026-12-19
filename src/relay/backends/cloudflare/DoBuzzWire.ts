/**
 * Buzz wire contract for the DO relay: the created_at window and the HTTP
 * event-submit answer (status and wording). Pure, so it is unit tested.
 */
import { Effect } from "effect"
import { Accept, Reject, type Policy } from "../../core/policy/Policy.js"
import { createModule, type NipModule } from "../../core/nip/NipModule.js"

/** Buzz MAX_TIMESTAMP_DRIFT_SECS: an event further than this from server time is refused. */
export const MAX_TIMESTAMP_DRIFT_SECS = 900

/** NIP-59 gift wraps carry a randomized created_at (up to two days back), so they are exempt. */
const TIMESTAMP_EXEMPT_KINDS: ReadonlySet<number> = new Set([1059])

export const TIMESTAMP_TOO_FAR = "invalid: event timestamp too far from server time"

export const timestampTooFar = (
  kind: number,
  createdAt: number,
  nowSec: number = Math.floor(Date.now() / 1000)
): boolean =>
  !TIMESTAMP_EXEMPT_KINDS.has(kind) && Math.abs(nowSec - createdAt) > MAX_TIMESTAMP_DRIFT_SECS

const timestampPolicy: Policy<never> = (ctx) =>
  Effect.succeed(
    timestampTooFar(ctx.event.kind, ctx.event.created_at) ? Reject(TIMESTAMP_TOO_FAR) : Accept
  )

export const BuzzTimestampModule: NipModule = createModule({
  id: "buzz-timestamp-window",
  nips: [],
  description: "Refuse events whose created_at is more than 900 s from server time",
  kinds: [],
  policies: [timestampPolicy],
})

export interface BridgeAnswer {
  readonly message: string
  readonly status: 200 | 400
}

/**
 * How the HTTP event-submit path answers a relay `OK` frame. Buzz answers 400
 * for every refusal except a duplicate (200, accepted false) and a bad
 * signature (kept at 200). Some refusals carry Buzz's own wording.
 */
export const bridgeAnswer = (kind: number, accepted: boolean, message: string): BridgeAnswer => {
  if (accepted) return { message, status: 200 }
  if (message.startsWith("duplicate:") || message.includes("signature")) return { message, status: 200 }
  if (message.startsWith("restricted: missing permission")) {
    if (kind === 9002) return { message: "restricted: not authorized for name/about", status: 400 }
    if (kind === 9005) {
      return { message: "restricted: not authorized; event author or channel owner/admin", status: 400 }
    }
  }
  if (message.startsWith("restricted: not authorized; elevated roles require owner or admin")) {
    return { message: "restricted: only owners/admins may grant elevated roles", status: 400 }
  }
  if (message.startsWith("restricted: membership required to write")) {
    return { message: "restricted: not a channel member", status: 400 }
  }
  return { message, status: 400 }
}
