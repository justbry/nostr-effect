/**
 * Write and read guards for the Durable Object relay, ported from the Buzz
 * relay: author-only NIP-09 deletion, kind:9005 redaction, kind:40003 edit
 * ownership, and read privacy for author-only kinds.
 *
 * Everything here is pure: the host supplies lookups through `GuardEnv`, so
 * the same rules run for WebSocket and HTTP-bridge writes and can be tested
 * without a Durable Object.
 */

/**
 * Kinds whose events (and the NIP-09 deletions that name them) only their author may read.
 * 9040 and 9041 are the community ban and unban commands: Buzz never stores them
 * and keeps the ban reason private, so here only the moderator who signed one reads it.
 */
export const AUTHOR_ONLY_KINDS: ReadonlySet<number> = new Set([30300, 30350, 30179, 9040, 9041])

/** The one rejection a sender without authority over a deletion target gets. */
export const DELETION_DENIED = "invalid: deletion target not found or not deletable by you"

const KIND_DELETION = 5
const KIND_DELETE_EVENT = 9005
const KIND_EDIT = 40003
const ARTIFACT_KINDS: ReadonlySet<number> = new Set([45010, 45011])
const HEX64 = /^[0-9a-f]{64}$/i

export interface GuardEvent {
  readonly id: string
  readonly pubkey: string
  readonly kind: number
  readonly tags: readonly (readonly string[])[]
}

export interface GuardGroup {
  readonly isPrivate: boolean
  readonly archived: boolean
  readonly isMember: (pubkey: string) => boolean
  readonly isAdmin: (pubkey: string) => boolean
}

export interface GuardEnv {
  readonly getEvent: (id: string) => GuardEvent | undefined
  readonly getGroup: (id: string) => GuardGroup | undefined
  /** Whether `owner` is the NIP-OA owner of the agent `agent`. */
  readonly isAgentOwner: (agent: string, owner: string) => boolean
}

const tagValue = (event: GuardEvent, name: string): string | undefined =>
  event.tags.find((t) => t[0] === name && t[1])?.[1]

/**
 * Kinds named by well-formed `["k", "<kind>"]` tags. Only canonical decimals
 * count: `"030300"` and `"+30300"` name nothing, so they cannot satisfy or
 * dodge the author-only rule.
 */
export const kTagKinds = (tags: readonly (readonly string[])[]): readonly number[] => {
  const out: number[] = []
  for (const t of tags) {
    const value = t[0] === "k" ? t[1] : undefined
    if (value === undefined || !/^(0|[1-9][0-9]*)$/.test(value)) continue
    const kind = Number(value)
    if (Number.isSafeInteger(kind) && kind <= 0xffffffff) out.push(kind)
  }
  return out
}

/** An author-only event, or a kind:5 deletion whose `k` tag names an author-only kind. */
export const isAuthorOnlyEvent = (event: Pick<GuardEvent, "kind" | "tags">): boolean =>
  AUTHOR_ONLY_KINDS.has(event.kind) ||
  (event.kind === KIND_DELETION && kTagKinds(event.tags).some((k) => AUTHOR_ONLY_KINDS.has(k)))

/** Whether `viewer` may read `event`. */
export const isReadableBy = (event: GuardEvent, viewer: string | undefined): boolean =>
  !isAuthorOnlyEvent(event) || event.pubkey === viewer

/**
 * A deletion's read privacy follows its `k` tag, so the tag must agree with
 * the target: required when the target is author-only (else the deletion
 * would leak it), and forbidden for another author-only kind (else a public
 * deletion could hide from the readers who need it).
 */
const checkKTag = (event: GuardEvent, targetKind: number): string | undefined => {
  let namesTarget = false
  for (const k of kTagKinds(event.tags)) {
    if (k === targetKind) namesTarget = true
    else if (AUTHOR_ONLY_KINDS.has(k)) {
      return `invalid: k tag ${k} does not match the deletion target's kind ${targetKind}`
    }
  }
  if (AUTHOR_ONLY_KINDS.has(targetKind) && !namesTarget) {
    return `invalid: deletion of an author-only kind ${targetKind} event requires ["k","${targetKind}"]`
  }
  return undefined
}

const kindOf = (value: string): number | undefined => {
  const kind = Number(value)
  return /^[0-9]+$/.test(value) && Number.isSafeInteger(kind) ? kind : undefined
}

/** Whether `actor` may write in the group the target lives in; archived channels block every deletion. */
const reachableGroup = (env: GuardEnv, channel: string | undefined, actor: string): boolean => {
  if (channel === undefined) return true
  const group = env.getGroup(channel)
  if (group === undefined) return true
  if (group.archived) return false
  return !group.isPrivate || group.isMember(actor)
}

/**
 * Validate a kind:5 deletion or kind:9005 redaction before it takes effect.
 * Returns the rejection message, or undefined when it may proceed. Authority
 * is decided before anything that depends on the target's kind or channel, so
 * a sender without authority learns nothing about the target.
 */
export const checkDeletion = (env: GuardEnv, event: GuardEvent): string | undefined => {
  const eTags = event.tags.filter((t) => t[0] === "e" && t[1])
  const aTags = event.tags.filter((t) => t[0] === "a" && t[1])
  if (eTags.length + aTags.length !== 1) {
    return `invalid: deletion events must reference exactly one target via e or a tag (got e=${eTags.length}, a=${aTags.length})`
  }
  const actor = event.pubkey

  if (event.kind === KIND_DELETE_EVENT) return checkRedaction(env, event, eTags[0]?.[1])

  const a = aTags[0]?.[1]
  if (a !== undefined) {
    const parts = a.split(":")
    if (parts.length < 2) return "invalid: invalid a-tag format"
    const targetKind = kindOf(parts[0] ?? "")
    if (targetKind !== undefined) {
      const bad = checkKTag(event, targetKind)
      if (bad !== undefined) return bad
    }
    const owner = parts[1] ?? ""
    if (!HEX64.test(owner)) return "invalid: invalid pubkey in a-tag"
    if (owner.toLowerCase() !== actor && !env.isAgentOwner(owner.toLowerCase(), actor)) return DELETION_DENIED
    return undefined
  }

  const target = env.getEvent(eTags[0]?.[1] ?? "")
  if (target === undefined) return DELETION_DENIED
  if (target.pubkey !== actor && !env.isAgentOwner(target.pubkey, actor)) return DELETION_DENIED
  if (!reachableGroup(env, tagValue(target, "h"), actor)) return DELETION_DENIED
  if (ARTIFACT_KINDS.has(target.kind)) {
    return "invalid: artifacts cannot be deleted with kind 5; use op=delete or kind 9005 redaction"
  }
  // A deletion of a private deletion would be stored publicly and reveal the
  // private one's id and timing; NIP-09 gives it no effect anyway.
  if (target.kind === KIND_DELETION && isAuthorOnlyEvent(target)) {
    return "invalid: cannot delete a private deletion request"
  }
  return checkKTag(event, target.kind)
}

/**
 * kind:9005: the target must live in the channel named by `h`, which must not
 * be archived, and the sender must be its author (still able to write there),
 * a channel owner or admin, or the author's NIP-OA owner. Every other outcome
 * is the shared denial.
 */
const checkRedaction = (env: GuardEnv, event: GuardEvent, targetId: string | undefined): string | undefined => {
  const channel = tagValue(event, "h")
  const group = channel === undefined ? undefined : env.getGroup(channel)
  if (channel === undefined || group === undefined || group.archived) return DELETION_DENIED
  const target = targetId === undefined ? undefined : env.getEvent(targetId)
  if (target === undefined || tagValue(target, "h") !== channel) return DELETION_DENIED
  const actor = event.pubkey
  const authored = target.pubkey === actor && (!group.isPrivate || group.isMember(actor))
  if (authored || group.isAdmin(actor) || env.isAgentOwner(target.pubkey, actor)) return undefined
  return DELETION_DENIED
}

/**
 * kind:40003 edit ownership: the author (still able to write in the channel)
 * or the author's NIP-OA owner may edit; anyone else may not.
 */
export const checkEdit = (env: GuardEnv, event: GuardEvent): string | undefined => {
  if (event.kind !== KIND_EDIT) return undefined
  const targetId = event.tags.find((t) => t[0] === "e" && t[1] !== undefined && HEX64.test(t[1]))?.[1]
  if (targetId === undefined) return "invalid: missing e tag for edit target"
  const target = env.getEvent(targetId)
  if (target === undefined) return "invalid: edit target event not found"
  const channel = tagValue(event, "h")
  const targetChannel = tagValue(target, "h")
  if (channel !== undefined && targetChannel !== channel) {
    return "invalid: target event belongs to a different channel"
  }
  const actor = event.pubkey
  if (target.pubkey === actor) {
    const group = targetChannel === undefined ? undefined : env.getGroup(targetChannel)
    if (group !== undefined && group.isPrivate && !group.isMember(actor)) {
      return "restricted: not a channel member"
    }
    return undefined
  }
  return env.isAgentOwner(target.pubkey, actor) ? undefined : "restricted: must be event author to edit"
}

const HEX128 = /^[0-9a-f]{128}$/
const HEX64_LOWER = /^[0-9a-f]{64}$/
const CANONICAL = /^(0|[1-9][0-9]*)$/

/** Checks a BIP-340 signature over the UTF-8 SHA-256 of `messageUtf8` by `ownerHex`. */
export type SchnorrVerify = (sigHex: string, messageUtf8: string, ownerHex: string) => boolean

/**
 * NIP-OA: verify one `["auth", owner, conditions, sig]` tag for `agentPubkey`
 * and return the owner pubkey, or undefined when the tag is invalid. This is
 * Buzz's `verify_auth_tag_for_auth_event`: the tag must have four elements and
 * lowercase hex for owner (64) and signature (128), the owner must differ from
 * the agent, and every `conditions` clause must be canonical (`kind=<0-65535>`,
 * `created_at<n`, `created_at>n`, n in 0-4294967295). `created_at` clauses are
 * strict and are checked against `authCreatedAt`, the `created_at` of the
 * signed NIP-42 or NIP-98 event that carried the tag. `kind=` clauses constrain
 * events the agent later publishes, not admission, so they are only
 * syntax-checked. The signature covers `nostr:agent-auth:<agent>:<conditions>`.
 */
export const verifyAuthTagForAuthEvent = (
  tag: readonly string[],
  agentPubkey: string,
  authCreatedAt: number,
  verifySchnorr: SchnorrVerify
): string | undefined => {
  if (tag.length !== 4 || tag[0] !== "auth") return undefined
  const [, owner, conditions, sig] = tag as readonly [string, string, string, string]
  if (typeof owner !== "string" || typeof conditions !== "string" || typeof sig !== "string") return undefined
  if (!HEX64_LOWER.test(owner) || !HEX128.test(sig) || owner === agentPubkey) return undefined
  if (conditions !== "") {
    for (const clause of conditions.split("&")) {
      const match = /^(kind=|created_at<|created_at>)(.*)$/.exec(clause)
      if (match === null || !CANONICAL.test(match[2] ?? "")) return undefined
      const value = Number(match[2])
      if (match[1] === "kind=" && value > 65535) return undefined
      if (value > 4294967295) return undefined
      if (match[1] === "created_at<" && !(authCreatedAt < value)) return undefined
      if (match[1] === "created_at>" && !(authCreatedAt > value)) return undefined
    }
  }
  const ok = verifySchnorr(sig, `nostr:agent-auth:${agentPubkey}:${conditions}`, owner)
  return ok ? owner : undefined
}

/**
 * NIP-OA on a NIP-42 AUTH event: the owner its single `auth` tag attests, or
 * undefined for no tag, more than one (ambiguous, so no credential) or an
 * invalid one. See {@link verifyAuthTagForAuthEvent}.
 */
export const verifyOwnerAttestation = (
  authEvent: { readonly pubkey: string; readonly created_at: number; readonly tags: readonly (readonly string[])[] },
  verifySchnorr: SchnorrVerify
): string | undefined => {
  const tags = authEvent.tags.filter((t) => t[0] === "auth")
  const tag = tags[0]
  if (tags.length !== 1 || tag === undefined) return undefined
  return verifyAuthTagForAuthEvent(tag, authEvent.pubkey, authEvent.created_at, verifySchnorr)
}
