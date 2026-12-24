/**
 * Durable NIP-29 host for the Cloudflare Durable Object relay.
 *
 * Groups are created by clients (kind 9007), unlike the seeded Node host. The
 * host keeps a GroupPolicyEngine in memory, rebuilds it from the stored
 * moderation history when the Durable Object starts, and writes relay-signed
 * group projections (39000-39003) after each state change.
 *
 * The relay signing key comes from `RELAY_PRIVATE_KEY`, or is generated once
 * and kept in the Durable Object's own SQLite storage.
 */
/// <reference types="@cloudflare/workers-types" />

import { Effect } from "effect"
import { bytesToHex, hexToBytes } from "@noble/hashes/utils"
import type { NostrEvent } from "../../../core/Schema.js"
import { StorageError } from "../../../core/Errors.js"
import {
  finalizeEvent,
  getPublicKey,
  verifyEvent,
  type Event as PureEvent,
} from "../../../wrappers/pure.js"
import type { EventStore } from "../../storage/EventStore.js"
import type { NipModule, PreStoreHook } from "../../core/nip/NipModule.js"
import { Accept, Reject, Shadow, type Policy } from "../../core/policy/Policy.js"
import { createNip29GroupPolicyModule, type GroupPolicyEngine } from "../../core/nip/modules/Nip29Module.js"
import {
  DEFAULT_ROLE_PERMISSIONS,
  GROUP_ADMINS_KIND,
  GROUP_CREATE_GROUP_KIND,
  GROUP_DELETE_EVENT_KIND,
  GROUP_DELETE_GROUP_KIND,
  GROUP_EDIT_METADATA_KIND,
  GROUP_JOIN_REQUEST_KIND,
  GROUP_LEAVE_REQUEST_KIND,
  GROUP_MEMBERS_KIND,
  GROUP_METADATA_KIND,
  GROUP_PUT_USER_KIND,
  GROUP_REMOVE_USER_KIND,
  GROUP_ROLES_KIND,
  GROUP_UPDATE_PIN_LIST_KIND,
  getHTag,
  getPTags,
  type EventTemplate,
} from "../../../core/Nip29GroupPolicy.js"
import { dValuesOf, newestByD, replayBatches, type SqlStorage } from "./DoSqliteStore.js"
import { matchesFilter } from "../../core/FilterMatcher.js"
import { isUnsharedForeign, validateSharedGatedEnvelope } from "./DoSharedProjections.js"
import { WORKFLOW_DEFINITION_KIND, parseWorkflow } from "./DoWorkflow.js"
import {
  DM_HIDE_KIND,
  DM_VISIBILITY_KIND,
  dmChannelIdOf,
  dmHideInvalid,
  dmOpenInvalid,
  makeDmHiddenStore,
  namesDmWithDTag,
  nextSnapshotTime,
  snapshotReadableBy,
  visibilitySnapshotTemplate,
} from "./DoDirectMessages.js"
import { threadAncestryInvalid } from "./DoThreadAncestry.js"
import {
  AUTHOR_ONLY_KINDS,
  checkDeletion,
  DELETION_DENIED,
  checkEdit,
  isAuthorOnlyEvent,
  isReadableBy,
  verifyOwnerAttestation,
  type GuardEnv,
} from "./DoGuards.js"
import { KIND_REPO_ANNOUNCEMENT, type GitAccessFacts } from "./DoGitAccess.js"
import { schnorr } from "@noble/curves/secp256k1"
import { sha256 } from "@noble/hashes/sha256"

const HEX_PRIVATE_KEY = /^[a-f0-9]{64}$/

/** Buzz agent profile; its JSON content may carry `channel_add_policy`. */
const AGENT_PROFILE_KIND = 10100

/** Buzz DM open: a private two-or-more party channel named by the event's `d` tag. */
export const DM_OPEN_KIND = 41010

/** NIP-42 AUTH is a protocol message, never a stored event. */
const AUTH_KIND = 22242

/**
 * Buzz overlay kinds: thread summary, window bounds, thread window bounds. The
 * relay signs 39005 itself; clients may never submit any of the three.
 */
export const THREAD_SUMMARY_KIND = 39005

/** Relay-signed system message (Buzz kind:40099), here the `message_deleted` tombstone. */
const SYSTEM_MESSAGE_KIND = 40099
const WINDOW_BOUNDS_KIND = 39006
const THREAD_WINDOW_BOUNDS_KIND = 39007

/** Kinds only the relay's own key may publish (membership, notification and overlay state). */
const RELAY_SIGNED_ONLY_KINDS = new Set<number>([
  8000, 8001, 8002, 8003, 13534, 13535, 44100, 44101,
  THREAD_SUMMARY_KIND, WINDOW_BOUNDS_KIND, THREAD_WINDOW_BOUNDS_KIND, DM_VISIBILITY_KIND,
])

/** Chat kinds that must name a group with an `h` tag. */
const H_TAG_REQUIRED_KINDS = new Set<number>([9, 40002, 40003])

const PROJECTION_KINDS = [
  GROUP_METADATA_KIND,
  GROUP_ADMINS_KIND,
  GROUP_MEMBERS_KIND,
  GROUP_ROLES_KIND,
] as const

/** Events read per batch when group state is replayed on startup. */
const REPLAY_PAGE_SIZE = 500

/** At most this many skipped replay events are logged one by one; the count is always exact. */
const MAX_REPLAY_SKIP_LOGS = 1000

/** Moderation kinds that change group state and are replayed on startup. */
const REPLAY_KINDS = [
  GROUP_CREATE_GROUP_KIND,
  GROUP_PUT_USER_KIND,
  GROUP_REMOVE_USER_KIND,
  GROUP_EDIT_METADATA_KIND,
  GROUP_UPDATE_PIN_LIST_KIND,
  GROUP_JOIN_REQUEST_KIND,
  GROUP_LEAVE_REQUEST_KIND,
  DM_OPEN_KIND,
] as const
const REGENERATE_KINDS = new Set<number>(REPLAY_KINDS)

/** Within one second a group's creation replays before anything that names the group. */
const REPLAY_CREATE_FIRST = [GROUP_CREATE_GROUP_KIND, DM_OPEN_KIND] as const

/** Relay-signed membership notifications (Buzz): member added / removed. */
export const MEMBER_ADDED_KIND = 44100
export const MEMBER_REMOVED_KIND = 44101
/** NIP-59 gift wrap: NIP-17 private DMs ride in it, readable only by the p-tagged recipient. */
export const GIFT_WRAP_KIND = 1059
/** Kinds whose readers must name themselves in `#p` (Buzz P_GATED_KINDS subset served here). */
const P_GATED_KINDS = new Set<number>([MEMBER_ADDED_KIND, MEMBER_REMOVED_KIND, GIFT_WRAP_KIND, DM_VISIBILITY_KIND])

interface ReqFilter {
  readonly kinds?: readonly number[]
  readonly ids?: readonly string[]
  readonly [key: string]: unknown
}

/**
 * Buzz rule: a filter that can match a p-gated kind (explicit kind, or no
 * `kinds` at all) must carry a non-empty `#p` whose every value is the
 * authenticated pubkey. A non-empty `ids` list exempts the filter, except one
 * that names kind:30622. Returns a
 * CLOSED reason, or undefined when allowed.
 */
export const pGatedFilterDenied = (
  filters: readonly unknown[],
  authedPubkey: string | undefined
): string | undefined => {
  for (const raw of filters) {
    const filter = (typeof raw === "object" && raw !== null ? raw : {}) as ReqFilter
    const canMatch =
      !Array.isArray(filter.kinds) || filter.kinds.some((k) => P_GATED_KINDS.has(k))
    if (!canMatch) continue
    // A relay-signed snapshot's id is not author-bound, so naming its kind
    // loses the `ids` exemption (a kindless `ids` lookup is gated per result).
    const namesSnapshot = Array.isArray(filter.kinds) && filter.kinds.includes(DM_VISIBILITY_KIND)
    if (!namesSnapshot && Array.isArray(filter.ids) && filter.ids.length > 0) continue
    const p = filter["#p"]
    const ok =
      authedPubkey !== undefined &&
      Array.isArray(p) &&
      p.length > 0 &&
      p.every((v) => v === authedPubkey)
    if (!ok) return "restricted: p-gated kinds require #p tag matching your pubkey"
  }
  return undefined
}

/** A thread: its channel (`h` tag) and root event id. */
export interface ThreadRef {
  readonly channel: string
  readonly root: string
}

const EVENT_ID_HEX = /^[0-9a-f]{64}$/i

/**
 * Buzz NIP-10 resolution (`ThreadMarkers::resolve`): only `e` tags with a
 * marker and a 64-hex id count; the last `root` and `reply` marker win. A
 * `reply` alone names a direct reply to the root; `root` alone is top-level.
 */
export const resolveThread = (
  tags: readonly (readonly string[])[]
): { readonly root: string; readonly parent: string } | undefined => {
  let root: string | undefined
  let reply: string | undefined
  for (const tag of tags) {
    const id = tag[1]
    if (tag.length < 4 || tag[0] !== "e" || id === undefined || !EVENT_ID_HEX.test(id)) continue
    if (tag[3] === "root") root = id
    else if (tag[3] === "reply") reply = id
  }
  if (reply === undefined) return undefined
  return { root: root ?? reply, parent: reply }
}

export interface ThreadSummaryContent {
  readonly reply_count: number
  readonly descendant_count: number
  readonly last_reply_at: number | null
  readonly participants: readonly string[]
}

const MAX_SUMMARY_PARTICIPANTS = 10
/** Deliberate cap: a thread or channel scan reads at most this many newest events. */
const MAX_THREAD_EVENTS = 1000

/** The fields of a stored event the summary reads. */
export interface ThreadEventLike {
  readonly kind: number
  readonly pubkey: string
  readonly created_at: number
  readonly id: string
  readonly tags: readonly (readonly string[])[]
}

/** Summarize a thread from the events that carry its root's `e` tag. Pure. */
export const summarizeThread = (
  rootId: string,
  events: readonly ThreadEventLike[]
): ThreadSummaryContent => {
  const members = events
    .filter((e) => {
      if (e.kind === 5 || RELAY_SIGNED_ONLY_KINDS.has(e.kind)) return false
      const thread = resolveThread(e.tags)
      return thread !== undefined && thread.root === rootId
    })
    .sort((a, b) => b.created_at - a.created_at || a.id.localeCompare(b.id))
  const participants: string[] = []
  for (const e of members) {
    if (participants.length >= MAX_SUMMARY_PARTICIPANTS) break
    if (!participants.includes(e.pubkey)) participants.push(e.pubkey)
  }
  return {
    reply_count: members.filter((e) => resolveThread(e.tags)?.parent === rootId).length,
    descendant_count: members.length,
    last_reply_at: members[0]?.created_at ?? null,
    participants,
  }
}

export interface DoNip29Host {
  readonly relayPubkey: string
  /**
   * What the rebuild from stored events could not apply: events the engine refused and
   * groups named by an event but never created. Zero for a relay whose history replays whole.
   */
  readonly replaySkipped: number
  /** Groups the replay seeded from their relay-signed projections because no creation event is stored. */
  readonly replaySeeded: number
  /** Take the notifications stored since the last call, for live delivery. */
  readonly drainNotifications: () => readonly NostrEvent[]
  /**
   * Thread roots an incoming event changes: a reply adds to its root's thread,
   * and a kind:5 deletion removes its targets from theirs. Call BEFORE the
   * event is handled, because a deletion removes the targets it names.
   */
  readonly threadRootsTouched: (event: NostrEvent) => readonly ThreadRef[]
  /** Queue a fresh relay-signed kind:39005 per thread for live delivery. */
  readonly emitThreadSummaries: (threads: readonly ThreadRef[]) => void
  /** Current relay-signed summary for one thread, recomputed from stored events. */
  readonly buildThreadSummary: (thread: ThreadRef) => NostrEvent
  /**
   * Summaries a REQ filter asks for, computed on read (Buzz synthesizes them at
   * query time too). Needs `kinds` to include 39005 and a non-empty `#h`;
   * returns one per thread in those channels that has replies.
   */
  readonly threadSummariesForFilter: (filter: unknown) => readonly NostrEvent[]
  /**
   * Fire the narrow `message_posted` workflows (see DoWorkflow.ts) for an
   * accepted event: stores relay-signed replies, queues them and the resulting
   * thread summaries for live delivery.
   */
  readonly runWorkflows: (event: NostrEvent) => void
  /** Whether `viewer` may read `event` (author-only kinds and their deletions are author-only). */
  readonly isReadableBy: (event: NostrEvent, viewer: string | undefined) => boolean
  /**
   * How many stored events matching `filters` exist that `viewer` may not
   * read, so a COUNT can leave them out.
   */
  readonly hiddenCount: (filters: readonly unknown[], viewer: string | undefined) => number
  /**
   * Record the owner a NIP-42 AUTH event attests with a NIP-OA `auth` tag. The
   * first attestation for an agent wins; later ones are ignored.
   */
  readonly recordOwnerAttestation: (authEvent: NostrEvent) => void
  /**
   * Sign `kind` with the relay key as the replaceable event for `d`, store it
   * (newer than any prior one) and queue it for live delivery. Throws when the
   * store refuses it.
   */
  readonly publishRelaySigned: (kind: number, d: string, tags: readonly (readonly string[])[]) => NostrEvent
  /**
   * The facts the git read gate needs (see DoGitAccess.ts): the live kind:30617
   * tags for `(owner, d)`, a pubkey's current role in a channel, whether it is archived.
   */
  readonly gitFacts: GitAccessFacts
  /**
   * Every kind:30617 the relay holds, oldest first (`created_at`, then id), with
   * its first `d` tag. Read straight from the event table, so the backfill is
   * not capped by a query limit.
   */
  readonly announcements: () => readonly StoredAnnouncement[]
  /** The owner an agent attested on a NIP-42 AUTH (first attestation wins), if any. */
  readonly ownerOf: (agent: string) => string | undefined
  /** Agents that attested `owner` as theirs. */
  readonly agentsOf: (owner: string) => readonly string[]
  /** Whether a live (not deleted) group with this id exists. */
  readonly hasGroup: (groupId: string) => boolean
  /** NIP-29 module that replaces the default advertisement-only module. */
  readonly module: NipModule
  /**
   * Whether `viewer` may read `event`. Events of a private channel (and its
   * relay-signed 39000-39003 state) are readable by members only.
   */
  readonly canRead: (event: NostrEvent, viewer: string | undefined) => boolean
}

export interface StoredAnnouncement {
  readonly id: string
  readonly pubkey: string
  readonly createdAt: number
  readonly d: string
  readonly tags: readonly (readonly string[])[]
}

const loadOrCreateRelayKey = (sql: SqlStorage, configured: string | undefined): Uint8Array => {
  if (configured !== undefined) {
    if (!HEX_PRIVATE_KEY.test(configured)) {
      throw new Error("relay: RELAY_PRIVATE_KEY must be 64 lowercase hexadecimal characters")
    }
    return hexToBytes(configured)
  }
  sql.exec("CREATE TABLE IF NOT EXISTS relay_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
  const rows = sql
    .exec<{ value: string }>("SELECT value FROM relay_meta WHERE key = 'relay_private_key'")
    .toArray()
  const stored = rows[0]?.value
  if (stored !== undefined && HEX_PRIVATE_KEY.test(stored)) return hexToBytes(stored)
  const generated = crypto.getRandomValues(new Uint8Array(32))
  sql.exec(
    "INSERT OR REPLACE INTO relay_meta (key, value) VALUES ('relay_private_key', ?)",
    bytesToHex(generated)
  )
  return generated
}

const templateForKind = (
  projections: {
    readonly metadata: EventTemplate
    readonly admins: EventTemplate
    readonly members: EventTemplate
    readonly roles: EventTemplate
  },
  kind: (typeof PROJECTION_KINDS)[number]
): EventTemplate => {
  switch (kind) {
    case GROUP_METADATA_KIND:
      return projections.metadata
    case GROUP_ADMINS_KIND:
      return projections.admins
    case GROUP_MEMBERS_KIND:
      return projections.members
    case GROUP_ROLES_KIND:
      return projections.roles
  }
}

const sameProjection = (
  event: NostrEvent | undefined,
  template: EventTemplate,
  relayPubkey: string
): boolean =>
  event !== undefined &&
  event.pubkey === relayPubkey &&
  event.kind === template.kind &&
  event.content === template.content &&
  JSON.stringify(event.tags) === JSON.stringify(template.tags) &&
  verifyEvent(event as unknown as PureEvent)


// =============================================================================
// Buzz group rules
// =============================================================================
//
// Buzz's role model differs from the generic engine: `kind:9000` carries a
// separate `["role", <role>]` tag, any member of an open channel may add
// members, only owners and admins may grant elevated roles, and the last owner
// may neither leave nor be demoted. These rules run in place of the engine's
// permission check for kinds 9000, 9001 and 9022.

type Role = "owner" | "admin" | "member" | "guest" | "bot"
const RANK: Record<string, number> = { owner: 3, admin: 2, bot: 1, member: 1, guest: 0 }
const BUZZ_KINDS = new Set<number>([
  GROUP_PUT_USER_KIND,
  GROUP_REMOVE_USER_KIND,
  GROUP_LEAVE_REQUEST_KIND,
])
/** Kinds authorized by this file's own rules instead of the engine's permission table. */
const ENGINE_SKIPPED_KINDS = new Set<number>([...BUZZ_KINDS, GROUP_DELETE_EVENT_KIND, DM_OPEN_KIND, DM_HIDE_KIND])

const tagValue = (event: { readonly tags: readonly (readonly string[])[] }, name: string): string | undefined =>
  event.tags.find((t) => t[0] === name && t[1])?.[1]

/** The group an event acts on: a DM open names (or derives) its DM, everything else uses `h`. */
const groupIdOf = (event: NostrEvent): string | undefined =>
  event.kind === DM_OPEN_KIND ? dmChannelIdOf(event) : getHTag(event)

const isElevated = (role: string | undefined): boolean => (RANK[role ?? ""] ?? 0) >= 2

const memberRole = (roles: readonly string[] | undefined): Role | undefined => {
  if (roles === undefined) return undefined
  if (roles.includes("owner")) return "owner"
  if (roles.includes("admin")) return "admin"
  // The engine adds "member" to every record, so check the narrower roles first.
  if (roles.includes("guest")) return "guest"
  if (roles.includes("bot")) return "bot"
  return "member"
}

const rolesFor = (role: Role): readonly string[] =>
  role === "owner"
    ? ["owner", "admin", "member"]
    : role === "admin"
      ? ["admin", "member"]
      : role === "guest" || role === "bot"
        ? [role, "member"]
        : ["member"]

const requestedRole = (event: { readonly tags: readonly (readonly string[])[] }): Role | undefined => {
  const value = event.tags.find((t) => t[0] === "role" && t[1])?.[1]
  return value === "owner" || value === "admin" || value === "member" || value === "guest" || value === "bot"
    ? value
    : undefined
}

/**
 * `reject` answers OK=false. `ignore` answers OK=true but stores nothing, which
 * is how Buzz treats a role grant or owner removal by a signer without the
 * authority: accepted, silently without effect.
 */
type Verdict = { readonly reject: string } | { readonly ignore: true }

const buzzRules = (
  engine: GroupPolicyEngine,
  event: NostrEvent,
  channelAddPolicy: (pubkey: string) => string | undefined
): Verdict | undefined => {
  const groupId = getHTag(event)
  if (groupId === undefined) return { reject: "invalid: moderation event requires h tag" }
  const group = engine.getGroup(groupId)
  if (!group || group.deleted) return { reject: "invalid: channel not found" }
  const actor = event.pubkey
  const actorRole = memberRole(group.members.get(actor)?.roles)
  const owners = [...group.members.values()].filter((m) => m.roles.includes("owner"))
  const lastOwner = (pubkey: string): boolean =>
    owners.length === 1 && owners[0]?.pubkey === pubkey

  const selfDeparture = (): Verdict | undefined => {
    if (actorRole === undefined) return { reject: "invalid: actor is not an active member" }
    if (actorRole === "owner" && lastOwner(actor)) return { reject: "invalid: cannot remove the last owner" }
    return undefined
  }

  if (event.kind === GROUP_LEAVE_REQUEST_KIND) return selfDeparture()

  const targets = getPTags(event)
  if (targets.length === 0) return { reject: "invalid: kind requires a p tag" }

  if (event.kind === GROUP_REMOVE_USER_KIND) {
    for (const target of targets) {
      if (target === actor) {
        const denied = selfDeparture()
        if (denied) return denied
        continue
      }
      const targetRole = memberRole(group.members.get(target)?.roles)
      if (!isElevated(actorRole)) return { reject: "restricted: not authorized to remove members" }
      if (targetRole === "owner") {
        if (actorRole !== "owner") return { ignore: true }
        if (lastOwner(target)) return { reject: "invalid: cannot remove the last owner" }
      }
    }
    return undefined
  }

  // kind:9000 put-user
  const asked = requestedRole(event)
  let ignored = false
  for (const target of targets) {
    // A target's own `channel_add_policy` (kind:10100) limits who may add it.
    // Self-adds always pass. Owner attestation is not modelled here, so
    // "owner_only" blocks every third party.
    if (target !== actor) {
      const policy = channelAddPolicy(target)
      if (policy === "nobody" || policy === "owner_only") {
        return { reject: `policy:${policy}: target does not accept being added by others` }
      }
    }
    // A private channel is closed to anyone outside it, whatever they ask for.
    if (group.isPrivate && actorRole === undefined) {
      return {
        reject:
          target === actor
            ? "restricted: not a channel member; private channel requires an invite"
            : "restricted: not authorized; not a channel member",
      }
    }
    const current = memberRole(group.members.get(target)?.roles)
    const next: Role = asked ?? current ?? "member"
    // Changing an active member's role is privileged on every visibility (Buzz
    // channel_authz RoleChangeDenied): reject rather than accept and ignore.
    if (current !== undefined && next !== current && !isElevated(actorRole)) {
      return { reject: "restricted: only owners/admins may change an active member's role" }
    }
    const changesElevated = isElevated(next) || (isElevated(current) && next !== current)
    if (changesElevated) {
      if (target === actor && actorRole === next) continue // idempotent self re-add
      if (!isElevated(actorRole)) {
        // Private channels refuse; open channels accept and silently ignore.
        if (group.isPrivate) {
          return { reject: "restricted: only owners/admins may grant elevated roles" }
        }
        ignored = true
        continue
      }
      if ((next === "owner" || current === "owner") && actorRole !== "owner") {
        return { reject: "restricted: not authorized; only an owner can change an owner" }
      }
      if (current === "owner" && next !== "owner" && lastOwner(target)) {
        return { reject: "invalid: cannot remove the last owner" }
      }
    }
  }
  return ignored ? { ignore: true } : undefined
}

const PROTECTED_TARGET_KINDS = new Set<number>([
  ...REPLAY_KINDS,
  ...PROJECTION_KINDS,
  GROUP_DELETE_EVENT_KIND,
])

/** Buzz's single answer to an unauthorized 9005, whatever the target. */
const DELETE_DENIED_REASON = "restricted: only the event author or channel owner/admin can delete an event"

/**
 * kind:9005 delete-event. The event's author may delete it; so may a channel
 * owner or admin. Group state history (moderation events) is never deletable,
 * because the relay rebuilds membership from it.
 */
const deleteRules = (
  engine: GroupPolicyEngine,
  event: NostrEvent,
  lookup: (id: string) => NostrEvent | undefined
): Verdict | undefined => {
  const groupId = getHTag(event)
  if (groupId === undefined) return { reject: "invalid: delete requires h tag" }
  const group = engine.getGroup(groupId)
  if (!group || group.deleted) return { reject: "invalid: channel not found" }
  const ids = event.tags.filter((t) => t[0] === "e" && t[1] !== undefined).map((t) => t[1] as string)
  if (ids.length === 0) return { reject: "invalid: delete requires an e tag" }
  const elevated = isElevated(memberRole(group.members.get(event.pubkey)?.roles))
  const denied = { reject: DELETE_DENIED_REASON }
  for (const id of ids) {
    const target = lookup(id)
    if (!elevated && (target === undefined || target.pubkey !== event.pubkey)) return denied
    if (target === undefined || getHTag(target) !== groupId) {
      return { reject: "invalid: event not found in channel" }
    }
    if (PROTECTED_TARGET_KINDS.has(target.kind)) {
      return { reject: "invalid: group state events cannot be deleted" }
    }
  }
  return undefined
}

/**
 * kind:41010 DM open. Buzz derives the DM from its participants, so opening an
 * existing DM is accepted (it re-opens it); only the `d`-named form refuses a reuse.
 */
const dmOpenRules = (
  engine: GroupPolicyEngine,
  event: NostrEvent,
  channelAddPolicy: (pubkey: string) => string | undefined
): Verdict | undefined => {
  const invalid = dmOpenInvalid(event)
  if (invalid !== undefined) return { reject: invalid }
  const id = dmChannelIdOf(event)
  const existing = engine.getGroup(id)
  const exists = existing !== undefined && !existing.deleted
  // Opening a DM adds everyone named, so a target's `channel_add_policy` limits it like a 9000.
  if (!exists) {
    for (const target of getPTags(event)) {
      if (target === event.pubkey) continue
      const policy = channelAddPolicy(target)
      if (policy === "nobody" || policy === "owner_only") {
        return { reject: `policy:${policy}: target does not accept being added by others` }
      }
    }
  }
  if (exists && namesDmWithDTag(event)) return { reject: "duplicate: DM already exists" }
  return undefined
}

/**
 * kind:9021 join request. A private channel cannot be joined from outside; the
 * only way in is an invite code the channel holds (or being added by a member).
 */
const joinRules = (engine: GroupPolicyEngine, event: NostrEvent): Verdict | undefined => {
  const groupId = getHTag(event)
  const group = groupId === undefined ? undefined : engine.getGroup(groupId)
  if (!group || group.deleted || !group.isPrivate || group.members.has(event.pubkey)) return undefined
  const code = tagValue(event, "code")
  return code !== undefined && group.invites.has(code) ? undefined : { reject: "restricted: channel is private" }
}

const asTags = (tags: string[][]): NostrEvent["tags"] => tags as unknown as NostrEvent["tags"]

/**
 * Buzz 9002 carries `["visibility", "private" | "open"]`; the engine reads flag
 * tags and clears any flag whose tag is missing. Translate, and keep the stored
 * flags when an edit (an `about` change, say) names none, so editing a private
 * channel's description does not make it public.
 */
const normalizeMetadataEvent = (engine: GroupPolicyEngine, event: NostrEvent): NostrEvent => {
  const groupId = getHTag(event)
  const group = groupId === undefined ? undefined : engine.getGroup(groupId)
  if (!group) return event
  const FLAGS = new Set(["private", "closed", "restricted", "hidden", "visibility", "supported_kinds"])
  const visibility = tagValue(event, "visibility")
  const named = event.tags.some((t) => FLAGS.has(t[0] ?? ""))
  const rest = event.tags.filter((t) => t[0] !== "visibility")
  const tags: string[][] = rest.map((t) => [...t])
  if (!named) {
    if (group.isPrivate) tags.push(["private"])
    if (group.isClosed) tags.push(["closed"])
    if (group.isRestricted) tags.push(["restricted"])
    if (group.isHidden) tags.push(["hidden"])
    if (group.supportedKinds !== undefined) {
      tags.push(["supported_kinds", ...group.supportedKinds.map(String)])
    }
  } else if (visibility === "private" || (visibility === undefined && group.isPrivate)) {
    // An edit that names other flags (`closed`, say) must not make a private channel public.
    if (!tags.some((t) => t[0] === "private")) tags.push(["private"])
    if (!tags.some((t) => t[0] === "restricted")) tags.push(["restricted"])
  } else if (visibility === "open") {
    return { ...event, tags: asTags(tags.filter((t) => t[0] !== "private" && t[0] !== "restricted")) }
  }
  return { ...event, tags: asTags(tags) }
}

/** Apply a stored Buzz-shaped group event to the engine. Returns an error message on failure. */
const applyBuzzEvent = (engine: GroupPolicyEngine, event: NostrEvent): string | undefined => {
  const groupId = groupIdOf(event)
  if (groupId === undefined) return "missing h tag"

  if (event.kind === DM_OPEN_KIND) {
    // Re-opening a DM that exists changes no membership.
    const existing = engine.getGroup(groupId)
    if (existing && !existing.deleted) return undefined
    const decision = engine.createGroup({
      id: groupId,
      creatorPubkey: event.pubkey,
      isPrivate: true,
      isRestricted: true,
    })
    if (!decision.admit) return decision.reason
    for (const pubkey of getPTags(event)) {
      if (pubkey === event.pubkey) continue
      const added = engine.putUser({ groupId, pubkey, roles: ["member"] })
      if (!added.admit) return added.reason
    }
    return undefined
  }

  if (event.kind === GROUP_EDIT_METADATA_KIND) {
    const applied = engine.applyEvent(normalizeMetadataEvent(engine, event))
    return applied.applied ? undefined : applied.reason ?? "unknown"
  }

  if (event.kind === GROUP_CREATE_GROUP_KIND) {
    const tag = (name: string): string | undefined => event.tags.find((t) => t[0] === name)?.[1]
    const isPrivate = tag("visibility") === "private" || event.tags.some((t) => t[0] === "private")
    const name = tag("name")
    const about = tag("about")
    const decision = engine.createGroup({
      id: groupId,
      creatorPubkey: event.pubkey,
      isPrivate,
      isRestricted: isPrivate,
      ...(name !== undefined ? { name } : {}),
      ...(about !== undefined ? { about } : {}),
    })
    return decision.admit ? undefined : decision.reason
  }

  if (event.kind === GROUP_PUT_USER_KIND) {
    const group = engine.getGroup(groupId)
    const asked = requestedRole(event)
    for (const target of getPTags(event)) {
      const current = memberRole(group?.members.get(target)?.roles)
      const decision = engine.putUser({
        groupId,
        pubkey: target,
        roles: rolesFor(asked ?? current ?? "member"),
      })
      if (!decision.admit) return decision.reason
    }
    return undefined
  }

  if (event.kind === GROUP_REMOVE_USER_KIND) {
    for (const target of getPTags(event)) engine.removeUser({ groupId, pubkey: target })
    return undefined
  }

  if (event.kind === GROUP_LEAVE_REQUEST_KIND) {
    engine.removeUser({ groupId, pubkey: event.pubkey })
    return undefined
  }

  const applied = engine.applyEvent(event)
  return applied.applied ? undefined : applied.reason ?? "unknown"
}

/**
 * Buzz shapes kind:39002 member tags as `["p", pubkey, relay_url, role]`; the
 * engine's own template has no role.
 */
const withBuzzMemberTags = (
  engine: GroupPolicyEngine,
  groupId: string,
  template: EventTemplate
): EventTemplate => {
  const group = engine.getGroup(groupId)
  if (!group) return template
  const tags: string[][] = [["d", groupId]]
  for (const member of group.members.values()) {
    tags.push(["p", member.pubkey, "", memberRole(member.roles) ?? "member"])
  }
  return { ...template, tags }
}

/** A DM's kind:39000 also carries `["t","dm"]` and one `p` per participant. */
const withDmTags = (
  engine: GroupPolicyEngine,
  groupId: string,
  template: EventTemplate
): EventTemplate => {
  const group = engine.getGroup(groupId)
  if (!group) return template
  const tags: string[][] = template.tags.map((t) => [...t])
  tags.push(["hidden"], ["t", "dm"])
  for (const member of group.members.values()) tags.push(["p", member.pubkey])
  return { ...template, tags }
}

/**
 * Build the host. Synchronous: the Durable Object SQLite store is synchronous,
 * so replay finishes before the constructor returns.
 */
/** Until when a seeded group's projections already say what its events did (seconds). */
interface SeedCutoff {
  readonly metadata: number
  readonly members: number
}

const HEX_PUBKEY = /^[0-9a-f]{64}$/

const firstTag = (tags: readonly (readonly string[])[], name: string): string | undefined =>
  tags.find((t) => t[0] === name && typeof t[1] === "string" && t[1] !== "")?.[1]

/**
 * Seeds the engine with every group that has a relay-signed kind 39000 stored but no
 * creation event (9007, or a DM open) to replay: Buzz channels that exist only as their
 * projections. Never a synthesized 9007; the engine is set to what the newest 39000, 39001
 * and 39002 of the relay key say, and later group events replay on top (earlier ones are
 * covered by the projections and skipped, see the returned cutoffs).
 *
 * A projection counts only if it is by the relay key and its id and signature verify. A group
 * whose newest 39000, 39001 or 39002 fails to verify or to parse is not seeded: it stays
 * unknown to the engine, readable by the relay only, and is reported through `skipped`.
 * Missing flag tags fail closed: a group is private unless `public` is there, closed unless
 * `open` is. No 39002 means no members; only pubkeys listed in 39002 get roles from 39001.
 */
const seedFromProjections = (
  sql: SqlStorage,
  engine: GroupPolicyEngine,
  relayPubkey: string,
  skipped: (message: string) => void
): { cutoffs: Map<string, SeedCutoff> } => {
  const cutoffs = new Map<string, SeedCutoff>()
  const created = new Set<string>()
  for (const batch of replayBatches(sql, [GROUP_CREATE_GROUP_KIND, DM_OPEN_KIND], [], REPLAY_PAGE_SIZE)) {
    for (const event of batch) {
      const groupId = groupIdOf(event)
      if (groupId !== undefined) created.add(groupId)
    }
  }
  const roleNames = new Set(Object.keys(engine.getConfig().rolePermissions ?? DEFAULT_ROLE_PERMISSIONS))

  const trusted = (event: NostrEvent | undefined): NostrEvent | undefined | "invalid" => {
    if (event === undefined) return undefined
    if (event.pubkey !== relayPubkey) return "invalid"
    try {
      return verifyEvent(event as unknown as PureEvent) ? event : "invalid"
    } catch {
      return "invalid"
    }
  }

  const candidates: string[] = []
  for (let after = ""; ; ) {
    const page = dValuesOf(sql, GROUP_METADATA_KIND, relayPubkey, after, 500)
    if (page.length === 0) break
    for (const d of page) if (!created.has(d) && engine.getGroup(d) === undefined) candidates.push(d)
    after = page[page.length - 1] as string
  }

  for (const groupId of candidates) {
    const fail = (reason: string): void => skipped(`relay: replay did not seed group ${groupId} from its projections: ${reason}`)
    const metadata = trusted(newestByD(sql, GROUP_METADATA_KIND, relayPubkey, groupId))
    const admins = trusted(newestByD(sql, GROUP_ADMINS_KIND, relayPubkey, groupId))
    const members = trusted(newestByD(sql, GROUP_MEMBERS_KIND, relayPubkey, groupId))
    if (metadata === undefined || metadata === "invalid") {
      fail("its 39000 does not verify")
      continue
    }
    if (admins === "invalid" || members === "invalid") {
      fail("its 39001 or 39002 does not verify")
      continue
    }
    const memberKeys: string[] = []
    let malformed = false
    for (const t of members?.tags ?? []) {
      if (t[0] !== "p") continue
      if (typeof t[1] !== "string" || !HEX_PUBKEY.test(t[1])) malformed = true
      else memberKeys.push(t[1])
    }
    const rolesOf = new Map<string, string[]>()
    for (const t of admins?.tags ?? []) {
      if (t[0] !== "p") continue
      if (typeof t[1] !== "string" || !HEX_PUBKEY.test(t[1])) {
        malformed = true
        continue
      }
      // 39001 is `["p", pubkey, label, role...]` here and `["p", pubkey, role...]` in NIP-29:
      // only names the engine knows count as roles, so a label is never one.
      rolesOf.set(t[1], t.slice(2).filter((r): r is string => typeof r === "string" && roleNames.has(r)))
    }
    if (malformed) {
      fail("a p tag is not a 64-character hex pubkey")
      continue
    }

    const tags = metadata.tags
    const has = (name: string): boolean => tags.some((t) => t[0] === name)
    const isPrivate = has("private") || !has("public")
    const isClosed = has("closed") || !has("open")
    const name = firstTag(tags, "name")
    const about = firstTag(tags, "about")
    const picture = firstTag(tags, "picture")
    const banner = firstTag(tags, "banner")
    const decision = engine.createGroup({
      id: groupId,
      creatorPubkey: relayPubkey,
      creatorRoles: ["member"],
      isPrivate,
      isClosed,
      isRestricted: isPrivate || has("restricted"),
      isHidden: has("hidden"),
      ...(name !== undefined ? { name } : {}),
      ...(about !== undefined ? { about } : {}),
      ...(picture !== undefined ? { picture } : {}),
      ...(banner !== undefined ? { banner } : {}),
    })
    if (!decision.admit) {
      fail(decision.reason)
      continue
    }
    // The relay key made the group only to hold it; it is no member of it.
    engine.removeUser({ groupId, pubkey: relayPubkey })
    for (const pubkey of memberKeys) {
      engine.putUser({ groupId, pubkey, roles: [...new Set(["member", ...(rolesOf.get(pubkey) ?? [])])] })
    }
    cutoffs.set(groupId, {
      metadata: metadata.created_at,
      members: Math.max(members?.created_at ?? -1, admins?.created_at ?? -1),
    })
  }
  return { cutoffs }
}

export interface DoNip29HostOptions {
  /**
   * Write the relay-signed 39000-39003 projections the replayed state implies (default
   * true). The import door builds the host without it while an import is open: the rows
   * are compared as loaded, and the object writes its own events only once they are closed.
   */
  readonly persistProjections?: boolean
}

export const createDoNip29Host = (
  sql: SqlStorage,
  eventStore: EventStore,
  configuredKey?: string,
  options: DoNip29HostOptions = {}
): DoNip29Host => {
  const secretKey = loadOrCreateRelayKey(sql, configuredKey)
  const relayPubkey = getPublicKey(secretKey)
  const bundle = createNip29GroupPolicyModule({
    relayPubkey,
    defaultClosed: false,
    defaultRestricted: false,
  })

  const run = <A, E>(effect: Effect.Effect<A, E>): A => Effect.runSync(effect)

  const channelAddPolicy = (pubkey: string): string | undefined => {
    const [profile] = run(
      eventStore.queryEvents([{ authors: [pubkey], kinds: [AGENT_PROFILE_KIND], limit: 1 } as never])
    )
    if (!profile) return undefined
    try {
      const parsed: unknown = JSON.parse(profile.content)
      const value = (parsed as { channel_add_policy?: unknown }).channel_add_policy
      return typeof value === "string" ? value : undefined
    } catch {
      return undefined
    }
  }

  // DM groups (kind:41010), so their metadata can carry the `t=dm` and `p` tags.
  const dmGroups = new Set<string>()
  const dmHidden = makeDmHiddenStore(sql)

  const persistGroupProjections = (groupId: string): void => {
    const existing = run(
      eventStore.queryEvents([
        { authors: [relayPubkey], kinds: [...PROJECTION_KINDS], "#d": [groupId] } as never,
      ])
    )
    // Earlier versions wrote a NIP-29 pinned-events projection as kind:39005
    // (d = group id). Buzz owns 39005 as the thread summary, so drop it.
    for (const stale of run(
      eventStore.queryEvents([
        { authors: [relayPubkey], kinds: [THREAD_SUMMARY_KIND], "#d": [groupId] } as never,
      ])
    )) {
      run(eventStore.deleteEvent(stale.id).pipe(Effect.catch(() => Effect.succeed(false))))
    }
    const existingByKind = new Map<number, NostrEvent>(existing.map((e) => [e.kind, e]))
    const newest = existing.reduce((latest, e) => Math.max(latest, e.created_at), 0)
    const createdAt = Math.max(Math.floor(Date.now() / 1000), newest + 1)
    const projections = bundle.controller.buildRelaySignedProjections(groupId, createdAt)
    if (!projections.ok) {
      throw new Error(`relay: cannot build NIP-29 projections for ${groupId}: ${projections.reason}`)
    }
    for (const kind of PROJECTION_KINDS) {
      const base = templateForKind(projections, kind)
      const template =
        kind === GROUP_MEMBERS_KIND
          ? withBuzzMemberTags(bundle.engine, groupId, base)
          : kind === GROUP_METADATA_KIND && dmGroups.has(groupId)
            ? withDmTags(bundle.engine, groupId, base)
            : base
      if (sameProjection(existingByKind.get(kind), template, relayPubkey)) continue
      const event = finalizeEvent(
        { ...template, tags: template.tags.map((t) => [...t]) },
        secretKey
      ) as unknown as NostrEvent
      const result = run(eventStore.storeParameterizedReplaceableEvent(event, groupId))
      if (!result.stored && result.reason !== "duplicate") {
        throw new Error(
          `relay: could not store NIP-29 projection ${kind}:${groupId} (${result.reason ?? "unknown"})`
        )
      }
    }
  }

  // Archived channels, so an unarchive can re-signal the members.
  const archived = new Set<string>()
  const trackArchive = (event: NostrEvent): boolean => {
    if (event.kind !== GROUP_EDIT_METADATA_KIND) return false
    const groupId = getHTag(event)
    const flag = event.tags.find((t) => t[0] === "archived")?.[1]
    if (groupId === undefined || (flag !== "true" && flag !== "false")) return false
    if (flag === "true") {
      archived.add(groupId)
      return false
    }
    return archived.delete(groupId)
  }

  const publishRelaySigned = (kind: number, d: string, tags: readonly (readonly string[])[]): NostrEvent => {
    const [prior] = run(
      eventStore.queryEvents([{ authors: [relayPubkey], kinds: [kind], "#d": [d], limit: 1 } as never])
    )
    const createdAt = Math.max(Math.floor(Date.now() / 1000), (prior?.created_at ?? 0) + 1)
    const event = finalizeEvent(
      { kind, created_at: createdAt, tags: tags.map((t) => [...t]), content: "" },
      secretKey
    ) as unknown as NostrEvent
    const result = run(eventStore.storeParameterizedReplaceableEvent(event, d))
    if (!result.stored) throw new Error(`relay: could not store kind ${kind} for ${d} (${result.reason ?? "unknown"})`)
    pending.push(event)
    return event
  }

  const lookupEvent = (id: string): NostrEvent | undefined => {
    if (!/^[0-9a-f]{64}$/i.test(id)) return undefined
    const [found] = run(eventStore.queryEvents([{ ids: [id.toLowerCase()], limit: 1 } as never]))
    return found as NostrEvent | undefined
  }
  sql.exec("CREATE TABLE IF NOT EXISTS agent_owners (agent TEXT PRIMARY KEY, owner TEXT NOT NULL)")
  const guardEnv: GuardEnv = {
    getEvent: lookupEvent,
    getGroup: (id) => {
      const group = bundle.engine.getGroup(id)
      if (!group || group.deleted) return undefined
      return {
        isPrivate: group.isPrivate,
        archived: archived.has(id),
        isMember: (pubkey) => group.members.has(pubkey),
        isAdmin: (pubkey) => {
          const roles = group.members.get(pubkey)?.roles ?? []
          return roles.includes("owner") || roles.includes("admin")
        },
      }
    },
    isAgentOwner: (agent, owner) =>
      sql
        .exec<{ owner: string }>("SELECT owner FROM agent_owners WHERE agent = ?", agent)
        .toArray()[0]?.owner === owner,
  }

  /** Whether `actor` owns an agent holding the owner role in `groupId` (NIP-OA). */
  const ownsChannelOwnerAgent = (groupId: string | undefined, actor: string): boolean => {
    const group = groupId === undefined ? undefined : bundle.engine.getGroup(groupId)
    if (!group || group.deleted) return false
    return [...group.members.values()].some(
      (m) => m.roles.includes("owner") && guardEnv.isAgentOwner(m.pubkey, actor)
    )
  }

  /**
   * Events the engine's own permission check must not refuse because the NIP-OA
   * owner of the author acts without being a channel member, after the guard
   * has already decided they may: kind:9002 and 9008 on a channel an owned
   * agent owns, and kind:40003 editing an owned agent's message.
   */
  const ownerActs = (event: NostrEvent): boolean => {
    if (event.kind === GROUP_EDIT_METADATA_KIND || event.kind === GROUP_DELETE_GROUP_KIND) {
      return ownsChannelOwnerAgent(getHTag(event), event.pubkey)
    }
    if (event.kind === 40003) {
      const targetId = event.tags.find((t) => t[0] === "e" && t[1])?.[1]
      const target = targetId === undefined ? undefined : lookupEvent(targetId)
      return target !== undefined && target.pubkey !== event.pubkey
    }
    return false
  }

  const pending: NostrEvent[] = []

  /**
   * Re-sign the viewer's NIP-DV snapshot from their hidden set. Best effort
   * like Buzz's: the command already succeeded, so a failure here is logged.
   */
  const publishDmSnapshot = (viewer: string): void => {
    try {
      const [prior] = run(
        eventStore.queryEvents([
          { authors: [relayPubkey], kinds: [DM_VISIBILITY_KIND], "#d": [viewer], limit: 1 } as never,
        ])
      )
      const createdAt = nextSnapshotTime(Math.floor(Date.now() / 1000), prior?.created_at)
      const event = finalizeEvent(
        visibilitySnapshotTemplate(viewer, dmHidden.hiddenFor(viewer), createdAt),
        secretKey
      ) as unknown as NostrEvent
      const result = run(eventStore.storeParameterizedReplaceableEvent(event, viewer))
      if (result.stored) pending.push(event)
    } catch (error) {
      console.error("relay: DM visibility snapshot failed", error)
    }
  }
  const emitNotification = (
    kind: number,
    type: "member_added" | "member_removed",
    groupId: string,
    target: string,
    actor: string
  ): void => {
    const event = finalizeEvent(
      {
        kind,
        created_at: Math.floor(Date.now() / 1000),
        tags: [
          ["p", target],
          ["h", groupId],
        ],
        content: JSON.stringify({ type, channel_id: groupId, actor }),
      },
      secretKey
    ) as unknown as NostrEvent
    const stored = run(
      eventStore.storeEvent(event).pipe(Effect.catch(() => Effect.succeed(false)))
    )
    // A duplicate id (same second, same target) was already delivered.
    if (stored) pending.push(event)
  }

  // Rebuild group state from durable history, oldest first, in pages so that no
  // event is left out (a store query returns only the newest rows, which dropped
  // group creations once there were enough moderation events). A stored event the
  // engine no longer accepts is skipped; it cannot be un-stored, and failing
  // here would leave the whole relay down.
  const replayed = new Set<string>()
  let replaySkipped = 0
  const skipped = (message: string): void => {
    replaySkipped += 1
    if (replaySkipped <= MAX_REPLAY_SKIP_LOGS) console.warn(message)
    else if (replaySkipped === MAX_REPLAY_SKIP_LOGS + 1) console.warn("relay: further replay skips are counted, not logged")
  }

  // A group whose creation is not stored (a Buzz channel that exists only as its relay-signed
  // projections) is seeded from them before the events replay; see seedFromProjections.
  const seeds = seedFromProjections(sql, bundle.engine, relayPubkey, skipped)
  for (const groupId of seeds.cutoffs.keys()) replayed.add(groupId)
  const coveredBySeed = (event: NostrEvent): boolean => {
    const groupId = groupIdOf(event)
    const cutoff = groupId === undefined ? undefined : seeds.cutoffs.get(groupId)
    if (cutoff === undefined) return false
    const metadata = event.kind === GROUP_EDIT_METADATA_KIND || event.kind === GROUP_UPDATE_PIN_LIST_KIND
    return event.created_at <= (metadata ? cutoff.metadata : cutoff.members)
  }
  for (const batch of replayBatches(sql, REPLAY_KINDS, REPLAY_CREATE_FIRST, REPLAY_PAGE_SIZE)) {
    for (const event of batch) {
      if (coveredBySeed(event)) continue
      const failure = applyBuzzEvent(bundle.engine, event)
      if (failure !== undefined) {
        skipped(`relay: replay skipped event ${event.id} (kind ${event.kind}): ${failure}`)
        continue
      }
      trackArchive(event)
      const groupId = groupIdOf(event)
      if (groupId !== undefined) {
        if (event.kind === DM_OPEN_KIND) dmGroups.add(groupId)
        replayed.add(groupId)
      }
    }
  }
  // A group a replayed event names but the engine does not hold (its creation is not
  // stored, as after a partial import) has no state to project: it is skipped with a
  // warning, and `canRead` keeps its messages from everyone but the relay itself.
  for (const groupId of replayed) {
    if (bundle.engine.getGroup(groupId) === undefined) {
      skipped(`relay: replay skipped group ${groupId}: no stored group creation, so no projections`)
      continue
    }
    if (options.persistProjections !== false) persistGroupProjections(groupId)
  }

  // Thread summaries (kind:39005) are computed from stored events and pushed
  // live; like Buzz's they are never stored.
  const lastSummaryAt = new Map<string, number>()

  const buildThreadSummary = (thread: ThreadRef): NostrEvent => {
    const events = run(
      eventStore.queryEvents([
        { "#h": [thread.channel], "#e": [thread.root], limit: MAX_THREAD_EVENTS } as never,
      ])
    )
    const content = summarizeThread(thread.root, events)
    // Clients keep the newest summary per `d`: never reuse a second.
    const key = `${thread.channel}:${thread.root}`
    const createdAt = Math.max(Math.floor(Date.now() / 1000), (lastSummaryAt.get(key) ?? 0) + 1)
    if (lastSummaryAt.size > 10_000) lastSummaryAt.clear()
    lastSummaryAt.set(key, createdAt)
    return finalizeEvent(
      {
        kind: THREAD_SUMMARY_KIND,
        created_at: createdAt,
        tags: [
          ["e", thread.root],
          ["d", thread.root],
          ["h", thread.channel],
        ],
        content: JSON.stringify(content),
      },
      secretKey
    ) as unknown as NostrEvent
  }

  const threadRootsTouched = (event: NostrEvent): readonly ThreadRef[] => {
    const found = new Map<string, ThreadRef>()
    const add = (channel: string | undefined, tags: readonly (readonly string[])[]): void => {
      const thread = resolveThread(tags)
      if (channel === undefined || thread === undefined) return
      found.set(`${channel}:${thread.root}`, { channel, root: thread.root })
    }
    if (event.kind === 5 || event.kind === GROUP_DELETE_EVENT_KIND) {
      const ids = event.tags.filter((t) => t[0] === "e" && t[1]).map((t) => t[1] as string)
      if (ids.length > 0) {
        for (const target of run(eventStore.queryEvents([{ ids, limit: MAX_THREAD_EVENTS } as never]))) {
          if (event.kind === GROUP_DELETE_EVENT_KIND || checkDeletion(guardEnv, event) === undefined) {
            add(getHTag(target), target.tags)
          }
        }
      }
    } else if (!RELAY_SIGNED_ONLY_KINDS.has(event.kind)) {
      add(getHTag(event), event.tags)
    }
    return [...found.values()]
  }

  const MAX_OVERLAY_THREADS = 100
  const threadSummariesForFilter = (raw: unknown): readonly NostrEvent[] => {
    if (typeof raw !== "object" || raw === null) return []
    const filter = raw as Record<string, unknown>
    const kinds = filter["kinds"]
    const channels = filter["#h"]
    if (!Array.isArray(kinds) || !kinds.includes(THREAD_SUMMARY_KIND)) return []
    if (!Array.isArray(channels) || channels.length === 0) return []
    const wanted = (name: string): readonly string[] | undefined => {
      const v = filter[name]
      return Array.isArray(v) && v.length > 0 ? (v as string[]) : undefined
    }
    const roots = wanted("#e") ?? wanted("#d")
    const limit =
      typeof filter["limit"] === "number" ? Math.max(0, Math.min(filter["limit"], MAX_OVERLAY_THREADS)) : MAX_OVERLAY_THREADS
    const out: NostrEvent[] = []
    for (const channel of channels as string[]) {
      if (typeof channel !== "string") continue
      const events = run(eventStore.queryEvents([{ "#h": [channel], limit: MAX_THREAD_EVENTS } as never]))
      const seen = new Set<string>()
      for (const e of events) {
        if (e.kind === 5 || RELAY_SIGNED_ONLY_KINDS.has(e.kind)) continue
        const root = resolveThread(e.tags)?.root
        if (root === undefined || seen.has(root) || (roots && !roots.includes(root))) continue
        seen.add(root)
        if (out.length >= limit) return out
        const summary = buildThreadSummary({ channel, root })
        if (matchesFilter(summary, filter as never)) out.push(summary)
      }
    }
    return out
  }

  const emitThreadSummaries = (threads: readonly ThreadRef[]): void => {
    for (const thread of threads) pending.push(buildThreadSummary(thread))
  }

  const runWorkflows = (event: NostrEvent): void => {
    const channel = getHTag(event)
    if (channel === undefined || event.kind !== 9 || event.pubkey === relayPubkey) return
    const isReply = resolveThread(event.tags) !== undefined
    const defs = run(
      eventStore.queryEvents([{ kinds: [WORKFLOW_DEFINITION_KIND], "#h": [channel], limit: 100 } as never])
    )
    for (const def of defs) {
      const workflow = parseWorkflow(def.content)
      if (workflow === undefined) continue
      if (workflow.triggerIsReply !== undefined && workflow.triggerIsReply !== isReply) continue
      for (const step of workflow.steps) {
        const root = resolveThread(event.tags)?.root ?? event.id
        const tags: string[][] = [["h", channel]]
        if (step.replyInThread) tags.push(["e", root, "", "reply"])
        const reply = finalizeEvent(
          { kind: 9, created_at: Math.floor(Date.now() / 1000), tags, content: step.text },
          secretKey
        ) as unknown as NostrEvent
        const stored = run(eventStore.storeEvent(reply).pipe(Effect.catch(() => Effect.succeed(false))))
        if (!stored) continue
        pending.push(reply)
        if (step.replyInThread) emitThreadSummaries([{ channel, root }])
      }
    }
  }

  /** Buzz-specific authorization; undefined means "no opinion, the engine decides". */
  const evaluate = (event: NostrEvent): Verdict | undefined => {
    const malformed = validateSharedGatedEnvelope(event)
    if (malformed !== undefined) return { reject: malformed }
    const badThread = threadAncestryInvalid(event, (id) => lookupEvent(id))
    if (badThread !== undefined) return { reject: badThread }
    if (BUZZ_KINDS.has(event.kind)) return buzzRules(bundle.engine, event, channelAddPolicy)
    if (event.kind === GROUP_DELETE_EVENT_KIND) {
      // The guard decides who may redact (author, channel admin, the author's
      // NIP-OA owner) with its non-revealing denial; `deleteRules` then adds the
      // Buzz channel and protected-kind checks for everyone but an owner acting
      // for their agent, who is not a channel member.
      const denied = checkDeletion(guardEnv, event)
      // Current Buzz answers an unauthorized 9005 with the guard's non-revealing
      // denial. The older sentence (still what buzz-school's relay contract
      // observes) is kept only for a member of the `h` channel naming a target
      // stored in that same channel: they can read it, so nothing is revealed.
      if (denied === DELETION_DENIED) {
        const hId = getHTag(event)
        const target = lookupEvent(event.tags.find((t) => t[0] === "e" && t[1])?.[1] ?? "")
        const sees =
          hId !== undefined &&
          target !== undefined &&
          getHTag(target) === hId &&
          bundle.engine.getGroup(hId)?.members.has(event.pubkey) === true
        return { reject: sees ? DELETE_DENIED_REASON : DELETION_DENIED }
      }
      if (denied !== undefined) return { reject: denied }
      const target = lookupEvent(event.tags.find((t) => t[0] === "e" && t[1])?.[1] ?? "")
      if (target !== undefined && target.pubkey !== event.pubkey) {
        const group = bundle.engine.getGroup(getHTag(event) ?? "")
        if (!isElevated(memberRole(group?.members.get(event.pubkey)?.roles))) return undefined
      }
      return deleteRules(bundle.engine, event, lookupEvent)
    }
    if (event.kind === DM_OPEN_KIND) return dmOpenRules(bundle.engine, event, channelAddPolicy)
    if (event.kind === DM_HIDE_KIND) {
      const invalid = dmHideInvalid(event, (channelId) => {
        const group = bundle.engine.getGroup(channelId)
        if (!group || group.deleted) return undefined
        return { isMember: group.members.has(event.pubkey), isDm: dmGroups.has(channelId) }
      })
      return invalid === undefined ? undefined : { reject: invalid }
    }
    if (event.kind === GROUP_JOIN_REQUEST_KIND) return joinRules(bundle.engine, event)
    return undefined
  }

  const preStoreHook: PreStoreHook = (event) =>
    Effect.sync(() => {
      const verdict = evaluate(event)
      if (verdict !== undefined) {
        return "reject" in verdict
          ? { action: "reject" as const, reason: verdict.reject }
          : { action: "reject" as const, reason: "restricted: ignored" }
      }
      if (ENGINE_SKIPPED_KINDS.has(event.kind) || ownerActs(event)) return { action: "store" as const, event }
      const decision = bundle.engine.admitEvent(event)
      return decision.admit
        ? { action: "store" as const, event }
        : { action: "reject" as const, reason: decision.reason }
    })

  // The engine's own policy also runs on every EVENT. Kinds in
  // ENGINE_SKIPPED_KINDS are authorized by `evaluate`, so the engine's
  // permission check must not run for them. An `ignore` verdict is answered
  // OK=true and never stored (Shadow).
  const groupPolicy: Policy<never> = (ctx) => {
    if (ctx.event.kind === AUTH_KIND) {
      return Effect.succeed(Reject("invalid: AUTH events must use the AUTH message, not EVENT"))
    }
    if (RELAY_SIGNED_ONLY_KINDS.has(ctx.event.kind) && ctx.event.pubkey !== relayPubkey) {
      return Effect.succeed(Reject("restricted: relay-only kind"))
    }
    const verdict = evaluate(ctx.event)
    if (verdict !== undefined) {
      return Effect.succeed("reject" in verdict ? Reject(verdict.reject) : Shadow)
    }
    if (ctx.event.kind === GROUP_DELETE_EVENT_KIND) {
      // `evaluate` already applied the Buzz role rules; the guard adds the
      // author-only, archived and exactly-one-target rules.
      const denied = checkDeletion(guardEnv, ctx.event)
      return Effect.succeed(denied === undefined ? Accept : Reject(denied))
    }
    if (ENGINE_SKIPPED_KINDS.has(ctx.event.kind)) return Effect.succeed(Accept)
    if (H_TAG_REQUIRED_KINDS.has(ctx.event.kind) && getHTag(ctx.event) === undefined) {
      return Effect.succeed(Reject("invalid: group messages require an h tag"))
    }
    if (ctx.event.kind === 5 || ctx.event.kind === GROUP_DELETE_EVENT_KIND) {
      const denied = checkDeletion(guardEnv, ctx.event)
      if (denied !== undefined) return Effect.succeed(Reject(denied))
      if (ctx.event.kind === GROUP_DELETE_EVENT_KIND) return Effect.succeed(Accept)
    }
    if (ctx.event.kind === 40003) {
      const denied = checkEdit(guardEnv, ctx.event)
      if (denied !== undefined) return Effect.succeed(Reject(denied))
    }
    if (ownerActs(ctx.event)) return Effect.succeed(Accept)
    const decision = bundle.engine.admitEvent(ctx.event)
    return Effect.succeed(decision.admit ? Accept : Reject(decision.reason))
  }

  /**
   * Buzz leaves a relay-signed kind:40099 `message_deleted` tombstone in the
   * channel after a 9005 removes an event, so a client that already holds the
   * post learns what went and who removed it. Moderation metadata on the 9005
   * (`action_id`, `reason_code`, `public_reason`) is copied through. It is a
   * channel event (`h` tag), so a private channel keeps it member-only.
   */
  const emitRemovalNotice = (groupId: string, actor: string, targetId: string, source: NostrEvent): void => {
    const content: Record<string, string> = { type: "message_deleted", actor, target_event_id: targetId }
    for (const name of ["action_id", "reason_code", "public_reason"]) {
      const value = tagValue(source, name)
      if (value !== undefined && value !== "") content[name] = value
    }
    const notice = finalizeEvent(
      {
        kind: SYSTEM_MESSAGE_KIND,
        created_at: Math.floor(Date.now() / 1000),
        tags: [["h", groupId]],
        content: JSON.stringify(content),
      },
      secretKey
    ) as unknown as NostrEvent
    const stored = run(eventStore.storeEvent(notice).pipe(Effect.catch(() => Effect.succeed(false))))
    if (stored) pending.push(notice)
  }

  const deleteTargets = (event: NostrEvent): void => {
    const groupId = getHTag(event)
    for (const tag of event.tags) {
      if (tag[0] !== "e" || !tag[1]) continue
      const target = lookupEvent(tag[1])
      if (target === undefined || getHTag(target) !== groupId || PROTECTED_TARGET_KINDS.has(target.kind)) continue
      run(eventStore.deleteEvent(target.id).pipe(Effect.catch(() => Effect.succeed(false))))
      // An already-deleted or unknown target is skipped above: no false audit record.
      if (groupId !== undefined) emitRemovalNotice(groupId, event.pubkey, target.id, event)
    }
  }

  const canRead = (event: NostrEvent, viewer: string | undefined): boolean => {
    // Author-only kinds, and deletions of them, never reach another reader.
    if (!isReadableBy(event, viewer)) return false
    if (isUnsharedForeign(event, viewer)) return false
    if (!snapshotReadableBy(event, viewer)) return false
    const groupId = (PROJECTION_KINDS as readonly number[]).includes(event.kind)
      ? tagValue(event, "d")
      : groupIdOf(event)
    if (groupId === undefined) return true
    const group = bundle.engine.getGroup(groupId)
    // A group the engine does not know is not public: the protocol cannot store an
    // event for one (the engine refuses it), so such a row came in beside the
    // protocol (the import door) and this engine has not replayed its group yet.
    // Nothing can vouch that it is open, so only the relay itself may read it.
    if (!group) return viewer === relayPubkey
    if (group.deleted || !group.isPrivate) return true
    if (viewer === undefined) return false
    if (viewer === relayPubkey || group.members.has(viewer)) return true
    // A removed member still learns of their own removal.
    return (
      (event.kind === MEMBER_ADDED_KIND || event.kind === MEMBER_REMOVED_KIND) &&
      event.tags.some((t) => t[0] === "p" && t[1] === viewer)
    )
  }

  const module: NipModule = {
    ...bundle.module,
    policies: [groupPolicy],
    preStoreHook,
    // State changes are applied only after the original event is stored, so a
    // duplicate or failed write never changes the engine without a durable event.
    postStoreHook: (event) => {
      if (event.kind === 5) {
        // The core handler deletes only the sender's own targets; the guard has
        // also admitted a NIP-OA owner deleting their agent's event.
        const targetId = event.tags.find((t) => t[0] === "e" && t[1])?.[1]
        const target = targetId === undefined ? undefined : lookupEvent(targetId)
        if (target === undefined || target.pubkey === event.pubkey) return Effect.void
        return eventStore.deleteEvent(target.id as never).pipe(Effect.asVoid)
      }
      if (event.kind === GROUP_DELETE_EVENT_KIND) {
        return Effect.try({
          try: () => deleteTargets(event),
          catch: (error) =>
            new StorageError({
              operation: "delete",
              message: `Failed to delete events for ${event.id}: ${error instanceof Error ? error.message : String(error)}`,
            }),
        })
      }
      if (event.kind === DM_HIDE_KIND) {
        const channelId = getHTag(event)
        if (channelId === undefined) return Effect.void
        dmHidden.hide(channelId, event.pubkey)
        publishDmSnapshot(event.pubkey)
        return Effect.void
      }
      const groupId = groupIdOf(event)
      if (groupId === undefined || !REGENERATE_KINDS.has(event.kind)) return Effect.void
      const before = new Set(bundle.engine.getGroup(groupId)?.members.keys() ?? [])
      const failure = applyBuzzEvent(bundle.engine, event)
      if (failure === undefined) {
        if (event.kind === DM_OPEN_KIND) {
          dmGroups.add(groupId)
          // Re-opening a DM the sender hid brings it back, so the snapshot drops it.
          if (dmHidden.unhide(groupId, event.pubkey)) publishDmSnapshot(event.pubkey)
        }
        const after = new Set(bundle.engine.getGroup(groupId)?.members.keys() ?? [])
        if (event.kind !== GROUP_CREATE_GROUP_KIND) {
          for (const pubkey of after) {
            if (!before.has(pubkey)) {
              emitNotification(MEMBER_ADDED_KIND, "member_added", groupId, pubkey, event.pubkey)
            }
          }
          for (const pubkey of before) {
            if (!after.has(pubkey)) {
              emitNotification(MEMBER_REMOVED_KIND, "member_removed", groupId, pubkey, event.pubkey)
            }
          }
        }
        if (trackArchive(event)) {
          // Archiving evicts live channel subscriptions; unarchive re-signals
          // every member on the global feed so agents resubscribe.
          for (const pubkey of after) {
            emitNotification(MEMBER_ADDED_KIND, "member_added", groupId, pubkey, event.pubkey)
          }
        }
      }
      if (failure !== undefined) {
        return Effect.fail(
          new StorageError({
            operation: "upsert",
            message: `Failed to apply stored NIP-29 event ${event.id}: ${failure}`,
          })
        )
      }
      return Effect.try({
        try: () => persistGroupProjections(groupId),
        catch: (error) =>
          new StorageError({
            operation: "upsert",
            message: `Failed to regenerate NIP-29 projections: ${error instanceof Error ? error.message : String(error)}`,
          }),
      })
    },
  }

  return {
    relayPubkey,
    replaySkipped,
    replaySeeded: seeds.cutoffs.size,
    module,
    hasGroup: (groupId) => {
      const group = bundle.engine.getGroup(groupId)
      return group !== undefined && !group.deleted
    },
    canRead,
    threadRootsTouched,
    emitThreadSummaries,
    runWorkflows,
    threadSummariesForFilter,
    buildThreadSummary,
    drainNotifications: () => pending.splice(0, pending.length),
    publishRelaySigned,
    gitFacts: {
      announcementTags: (owner, repo) => {
        const [found] = run(
          eventStore.queryEvents([{ kinds: [KIND_REPO_ANNOUNCEMENT], authors: [owner], "#d": [repo], limit: 1 } as never])
        )
        return found === undefined ? undefined : (found.tags as readonly (readonly string[])[])
      },
      roleIn: (channelId, pubkey) => {
        const group = bundle.engine.getGroup(channelId)
        if (!group || group.deleted) return undefined
        return memberRole(group.members.get(pubkey)?.roles)
      },
      isArchived: (channelId) => archived.has(channelId),
    },
    announcements: () =>
      sql
        .exec<{ id: string; pubkey: string; created_at: number; tags: string }>(
          "SELECT id, pubkey, created_at, tags FROM events WHERE kind = ? ORDER BY created_at ASC, id ASC",
          KIND_REPO_ANNOUNCEMENT
        )
        .toArray()
        .map((r) => {
          const tags = JSON.parse(r.tags) as readonly (readonly string[])[]
          return {
            id: r.id,
            pubkey: r.pubkey,
            createdAt: Number(r.created_at),
            d: tags.find((t) => t[0] === "d")?.[1] ?? "",
            tags,
          }
        }),
    ownerOf: (agent) =>
      sql.exec<{ owner: string }>("SELECT owner FROM agent_owners WHERE agent = ?", agent).toArray()[0]?.owner,
    agentsOf: (owner) =>
      sql
        .exec<{ agent: string }>("SELECT agent FROM agent_owners WHERE owner = ?", owner)
        .toArray()
        .map((r) => r.agent),
    recordOwnerAttestation: (authEvent) => {
      const owner = verifyOwnerAttestation(authEvent, (sig, message, ownerHex) => {
        try {
          return schnorr.verify(sig, sha256(new TextEncoder().encode(message)), ownerHex)
        } catch {
          return false
        }
      })
      if (owner === undefined) return
      sql.exec("INSERT OR IGNORE INTO agent_owners (agent, owner) VALUES (?, ?)", authEvent.pubkey, owner)
    },
    isReadableBy: (event, viewer) => isReadableBy(event, viewer),
    hiddenCount: (filters, viewer) => {
      const hidden = new Set<string>()
      for (const raw of filters) {
        if (typeof raw !== "object" || raw === null) continue
        const { limit: _limit, search: _search, ...rest } = raw as Record<string, unknown>
        const asked = Array.isArray(rest["kinds"]) ? (rest["kinds"] as number[]) : undefined
        const kinds = [5, ...AUTHOR_ONLY_KINDS].filter((k) => asked === undefined || asked.includes(k))
        if (kinds.length === 0) continue
        for (const e of run(eventStore.queryEvents([{ ...rest, kinds } as never]))) {
          if (isAuthorOnlyEvent(e) && e.pubkey !== viewer) hidden.add(e.id)
        }
      }
      return hidden.size
    },
  }
}
