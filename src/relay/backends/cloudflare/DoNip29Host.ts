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
import { Accept, Reject, type Policy } from "../../core/policy/Policy.js"
import { createNip29GroupPolicyModule, type GroupPolicyEngine } from "../../core/nip/modules/Nip29Module.js"
import {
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
import type { SqlStorage } from "./DoSqliteStore.js"
import { matchesFilter } from "../../core/FilterMatcher.js"
import { WORKFLOW_DEFINITION_KIND, parseWorkflow } from "./DoWorkflow.js"
import {
  AUTHOR_ONLY_KINDS,
  checkDeletion,
  checkEdit,
  isAuthorOnlyEvent,
  isReadableBy,
  verifyOwnerAttestation,
  type GuardEnv,
  type GuardEvent,
} from "./DoGuards.js"
import { schnorr } from "@noble/curves/secp256k1"
import { sha256 } from "@noble/hashes/sha256"

const HEX_PRIVATE_KEY = /^[a-f0-9]{64}$/

/** Buzz agent profile; its JSON content may carry `channel_add_policy`. */
const AGENT_PROFILE_KIND = 10100

/** NIP-42 AUTH is a protocol message, never a stored event. */
const AUTH_KIND = 22242

/**
 * Buzz overlay kinds: thread summary, window bounds, thread window bounds. The
 * relay signs 39005 itself; clients may never submit any of the three.
 */
export const THREAD_SUMMARY_KIND = 39005
const WINDOW_BOUNDS_KIND = 39006
const THREAD_WINDOW_BOUNDS_KIND = 39007

/** Kinds only the relay's own key may publish (membership, notification and overlay state). */
const RELAY_SIGNED_ONLY_KINDS = new Set<number>([
  8000, 8001, 8002, 8003, 13534, 13535, 44100, 44101,
  THREAD_SUMMARY_KIND, WINDOW_BOUNDS_KIND, THREAD_WINDOW_BOUNDS_KIND,
])

/** Chat kinds that must name a group with an `h` tag. */
const H_TAG_REQUIRED_KINDS = new Set<number>([9, 40002, 40003])

const PROJECTION_KINDS = [
  GROUP_METADATA_KIND,
  GROUP_ADMINS_KIND,
  GROUP_MEMBERS_KIND,
  GROUP_ROLES_KIND,
] as const

/** Moderation kinds that change group state and are replayed on startup. */
const REPLAY_KINDS = [
  GROUP_CREATE_GROUP_KIND,
  GROUP_PUT_USER_KIND,
  GROUP_REMOVE_USER_KIND,
  GROUP_EDIT_METADATA_KIND,
  GROUP_UPDATE_PIN_LIST_KIND,
  GROUP_JOIN_REQUEST_KIND,
  GROUP_LEAVE_REQUEST_KIND,
] as const
const REGENERATE_KINDS = new Set<number>(REPLAY_KINDS)

/** Relay-signed membership notifications (Buzz): member added / removed. */
export const MEMBER_ADDED_KIND = 44100
export const MEMBER_REMOVED_KIND = 44101
/** Kinds whose readers must name themselves in `#p` (Buzz P_GATED_KINDS subset served here). */
const P_GATED_KINDS = new Set<number>([MEMBER_ADDED_KIND, MEMBER_REMOVED_KIND])

interface ReqFilter {
  readonly kinds?: readonly number[]
  readonly ids?: readonly string[]
  readonly [key: string]: unknown
}

/**
 * Buzz rule: a filter that can match a p-gated kind (explicit kind, or no
 * `kinds` at all) must carry a non-empty `#p` whose every value is the
 * authenticated pubkey. A non-empty `ids` list exempts the filter. Returns a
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
    if (Array.isArray(filter.ids) && filter.ids.length > 0) continue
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
  /** NIP-29 module that replaces the default advertisement-only module. */
  readonly module: NipModule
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

type Reject = { readonly reject: string }

const buzzRules = (
  engine: GroupPolicyEngine,
  event: NostrEvent,
  channelAddPolicy: (pubkey: string) => string | undefined
): Reject | undefined => {
  const groupId = getHTag(event)
  if (groupId === undefined) return { reject: "invalid: moderation event requires h tag" }
  const group = engine.getGroup(groupId)
  if (!group || group.deleted) return { reject: "invalid: channel not found" }
  const actor = event.pubkey
  const actorRole = memberRole(group.members.get(actor)?.roles)
  const owners = [...group.members.values()].filter((m) => m.roles.includes("owner"))
  const lastOwner = (pubkey: string): boolean =>
    owners.length === 1 && owners[0]?.pubkey === pubkey

  const selfDeparture = (): Reject | undefined => {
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
        if (actorRole !== "owner") return { reject: "restricted: only an owner can remove an owner" }
        if (lastOwner(target)) return { reject: "invalid: cannot remove the last owner" }
      }
    }
    return undefined
  }

  // kind:9000 put-user
  const asked = requestedRole(event)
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
    const current = memberRole(group.members.get(target)?.roles)
    const next: Role = asked ?? current ?? "member"
    const changesElevated = isElevated(next) || (isElevated(current) && next !== current)
    if (changesElevated) {
      if (target === actor && actorRole === next) continue // idempotent self re-add
      if (!isElevated(actorRole)) {
        return { reject: "restricted: not authorized; elevated roles require owner or admin" }
      }
      if ((next === "owner" || current === "owner") && actorRole !== "owner") {
        return { reject: "restricted: not authorized; only an owner can change an owner" }
      }
      if (current === "owner" && next !== "owner" && lastOwner(target)) {
        return { reject: "invalid: cannot remove the last owner" }
      }
      continue
    }
    if (target === actor) {
      if (group.isPrivate && actorRole === undefined) {
        return { reject: "restricted: not a channel member; private channel requires an invite" }
      }
      continue
    }
    if (group.isPrivate && actorRole === undefined) {
      return { reject: "restricted: not authorized; not a channel member" }
    }
  }
  return undefined
}

/** Apply a stored Buzz-shaped group event to the engine. Returns an error message on failure. */
const applyBuzzEvent = (engine: GroupPolicyEngine, event: NostrEvent): string | undefined => {
  const groupId = getHTag(event)
  if (groupId === undefined) return "missing h tag"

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

/**
 * Build the host. Synchronous: the Durable Object SQLite store is synchronous,
 * so replay finishes before the constructor returns.
 */
export const createDoNip29Host = (
  sql: SqlStorage,
  eventStore: EventStore,
  configuredKey?: string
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
        kind === GROUP_MEMBERS_KIND ? withBuzzMemberTags(bundle.engine, groupId, base) : base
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

  const lookupEvent = (id: string): GuardEvent | undefined => {
    if (!/^[0-9a-f]{64}$/i.test(id)) return undefined
    const [found] = run(eventStore.queryEvents([{ ids: [id.toLowerCase()], limit: 1 } as never]))
    return found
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

  // Rebuild group state from durable history, oldest first. A stored event the
  // engine no longer accepts is skipped; it cannot be un-stored, and failing
  // here would leave the whole relay down.
  const history = run(eventStore.queryEvents([{ kinds: [...REPLAY_KINDS] } as never]))
  const ordered = [...history].sort(
    (a, b) => a.created_at - b.created_at || a.id.localeCompare(b.id)
  )
  const replayed = new Set<string>()
  for (const event of ordered) {
    if (applyBuzzEvent(bundle.engine, event) !== undefined) continue
    trackArchive(event)
    const groupId = getHTag(event)
    if (groupId !== undefined) replayed.add(groupId)
  }
  for (const groupId of replayed) persistGroupProjections(groupId)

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
          if (checkDeletion(guardEnv, event) === undefined) add(getHTag(target), target.tags)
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

  const preStoreHook: PreStoreHook = (event) =>
    Effect.sync(() => {
      if (BUZZ_KINDS.has(event.kind)) {
        const denied = buzzRules(bundle.engine, event, channelAddPolicy)
        return denied
          ? { action: "reject" as const, reason: denied.reject }
          : { action: "store" as const, event }
      }
      // kind:9005 is authorized by `checkDeletion` in the group policy, not by the engine.
      if (event.kind === GROUP_DELETE_EVENT_KIND || ownerActs(event)) return { action: "store" as const, event }
      const decision = bundle.engine.admitEvent(event)
      return decision.admit
        ? { action: "store" as const, event }
        : { action: "reject" as const, reason: decision.reason }
    })

  // The engine's own policy also runs on every EVENT. Kinds 9000, 9001 and 9022
  // are authorized by `buzzRules` in the pre-store hook, so the engine check
  // must not run for them.
  const groupPolicy: Policy<never> = (ctx) => {
    if (BUZZ_KINDS.has(ctx.event.kind)) return Effect.succeed(Accept)
    if (ctx.event.kind === AUTH_KIND) {
      return Effect.succeed(Reject("invalid: AUTH events must use the AUTH message, not EVENT"))
    }
    if (RELAY_SIGNED_ONLY_KINDS.has(ctx.event.kind) && ctx.event.pubkey !== relayPubkey) {
      return Effect.succeed(Reject("restricted: relay-only kind"))
    }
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
        const targetId = event.tags.find((t) => t[0] === "e" && t[1])?.[1]
        if (targetId === undefined) return Effect.void
        return eventStore.deleteEvent(targetId as never).pipe(Effect.asVoid)
      }
      const groupId = getHTag(event)
      if (groupId === undefined || !REGENERATE_KINDS.has(event.kind)) return Effect.void
      const before = new Set(bundle.engine.getGroup(groupId)?.members.keys() ?? [])
      const failure = applyBuzzEvent(bundle.engine, event)
      if (failure === undefined) {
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
    module,
    threadRootsTouched,
    emitThreadSummaries,
    runWorkflows,
    threadSummariesForFilter,
    buildThreadSummary,
    drainNotifications: () => pending.splice(0, pending.length),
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
