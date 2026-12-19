/**
 * Shared-gated kinds (NIP-AP): persona definitions (30175) and team-catalog
 * projections (30178).
 *
 * Both are author-only unless the event carries exactly `["shared","true"]`,
 * in which case the whole community may read it (the opt-in agent catalog).
 * This file holds the three rules the relay enforces for them, mirroring
 * `buzz-core::kind` and `buzz-relay::handlers::ingest`:
 *
 *  1. ingest envelope: shape of the `shared` tag and the single bounded `d` tag
 *  2. read gate: a foreign reader never sees an unshared event
 *  3. visibility before LIMIT: unshared rows must not fill a foreign reader's
 *     page and starve the shared ones behind them
 */
import type { NostrEvent, RelayMessage } from "../../../core/Schema.js"
import type { EventStore } from "../../storage/EventStore.js"
import { Effect } from "effect"

export const KIND_PERSONA = 30175
export const KIND_TEAM_CATALOG = 30178

const SHARED_GATED_KINDS: ReadonlySet<number> = new Set([KIND_PERSONA, KIND_TEAM_CATALOG])

/** Longest `d` tag value, in characters. */
const MAX_D_TAG_CHARS = 64

/** Store cap per filter (DoSqliteStore clamps `limit` to 1000) and its default. */
const STORE_MAX_LIMIT = 1000
const STORE_DEFAULT_LIMIT = 100

export const isSharedGatedKind = (kind: number): boolean => SHARED_GATED_KINDS.has(kind)

/** True when the event carries exactly one `["shared","true"]` tag and no other `shared` tag. */
export const eventIsShared = (event: Pick<NostrEvent, "tags">): boolean => {
  let count = 0
  for (const tag of event.tags) {
    if (tag[0] !== "shared") continue
    if (tag.length !== 2 || tag[1] !== "true") return false
    count++
  }
  return count === 1
}

/** True when `viewer` must not see `event`: a shared-gated, unshared event of another author. */
export const isUnsharedForeign = (
  event: Pick<NostrEvent, "kind" | "pubkey" | "tags">,
  viewer: string | undefined
): boolean =>
  isSharedGatedKind(event.kind) && event.pubkey !== viewer && !eventIsShared(event)

const validateSharedTag = (event: NostrEvent, label: string): string | undefined => {
  let count = 0
  for (const tag of event.tags) {
    if (tag[0] !== "shared") continue
    if (tag.length !== 2 || tag[1] !== "true") {
      return `invalid: ${label} \`shared\` tag must be exactly ["shared","true"] (got ${JSON.stringify(tag)})`
    }
    count++
  }
  return count > 1 ? `invalid: ${label} must have at most one \`shared\` tag (got ${count})` : undefined
}

/**
 * Exactly one `d` tag, counted by name so a valueless `["d"]` still counts,
 * non-empty, at most 64 characters, no control characters or whitespace.
 * Returns the value, or the refusal.
 */
const singleBoundedDTag = (
  event: NostrEvent,
  label: string
): { readonly d: string } | { readonly reject: string } => {
  const dTags = event.tags.filter((t) => t[0] === "d")
  if (dTags.length !== 1) {
    return { reject: `invalid: ${label} must have exactly one \`d\` tag (got ${dTags.length})` }
  }
  const d = dTags[0]![1] ?? ""
  if (d === "") return { reject: `invalid: ${label} \`d\` tag must not be empty` }
  const chars = [...d].length
  if (chars > MAX_D_TAG_CHARS) {
    return { reject: `invalid: ${label} \`d\` tag too long (${chars} chars, max ${MAX_D_TAG_CHARS})` }
  }
  if (/[\p{Cc}\s]/u.test(d)) {
    return { reject: `invalid: ${label} \`d\` tag must not contain control characters or whitespace` }
  }
  return { d }
}

/**
 * Ingest envelope check for kinds 30175 and 30178; undefined means accepted or
 * not a shared-gated kind. A persona's `d` tag must also be a slug
 * (`^[a-z0-9][a-z0-9_-]{0,63}$`); a team-catalog `d` is the team's stable id
 * (a UUID or `builtin-team:welcome`), so only the shared bounds apply.
 */
export const validateSharedGatedEnvelope = (event: NostrEvent): string | undefined => {
  if (!isSharedGatedKind(event.kind)) return undefined
  const persona = event.kind === KIND_PERSONA
  const label = persona ? "persona event" : "team-catalog event"
  const shared = validateSharedTag(event, label)
  if (shared !== undefined) return shared
  const d = singleBoundedDTag(event, label)
  if ("reject" in d) return d.reject
  if (!persona) return undefined
  if (!/^[a-z0-9]/.test(d.d)) {
    return `invalid: ${label} \`d\` tag must start with a lowercase letter or digit`
  }
  if (!/^.[a-z0-9_-]*$/su.test(d.d)) {
    return `invalid: ${label} \`d\` tag must match [a-z0-9_-] after the first character`
  }
  return undefined
}

/**
 * Put the viewer's visible shared-gated events ahead of the REQ's EOSE.
 *
 * The core applies a filter's LIMIT before the read gate hides unshared events
 * of other authors, so a foreign reader's page can fill with hidden rows and
 * lose the shared ones behind them. For every filter that names a shared-gated
 * kind, the readable events are queried again with the unshared rows excluded
 * before the limit, and any the core did not return are added. Filters without
 * explicit `kinds` are left to the read gate alone.
 */
export const withSharedOverlay = (
  raw: string,
  responses: readonly RelayMessage[],
  viewer: string | undefined,
  store: EventStore
): readonly RelayMessage[] => {
  let frame: unknown
  try {
    frame = JSON.parse(raw)
  } catch {
    return responses
  }
  if (!Array.isArray(frame) || frame[0] !== "REQ" || typeof frame[1] !== "string") return responses
  const subId = frame[1]
  const eose = responses.findIndex((r) => r[0] === "EOSE" && r[1] === subId)
  if (eose < 0) return responses
  const have = new Set(
    responses.filter((r) => r[0] === "EVENT" && r[1] === subId).map((r) => (r[2] as unknown as NostrEvent).id)
  )
  const overlay: RelayMessage[] = []
  try {
    for (const filter of frame.slice(2) as Record<string, unknown>[]) {
      if (typeof filter !== "object" || filter === null || !Array.isArray(filter.kinds)) continue
      const gated = (filter.kinds as unknown[]).filter(
        (k): k is number => typeof k === "number" && isSharedGatedKind(k)
      )
      if (gated.length === 0) continue
      const limit = typeof filter.limit === "number" ? Math.max(1, filter.limit) : STORE_DEFAULT_LIMIT
      const readable = Effect.runSync(
        store.queryEvents([{ ...filter, kinds: gated, limit: STORE_MAX_LIMIT } as never])
      ).filter((e) => !isUnsharedForeign(e, viewer))
      for (const event of readable.slice(0, limit)) {
        if (have.has(event.id)) continue
        have.add(event.id)
        overlay.push(["EVENT", subId, event] as unknown as RelayMessage)
      }
    }
  } catch (error) {
    // The core's own rows stay, and the read gate still hides what is unshared.
    console.error("shared overlay failed", String(error))
    return responses
  }
  return overlay.length === 0 ? responses : [...responses.slice(0, eose), ...overlay, ...responses.slice(eose)]
}
