/**
 * Buzz direct messages for the Durable Object relay: the participant-derived
 * DM id of kind:41010, the kind:41012 hide command, and the NIP-DV per-viewer
 * kind:30622 visibility snapshot. Mirrors `buzz-relay` `command_executor.rs`
 * (`handle_dm_open`, `handle_dm_hide`) and `docs/nips/NIP-DV.md`.
 *
 * Pure rules live here; the host (`DoNip29Host`) wires them to storage.
 */
import { bytesToHex } from "@noble/hashes/utils"
import { sha256 } from "@noble/hashes/sha256"
import type { SqlStorage } from "./DoSqliteStore.js"

export const DM_HIDE_KIND = 41012
/** Relay-signed, per-viewer snapshot of the hidden DM set (NIP-DV). */
export const DM_VISIBILITY_KIND = 30622

/** Buzz allows a DM of at most 9 people: the opener plus 8 others. */
const MAX_OTHER_PARTICIPANTS = 8
const HEX_CHARS = /^[0-9a-fA-F]*$/
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

interface TagEvent {
  readonly pubkey: string
  readonly tags: readonly (readonly string[])[]
}

const tagValues = (event: TagEvent, name: string): string[] =>
  event.tags.filter((t) => t[0] === name && t[1] !== undefined).map((t) => t[1] as string)

/**
 * The DM's id. Buzz derives it from the participant set, so the same people
 * always open the same DM whoever opens it: a UUID built from the SHA-256 of
 * the sorted, de-duplicated participant pubkeys.
 */
export const deriveDmChannelId = (participants: readonly string[]): string => {
  const sorted = [...new Set(participants.map((p) => p.toLowerCase()))].sort()
  const hash = sha256(new TextEncoder().encode(sorted.join(",")))
  hash[6] = ((hash[6] ?? 0) & 0x0f) | 0x50
  hash[8] = ((hash[8] ?? 0) & 0x3f) | 0x80
  const hex = bytesToHex(hash.slice(0, 16))
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`
}

/** The opener plus every `p` tag, lowercase and de-duplicated. */
export const dmParticipants = (event: TagEvent): string[] => [
  ...new Set([event.pubkey, ...tagValues(event, "p")].map((p) => p.toLowerCase())),
]

/**
 * The DM a 41010 opens. A `d` tag names the DM outright (this relay's earlier
 * form, kept for its callers); Buzz ignores `d` and derives the id.
 */
export const dmChannelIdOf = (event: TagEvent): string =>
  tagValues(event, "d")[0] ?? deriveDmChannelId(dmParticipants(event))

/** True when the 41010 names its DM with a `d` tag instead of deriving the id. */
export const namesDmWithDTag = (event: TagEvent): boolean => tagValues(event, "d").length > 0

/** Buzz's 41010 participant checks, in its order and wording. Undefined when valid. */
export const dmOpenInvalid = (event: TagEvent): string | undefined => {
  const others = tagValues(event, "p")
  if (others.length === 0) return "invalid: pubkeys must contain at least 1 other participant"
  if (others.length > MAX_OTHER_PARTICIPANTS) {
    return "invalid: pubkeys may contain at most 8 other participants (9 total)"
  }
  for (const pubkey of others) {
    if (!HEX_CHARS.test(pubkey) || pubkey.length % 2 !== 0) return `invalid: bad pubkey hex: ${pubkey}`
    if (pubkey.length !== 64) return `invalid: pubkey must be 32 bytes: ${pubkey}`
  }
  return undefined
}

/** The OK message Buzz answers a 41010 with: the DM id and whether this call created it. */
export const dmOpenResponse = (channelId: string, created: boolean): string =>
  `response:${JSON.stringify({ channel_id: channelId, created })}`

/** The OK message Buzz answers an accepted 41012 with. */
export const DM_HIDE_RESPONSE = "{}"

/** What the host knows about the channel a 41012 names. */
export interface DmHideTarget {
  readonly isMember: boolean
  readonly isDm: boolean
}

/**
 * Buzz's 41012 checks: an `h` tag naming a UUID, the sender a member, and the
 * channel a DM. Undefined when the hide is allowed.
 */
export const dmHideInvalid = (
  event: TagEvent,
  lookup: (channelId: string) => DmHideTarget | undefined
): string | undefined => {
  const channelId = tagValues(event, "h")[0]
  if (channelId === undefined) return "invalid: missing h tag (channel_id)"
  if (!UUID.test(channelId)) return "invalid: bad channel_id format"
  const target = lookup(channelId)
  if (target === undefined || !target.isMember) return "forbidden: not a member of this DM"
  if (!target.isDm) return "invalid: channel is not a DM"
  return undefined
}

/** Unsigned NIP-DV snapshot: `d` and `p` are the viewer, one `h` per hidden DM. */
export const visibilitySnapshotTemplate = (
  viewer: string,
  hidden: readonly string[],
  createdAt: number
): { readonly kind: number; readonly created_at: number; readonly tags: string[][]; readonly content: string } => ({
  kind: DM_VISIBILITY_KIND,
  created_at: createdAt,
  tags: [["d", viewer], ["p", viewer], ...[...hidden].sort().map((id) => ["h", id])],
  content: "",
})

/**
 * Second-resolution `created_at` ties resolve arbitrarily between replaceable
 * events, so a snapshot always advances past the one it replaces.
 */
export const nextSnapshotTime = (now: number, prior: number | undefined): number =>
  Math.max(now, (prior ?? 0) + 1)

/**
 * A snapshot is the owner's alone (`p` is the viewer): any other reader, and
 * an unauthenticated one, never sees it, whatever the filter.
 */
export const snapshotReadableBy = (event: TagEvent & { readonly kind: number }, viewer: string | undefined): boolean =>
  event.kind !== DM_VISIBILITY_KIND || (viewer !== undefined && tagValues(event, "p")[0] === viewer)

/** Durable per-viewer hidden-DM set (Buzz's `channel_members.hidden_at`). */
export interface DmHiddenStore {
  readonly hide: (channelId: string, viewer: string) => void
  /** Clears the hide; true when the DM was hidden. */
  readonly unhide: (channelId: string, viewer: string) => boolean
  readonly hiddenFor: (viewer: string) => string[]
}

export const makeDmHiddenStore = (sql: SqlStorage): DmHiddenStore => {
  sql.exec(
    "CREATE TABLE IF NOT EXISTS dm_hidden (viewer TEXT NOT NULL, channel TEXT NOT NULL, PRIMARY KEY (viewer, channel))"
  )
  return {
    hide: (channelId, viewer) => {
      sql.exec("INSERT OR IGNORE INTO dm_hidden (viewer, channel) VALUES (?, ?)", viewer, channelId)
    },
    unhide: (channelId, viewer) => {
      const was = sql
        .exec<{ channel: string }>("SELECT channel FROM dm_hidden WHERE viewer = ? AND channel = ?", viewer, channelId)
        .toArray()
      if (was.length === 0) return false
      sql.exec("DELETE FROM dm_hidden WHERE viewer = ? AND channel = ?", viewer, channelId)
      return true
    },
    hiddenFor: (viewer) =>
      sql
        .exec<{ channel: string }>("SELECT channel FROM dm_hidden WHERE viewer = ?", viewer)
        .toArray()
        .map((r) => r.channel),
  }
}
