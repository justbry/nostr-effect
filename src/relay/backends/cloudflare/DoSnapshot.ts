/**
 * What a tenant's Durable Object holds, as numbers and files the move can compare.
 *
 * Shared by the import door (`status`, `close`) and the nightly backup, so a
 * backup's manifest and a restored tenant's status are computed by the same
 * code and equal when the data is. The manifest shape is buzz-school's
 * `packages/scripts/relay-move/manifest.ts` (version 1); the digest is that
 * file's `idDigest`: sha256 of the event ids sorted ascending, joined by "\n",
 * no trailing newline.
 */
import { sha256 } from "@noble/hashes/sha256"
import { bytesToHex } from "@noble/hashes/utils"
import { GROUP_MEMBERS_KIND, GROUP_METADATA_KIND } from "../../../core/Nip29GroupPolicy.js"
import type { SqlStorage } from "./DoSqliteStore.js"

/** Largest event row a Durable Object can hold (buzz-school `MAX_ROW_BYTES`). */
export const MAX_ROW_BYTES = 1_900_000
/** Most events in one chunk (buzz-school `MAX_CHUNK_EVENTS`; the door's line limit). */
export const MAX_CHUNK_EVENTS = 2000
/** Largest chunk, in bytes (buzz-school `MAX_CHUNK_BYTES`; the door's body limit). */
export const MAX_CHUNK_BYTES = 4 * 1024 * 1024
/** Event ids read per query while digesting. */
const ID_PAGE = 5000

const encoder = new TextEncoder()

export const sha256Hex = (data: string | Uint8Array): string =>
  bytesToHex(sha256(typeof data === "string" ? encoder.encode(data) : data))

/** An event as the move's files carry it: exactly these seven fields. */
export interface WireEvent {
  id: string
  pubkey: string
  created_at: number
  kind: number
  tags: string[][]
  content: string
  sig: string
}

export interface Member {
  pubkey: string
  role: "owner" | "admin" | "member"
  added_at: number
}

export interface Ban {
  pubkey: string
  expires_at: number | null
  reason: string | null
  actor: string
  updated_at: number
}

export interface ChunkInfo {
  file: string
  events: number
  bytes: number
  sha256: string
}

/**
 * buzz-school's `ChannelState`. `channels` and `members` are the numbers the door's
 * `status` reports as `channels` and `channelMembers`, so a manifest and a restored
 * tenant compare. `attributes` is a digest of each channel's projected tags: it is
 * computed the same way on every DO tenant, and is not comparable with the one
 * buzz-school computes from Postgres columns.
 */
export interface ChannelState {
  channels: number
  archived: number
  members: number
  hidden: number
  perChannel: Record<string, number>
  attributes: string
}

/** buzz-school's manifest, version 1 (`relay-move/manifest.ts`). */
export interface Manifest {
  version: 1
  tenant: string
  community: string
  exportedAt: number
  events: number
  byKind: Record<string, number>
  bytes: number
  maxRowBytes: number
  digest: string
  invalid: number
  chunks: ChunkInfo[]
  members: { count: number; sha256: string }
  bans: { count: number; sha256: string }
  spot: string[]
  channelState: ChannelState
  duplicateReplaceables: number
  notExported: Record<string, number>
}

/** The line one event takes in a chunk (buzz-school `lineOf`: fixed field order). */
export const lineOf = (e: WireEvent): string =>
  JSON.stringify({
    id: e.id,
    pubkey: e.pubkey,
    created_at: e.created_at,
    kind: e.kind,
    tags: e.tags,
    content: e.content,
    sig: e.sig,
  })

/** The numbers the door's `status` answers with. */
export interface TenantCounts {
  events: number
  digest: string
  members: number
  bans: number
  /** Rows of `git_repo_names`: what buzz-school compares with the manifest's `notExported.git_repo_names`. */
  gitBindings: number
  /** Rows of `git_repos`, one per bound `(owner, repo)`. Additive: the move does not read it. */
  gitRepos: number
  channels: number
  channelMembers: number
}

const count = (sql: SqlStorage, query: string, ...params: unknown[]): number =>
  Number(sql.exec<{ n: number }>(query, ...params).toArray()[0]?.n ?? 0)

/**
 * Event count and id digest in one pass over `SELECT id FROM events ORDER BY id`,
 * hashed incrementally so a large tenant never holds its ids in memory.
 * SQLite's BINARY order on lowercase hex is the order `Array.sort` gives.
 */
export const eventDigest = (sql: SqlStorage): { events: number; digest: string } => {
  const hash = sha256.create()
  let events = 0
  let after = ""
  for (;;) {
    const rows = sql.exec<{ id: string }>("SELECT id FROM events WHERE id > ? ORDER BY id LIMIT ?", after, ID_PAGE).toArray()
    if (rows.length === 0) break
    for (const row of rows) {
      hash.update(events === 0 ? row.id : `\n${row.id}`)
      events += 1
    }
    after = (rows[rows.length - 1] as { id: string }).id
  }
  return { events, digest: bytesToHex(hash.digest()) }
}

/** Rows of `relay_members` other than the owner row, which is never moved. */
export const memberCount = (sql: SqlStorage): number =>
  count(sql, "SELECT COUNT(*) AS n FROM relay_members WHERE role <> 'owner'")

/** Active-flag bans, whatever their expiry (the export's `banned` rows). */
export const banCount = (sql: SqlStorage): number => count(sql, "SELECT COUNT(*) AS n FROM community_bans WHERE banned = 1")

export const listMembers = (sql: SqlStorage): Member[] =>
  sql
    .exec<{ pubkey: string; role: string; added_at: number }>(
      "SELECT pubkey, role, added_at FROM relay_members WHERE role <> 'owner' ORDER BY pubkey ASC"
    )
    .toArray()
    .map((r) => ({ pubkey: r.pubkey, role: r.role as Member["role"], added_at: Number(r.added_at) }))

export const listBans = (sql: SqlStorage): Ban[] =>
  sql
    .exec<{ pubkey: string; expires_at: number | null; reason: string | null; actor: string; updated_at: number }>(
      "SELECT pubkey, expires_at, reason, actor, updated_at FROM community_bans WHERE banned = 1 ORDER BY pubkey ASC"
    )
    .toArray()
    .map((r) => ({
      pubkey: r.pubkey,
      expires_at: r.expires_at === null || r.expires_at === undefined ? null : Number(r.expires_at),
      reason: r.reason ?? null,
      actor: r.actor,
      updated_at: Number(r.updated_at),
    }))

/**
 * Channels and their members as the relay's own NIP-29 projection says: one
 * relay-signed kind 39000 per channel, and the `p` tags of the relay-signed kind
 * 39002 of each. Read from the stored events, so a status answers the same
 * before and after the object restarts.
 */
export const channelCounts = (sql: SqlStorage, relayPubkey: string): { channels: number; channelMembers: number } => {
  const channels = count(sql, "SELECT COUNT(*) AS n FROM events WHERE kind = ? AND pubkey = ?", GROUP_METADATA_KIND, relayPubkey)
  let channelMembers = 0
  let after = ""
  for (;;) {
    const rows = sql
      .exec<{ id: string; tags: string }>(
        "SELECT id, tags FROM events WHERE kind = ? AND pubkey = ? AND id > ? ORDER BY id LIMIT 500",
        GROUP_MEMBERS_KIND,
        relayPubkey,
        after
      )
      .toArray()
    if (rows.length === 0) break
    for (const row of rows) {
      const tags = JSON.parse(row.tags) as string[][]
      channelMembers += tags.filter((t) => t[0] === "p").length
    }
    after = (rows[rows.length - 1] as { id: string }).id
  }
  return { channels, channelMembers }
}

/**
 * The manifest's `channelState`, from the relay's own stored projection and
 * metadata events: relay-signed 39000 (one per channel, `d` = channel id) and
 * 39002 (its members as `p` tags), and the newest kind 9002 per channel for the
 * archived flag. `hidden` is the DM-hidden rows.
 */
export const channelState = (sql: SqlStorage, relayPubkey: string): ChannelState => {
  const attrs: Array<[string, string]> = []
  let after = ""
  for (;;) {
    const rows = sql
      .exec<{ id: string; d_tag: string | null; tags: string }>(
        "SELECT id, d_tag, tags FROM events WHERE kind = ? AND pubkey = ? AND id > ? ORDER BY id LIMIT 500",
        GROUP_METADATA_KIND,
        relayPubkey,
        after
      )
      .toArray()
    if (rows.length === 0) break
    for (const row of rows) {
      const tags = JSON.parse(row.tags) as string[][]
      const d = row.d_tag ?? tags.find((t) => t[0] === "d")?.[1] ?? ""
      attrs.push([d, JSON.stringify(tags.filter((t) => t[0] !== "d").map((t) => JSON.stringify(t)).sort())])
    }
    after = (rows[rows.length - 1] as { id: string }).id
  }
  attrs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))

  const perChannel: Record<string, number> = {}
  after = ""
  for (;;) {
    const rows = sql
      .exec<{ id: string; d_tag: string | null; tags: string }>(
        "SELECT id, d_tag, tags FROM events WHERE kind = ? AND pubkey = ? AND id > ? ORDER BY id LIMIT 500",
        GROUP_MEMBERS_KIND,
        relayPubkey,
        after
      )
      .toArray()
    if (rows.length === 0) break
    for (const row of rows) {
      const tags = JSON.parse(row.tags) as string[][]
      const d = row.d_tag ?? tags.find((t) => t[0] === "d")?.[1] ?? ""
      perChannel[d] = tags.filter((t) => t[0] === "p").length
    }
    after = (rows[rows.length - 1] as { id: string }).id
  }
  const sortedPerChannel = Object.fromEntries(Object.entries(perChannel).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))

  // Archived: the last kind 9002 that names the flag, per channel.
  const flags = new Map<string, boolean>()
  let afterRow = { createdAt: -1, id: "" }
  for (;;) {
    const rows = sql
      .exec<{ id: string; created_at: number; tags: string }>(
        "SELECT id, created_at, tags FROM events WHERE kind = 9002 AND (created_at > ? OR (created_at = ? AND id > ?)) ORDER BY created_at, id LIMIT 500",
        afterRow.createdAt,
        afterRow.createdAt,
        afterRow.id
      )
      .toArray()
    if (rows.length === 0) break
    for (const row of rows) {
      const tags = JSON.parse(row.tags) as string[][]
      const h = tags.find((t) => t[0] === "h")?.[1]
      const flag = tags.find((t) => t[0] === "archived")?.[1]
      if (h !== undefined && (flag === "true" || flag === "false")) flags.set(h, flag === "true")
    }
    const last = rows[rows.length - 1] as { id: string; created_at: number }
    afterRow = { createdAt: Number(last.created_at), id: last.id }
  }
  const live = new Set(attrs.map(([d]) => d))
  const counts = channelCounts(sql, relayPubkey)
  return {
    channels: counts.channels,
    archived: [...flags].filter(([h, archived]) => archived && live.has(h)).length,
    members: counts.channelMembers,
    hidden: count(sql, "SELECT COUNT(*) AS n FROM dm_hidden"),
    perChannel: sortedPerChannel,
    attributes: sha256Hex(JSON.stringify(attrs)),
  }
}

/**
 * buzz-school's `duplicateReplaceables` over the ids a backup exported (the rows
 * of `backup_ids` still in `events`): replaceable keys held by more than one
 * event. The relay's own writes keep one; a raw import can leave more.
 */
export const duplicateReplaceableCount = (sql: SqlStorage): number =>
  count(
    sql,
    `SELECT COUNT(*) AS n FROM (
       SELECT 1 FROM events e JOIN backup_ids b ON b.id = e.id
       WHERE e.kind = 0 OR e.kind = 3 OR (e.kind >= 10000 AND e.kind < 20000)
       GROUP BY e.pubkey, e.kind HAVING COUNT(*) > 1
     )`
  ) +
  count(
    sql,
    `SELECT COUNT(*) AS n FROM (
       SELECT 1 FROM events e JOIN backup_ids b ON b.id = e.id
       WHERE e.kind >= 30000 AND e.kind < 40000
       GROUP BY e.pubkey, e.kind, COALESCE(e.d_tag, '') HAVING COUNT(*) > 1
     )`
  )

/** Stored events per kind, for the door's status and the manifest's `byKind`. */
export const kindCounts = (sql: SqlStorage): Record<string, number> =>
  Object.fromEntries(
    sql
      .exec<{ kind: number; n: number }>("SELECT kind, COUNT(*) AS n FROM events GROUP BY kind ORDER BY kind")
      .toArray()
      .map((r) => [String(r.kind), Number(r.n)])
  )

/** Every number `status` reports besides phase and tenant. */
export const tenantCounts = (sql: SqlStorage, relayPubkey: string): TenantCounts => ({
  ...eventDigest(sql),
  members: memberCount(sql),
  bans: banCount(sql),
  gitBindings: count(sql, "SELECT COUNT(*) AS n FROM git_repo_names"),
  gitRepos: count(sql, "SELECT COUNT(*) AS n FROM git_repos"),
  ...channelCounts(sql, relayPubkey),
})

/** The tables a move does not carry, with their row counts, for the manifest's `notExported`. */
export const notExportedCounts = (sql: SqlStorage): Record<string, number> => ({
  relay_members_owner_rows: count(sql, "SELECT COUNT(*) AS n FROM relay_members WHERE role = 'owner'"),
  relay_invites: count(sql, "SELECT COUNT(*) AS n FROM relay_invites"),
  moderation_actions: count(sql, "SELECT COUNT(*) AS n FROM moderation_actions"),
  agent_owners: count(sql, "SELECT COUNT(*) AS n FROM agent_owners"),
  dm_hidden: count(sql, "SELECT COUNT(*) AS n FROM dm_hidden"),
  git_repos: count(sql, "SELECT COUNT(*) AS n FROM git_repos"),
  git_repo_names: count(sql, "SELECT COUNT(*) AS n FROM git_repo_names"),
  git_published: count(sql, "SELECT COUNT(*) AS n FROM git_published"),
  git_ref_log: count(sql, "SELECT COUNT(*) AS n FROM git_ref_log"),
})

/** buzz-school `spotIds`: the first and last id and evenly spaced ones between, up to `n`. */
export const spotIndexes = (total: number, n = 24): number[] => {
  if (total <= n) return Array.from({ length: total }, (_, i) => i)
  const picked = new Set<number>([0, total - 1])
  for (let i = 1; picked.size < n; i += 1) picked.add(Math.floor((i * (total - 1)) / (n - 1)))
  return [...picked].sort((a, b) => a - b)
}
