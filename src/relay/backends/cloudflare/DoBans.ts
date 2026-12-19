/**
 * Community ban store for the Cloudflare DO relay. Always on; with no bans
 * stored it changes nothing.
 *
 * Follows Buzz's community moderation (`handlers/moderation_commands.rs`,
 * `moderation_authz.rs`, `store/moderation.rs`): kind 9040 bans a `p` target
 * (optional `expiration` unix seconds, absent means permanent; optional
 * `reason`), kind 9041 lifts the ban. The signer must be the community owner
 * (RELAY_OWNER_PUBKEY) or an admin from `relay_members`; an admin cannot ban the
 * owner or a fellow admin. A banned signer cannot issue commands, not even an
 * unban. Commands older or newer than 120 s are refused (they are replayable).
 * `community_bans` keeps the row after an unban (banned = 0), as Buzz does, and
 * `moderation_actions` is the audit trail.
 */
import type { SqlStorage } from "./DoSqliteStore.js"
import { isHexPubkey, type MemberRole } from "./DoMembership.js"

export const KIND_BAN = 9040
export const KIND_UNBAN = 9041

/** What a banned key is told: WebSocket OK/CLOSED text, the HTTP `error`, a close reason. */
export const BAN_MESSAGE = "blocked: you are banned from this community"

/** Largest distance, in seconds, between a command's `created_at` and now. */
export const MAX_COMMAND_SKEW_SECONDS = 120

export interface BanRecord {
  readonly pubkey: string
  /** Active now: banned and not expired. */
  readonly banned: boolean
  /** Unix seconds; null means permanent. */
  readonly expiresAt: number | null
  readonly reason: string | null
  readonly actor: string
  readonly updatedAt: number
}

export interface Bans {
  /** Whether this key's own row is an active ban. Owner cascade is the caller's. */
  isBanned(pubkey: string, nowSec?: number): boolean
  get(pubkey: string, nowSec?: number): BanRecord | undefined
  /** Active bans, newest first. */
  list(nowSec?: number): readonly BanRecord[]
  ban(pubkey: string, actor: string, reason: string | undefined, expiresAt: number | undefined, nowSec?: number): void
  /** Lifts an active ban; false when there was none. */
  unban(pubkey: string, actor: string, nowSec?: number): boolean
}

export const initBansSchema = (sql: SqlStorage): void => {
  sql.exec(
    "CREATE TABLE IF NOT EXISTS community_bans (pubkey TEXT PRIMARY KEY, banned INTEGER NOT NULL, expires_at INTEGER, reason TEXT, actor TEXT NOT NULL, updated_at INTEGER NOT NULL)"
  )
  sql.exec(
    "CREATE TABLE IF NOT EXISTS moderation_actions (id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, reason TEXT, created_at INTEGER NOT NULL)"
  )
}

const unixNow = (): number => Math.floor(Date.now() / 1000)

interface BanRow {
  pubkey: string
  banned: number
  expires_at: number | null
  reason: string | null
  actor: string
  updated_at: number
}

const toRecord = (row: BanRow, nowSec: number): BanRecord => {
  const expiresAt = row.expires_at === null || row.expires_at === undefined ? null : Number(row.expires_at)
  return {
    pubkey: row.pubkey,
    banned: Number(row.banned) === 1 && (expiresAt === null || expiresAt > nowSec),
    expiresAt,
    reason: row.reason ?? null,
    actor: row.actor,
    updatedAt: Number(row.updated_at),
  }
}

export const createBans = (sql: SqlStorage): Bans => {
  initBansSchema(sql)
  const get = (pubkey: string, nowSec = unixNow()): BanRecord | undefined => {
    const row = sql
      .exec<BanRow>(
        "SELECT pubkey, banned, expires_at, reason, actor, updated_at FROM community_bans WHERE pubkey = ?",
        pubkey
      )
      .toArray()[0]
    return row === undefined ? undefined : toRecord(row, nowSec)
  }
  const audit = (actor: string, action: string, target: string, reason: string | undefined, nowSec: number): void => {
    sql.exec(
      "INSERT INTO moderation_actions (actor, action, target, reason, created_at) VALUES (?, ?, ?, ?, ?)",
      actor,
      action,
      target,
      reason ?? null,
      nowSec
    )
  }
  return {
    isBanned: (pubkey, nowSec = unixNow()) => get(pubkey, nowSec)?.banned === true,
    get,
    list: (nowSec = unixNow()) =>
      sql
        .exec<BanRow>(
          "SELECT pubkey, banned, expires_at, reason, actor, updated_at FROM community_bans ORDER BY updated_at DESC, pubkey ASC"
        )
        .toArray()
        .map((row) => toRecord(row, nowSec))
        .filter((r) => r.banned),
    ban: (pubkey, actor, reason, expiresAt, nowSec = unixNow()) => {
      sql.exec(
        `INSERT INTO community_bans (pubkey, banned, expires_at, reason, actor, updated_at) VALUES (?, 1, ?, ?, ?, ?)
         ON CONFLICT(pubkey) DO UPDATE SET banned = 1, expires_at = excluded.expires_at, reason = excluded.reason,
           actor = excluded.actor, updated_at = excluded.updated_at`,
        pubkey,
        expiresAt ?? null,
        reason ?? null,
        actor,
        nowSec
      )
      audit(actor, "ban", pubkey, reason, nowSec)
    },
    unban: (pubkey, actor, nowSec = unixNow()) => {
      if (get(pubkey, nowSec)?.banned !== true) return false
      sql.exec(
        "UPDATE community_bans SET banned = 0, expires_at = NULL, reason = NULL, actor = ?, updated_at = ? WHERE pubkey = ?",
        actor,
        nowSec,
        pubkey
      )
      audit(actor, "unban", pubkey, undefined, nowSec)
      return true
    },
  }
}

export type BanAction =
  | { readonly type: "ban"; readonly pubkey: string; readonly reason: string | undefined; readonly expiresAt: number | undefined }
  | { readonly type: "unban"; readonly pubkey: string }
  | { readonly type: "none" }

export type BanVerdict =
  | { readonly ok: true; readonly action: BanAction }
  | { readonly ok: false; readonly reason: string }

interface BanEventLike {
  readonly kind: number
  readonly pubkey: string
  readonly created_at: number
  readonly tags: ReadonlyArray<ReadonlyArray<string>>
}

const tagValue = (event: BanEventLike, name: string): string | undefined =>
  event.tags.find((t) => t[0] === name)?.[1]

const UNAUTHORIZED = "restricted: moderator access required"
const ADMIN_GUARD = "restricted: an admin cannot ban or time out a community owner or fellow admin"

export interface BanContext {
  /** Community role of a key: owner, admin or member. */
  readonly roleOf: (pubkey: string) => MemberRole | undefined
  /** Whether the signer is banned, by its own row or its attested owner's. */
  readonly signerBanned: boolean
  readonly nowSec: number
}

/**
 * Pure rule for a 9040/9041 event, in Buzz's order: a banned signer, then
 * freshness, then the `p` and `expiration` tags, then authority, then state.
 * Other kinds yield a no-op.
 *
 * Differences from Buzz: the relay owner cannot be banned (the owner is
 * configuration here, so a stored ban would lock the relay out of its own
 * unban), and a ban on a key that is not a relay member is allowed, as in Buzz.
 */
export const evaluateBanEvent = (
  event: BanEventLike,
  ctx: BanContext,
  isBannedNow: (pubkey: string) => boolean
): BanVerdict => {
  if (event.kind !== KIND_BAN && event.kind !== KIND_UNBAN) return { ok: true, action: { type: "none" } }
  if (ctx.signerBanned) return { ok: false, reason: BAN_MESSAGE }
  const skew = event.created_at - ctx.nowSec
  if (Math.abs(skew) > MAX_COMMAND_SKEW_SECONDS) {
    return {
      ok: false,
      reason: `invalid: event timestamp out of range: created_at=${event.created_at}, now=${ctx.nowSec}, delta=${skew}s (max ±${MAX_COMMAND_SKEW_SECONDS}s)`,
    }
  }
  const rawTarget = tagValue(event, "p")
  const target = rawTarget === undefined ? undefined : rawTarget.toLowerCase()
  if (target === undefined || !isHexPubkey(target)) return { ok: false, reason: "invalid: missing or invalid p tag" }

  let expiresAt: number | undefined
  if (event.kind === KIND_BAN) {
    const raw = tagValue(event, "expiration")
    if (raw !== undefined) {
      if (!/^[+-]?[0-9]+$/.test(raw)) return { ok: false, reason: `invalid: invalid expiration tag: ${raw}` }
      expiresAt = Number(raw)
      if (!Number.isSafeInteger(expiresAt)) return { ok: false, reason: `invalid: expiration out of range: ${raw}` }
    }
  }

  const signerRole = ctx.roleOf(event.pubkey)
  if (signerRole !== "owner" && signerRole !== "admin") return { ok: false, reason: UNAUTHORIZED }

  if (event.kind === KIND_UNBAN) {
    return isBannedNow(target)
      ? { ok: true, action: { type: "unban", pubkey: target } }
      : { ok: false, reason: "invalid: member is not banned" }
  }
  const targetRole = ctx.roleOf(target)
  if (signerRole === "admin" && (targetRole === "admin" || targetRole === "owner")) {
    return { ok: false, reason: ADMIN_GUARD }
  }
  if (targetRole === "owner") return { ok: false, reason: "invalid: cannot ban the relay owner" }
  return { ok: true, action: { type: "ban", pubkey: target, reason: tagValue(event, "reason"), expiresAt } }
}
