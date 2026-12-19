/**
 * Relay-wide allowlist for the Cloudflare DO relay. Off by default.
 *
 * `relay_members` lives in the tenant's own Durable Object SQLite. The owner
 * (RELAY_OWNER_PUBKEY) is always a member with role "owner" and is never stored.
 * Buzz admin kinds: 9030 adds a member, 9031 removes one.
 */
import type { SqlStorage } from "./DoSqliteStore.js"

export type MemberRole = "owner" | "admin" | "member"

export const KIND_ADD_MEMBER = 9030
export const KIND_REMOVE_MEMBER = 9031

const HEX64 = /^[0-9a-f]{64}$/

export const isHexPubkey = (value: unknown): value is string =>
  typeof value === "string" && HEX64.test(value)

export interface Membership {
  readonly enforced: boolean
  readonly ownerPubkey: string | undefined
  isMember(pubkey: string): boolean
  roleOf(pubkey: string): MemberRole | undefined
  add(pubkey: string, role: "admin" | "member"): void
  /** Upsert any role, owner included. For invites and dev seeding, never for 9030 events. */
  setRole(pubkey: string, role: MemberRole): void
  remove(pubkey: string): void
  list(): ReadonlyArray<{ pubkey: string; role: MemberRole; addedAt: number }>
}

export const initMembershipSchema = (sql: SqlStorage): void => {
  sql.exec(
    "CREATE TABLE IF NOT EXISTS relay_members (pubkey TEXT PRIMARY KEY, role TEXT NOT NULL, added_at INTEGER NOT NULL)"
  )
}

/** Throws when enforcement is on without a valid owner: the relay must not serve. */
export const createMembership = (
  sql: SqlStorage,
  options: { ownerPubkey?: string | undefined; enforced: boolean }
): Membership => {
  const { enforced } = options
  const ownerPubkey = options.ownerPubkey?.toLowerCase()
  if (enforced && !isHexPubkey(ownerPubkey)) {
    throw new Error(
      "REQUIRE_RELAY_MEMBERSHIP is true but RELAY_OWNER_PUBKEY is missing or not 64 hex characters; refusing to serve"
    )
  }
  initMembershipSchema(sql)

  const roleOf = (pubkey: string): MemberRole | undefined => {
    if (pubkey === ownerPubkey) return "owner"
    const row = sql
      .exec<{ role: string }>("SELECT role FROM relay_members WHERE pubkey = ?", pubkey)
      .toArray()[0]
    return row?.role === "owner" || row?.role === "admin" || row?.role === "member" ? row.role : undefined
  }

  return {
    enforced,
    ownerPubkey,
    isMember: (pubkey) => roleOf(pubkey) !== undefined,
    roleOf,
    add: (pubkey, role) => {
      if (pubkey === ownerPubkey) return
      sql.exec(
        "INSERT OR IGNORE INTO relay_members (pubkey, role, added_at) VALUES (?, ?, ?)",
        pubkey,
        role,
        Math.floor(Date.now() / 1000)
      )
    },
    setRole: (pubkey, role) => {
      sql.exec(
        "INSERT INTO relay_members (pubkey, role, added_at) VALUES (?, ?, ?) ON CONFLICT(pubkey) DO UPDATE SET role = excluded.role",
        pubkey,
        role,
        Math.floor(Date.now() / 1000)
      )
    },
    remove: (pubkey) => {
      sql.exec("DELETE FROM relay_members WHERE pubkey = ?", pubkey)
    },
    list: () => {
      const rows = sql
        .exec<{ pubkey: string; role: string; added_at: number }>(
          "SELECT pubkey, role, added_at FROM relay_members ORDER BY added_at ASC, pubkey ASC"
        )
        .toArray()
      const stored = rows.map((r) => ({
        pubkey: r.pubkey,
        role: r.role as MemberRole,
        addedAt: Number(r.added_at),
      }))
      return ownerPubkey === undefined ? stored : [{ pubkey: ownerPubkey, role: "owner", addedAt: 0 }, ...stored]
    },
  }
}

export type MembershipAction =
  | { readonly type: "add"; readonly pubkey: string; readonly role: "admin" | "member" }
  | { readonly type: "remove"; readonly pubkey: string }
  | { readonly type: "none" }

export type MembershipVerdict =
  | { readonly ok: true; readonly action: MembershipAction }
  | { readonly ok: false; readonly reason: string }

const MANAGE = "restricted: only owners/admins may manage relay members"

interface AdminEventLike {
  readonly kind: number
  readonly pubkey: string
  readonly tags: ReadonlyArray<ReadonlyArray<string>>
}

const tagValue = (event: AdminEventLike, name: string): string | undefined =>
  event.tags.find((t) => t[0] === name)?.[1]

/** Pure rule for a 9030/9031 event. Other kinds yield a no-op. */
export const evaluateAdminEvent = (
  event: AdminEventLike,
  roleOf: (pubkey: string) => MemberRole | undefined
): MembershipVerdict => {
  if (event.kind !== KIND_ADD_MEMBER && event.kind !== KIND_REMOVE_MEMBER) {
    return { ok: true, action: { type: "none" } }
  }
  const signerRole = roleOf(event.pubkey)
  if (signerRole !== "owner" && signerRole !== "admin") return { ok: false, reason: MANAGE }

  const target = tagValue(event, "p")
  if (!isHexPubkey(target)) return { ok: false, reason: "invalid: missing or malformed p tag" }
  const targetRole = roleOf(target)

  if (event.kind === KIND_ADD_MEMBER) {
    const requested = tagValue(event, "role") ?? "member"
    if (requested === "owner") return { ok: false, reason: "invalid: role owner cannot be granted" }
    if (requested !== "admin" && requested !== "member") {
      return { ok: false, reason: "invalid: unknown role" }
    }
    if (requested === "admin" && signerRole !== "owner") {
      return { ok: false, reason: "restricted: only the owner may grant admin" }
    }
    if (targetRole !== undefined) return { ok: true, action: { type: "none" } }
    return { ok: true, action: { type: "add", pubkey: target, role: requested } }
  }

  if (targetRole === "owner") return { ok: false, reason: "invalid: cannot remove the relay owner" }
  if (target === event.pubkey) return { ok: false, reason: "invalid: cannot remove yourself" }
  if (targetRole === "admin" && signerRole !== "owner") return { ok: false, reason: MANAGE }
  if (targetRole === undefined) return { ok: true, action: { type: "none" } }
  return { ok: true, action: { type: "remove", pubkey: target } }
}
