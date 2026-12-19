/**
 * Buzz-compatible relay invites and relay-member roles for one tenant.
 *
 * Each Durable Object serves exactly one host, so its SQLite store holds that
 * tenant's `relay_members` and `relay_invites`. A code is an opaque `v2.<43
 * base64url chars>` secret; only SHA-256(tenant, code) is stored, so a leaked
 * database yields no usable code and a code minted for one host never verifies
 * on another. Mirrors buzz-relay `api/invites.rs` (mint, claim) and the
 * `owner | admin | member` roles.
 *
 * Routes (NIP-98 only; no `X-Pubkey` fallback, as in Buzz):
 *   POST /api/invites         owner/admin mints a code
 *   POST /api/invites/claim   the joining key redeems a code
 * Dev only, answered 404 unless `DEV_SEED=true`:
 *   POST /dev/seed            {role?, pubkey?} upserts a relay member
 */
import { sha256 } from "@noble/hashes/sha256"
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils"

export type RelayRole = "owner" | "admin" | "member"
export const RELAY_ROLES: readonly RelayRole[] = ["owner", "admin", "member"]

export const MIN_INVITE_TTL_SECS = 60
export const DEFAULT_INVITE_TTL_SECS = 72 * 60 * 60
export const MAX_INVITE_TTL_SECS = 30 * 24 * 60 * 60
export const MAX_INVITE_USES = 10_000

const V2_PREFIX = "v2."
const V2_SECRET_LEN = 32
const MAX_BODY_BYTES = 16 * 1024
const HEX64 = /^[0-9a-f]{64}$/

/** Minimal SQLite surface (matches DoSqliteStore's SqlStorage). */
export interface InviteSql {
  exec<T = Record<string, unknown>>(query: string, ...params: unknown[]): { toArray(): T[] }
}

/** An error carrying the HTTP status and `{error}` message to answer with. */
export class InviteError extends Error {
  constructor(
    readonly status: number,
    message: string
  ) {
    super(message)
  }
}

export function initInviteSchema(sql: InviteSql): void {
  sql.exec(
    "CREATE TABLE IF NOT EXISTS relay_members (pubkey TEXT PRIMARY KEY, role TEXT NOT NULL CHECK (role IN ('owner','admin','member')), added_by TEXT, created_at INTEGER NOT NULL)"
  )
  sql.exec(
    "CREATE TABLE IF NOT EXISTS relay_invites (token_hash TEXT PRIMARY KEY, minted_by TEXT NOT NULL, expires_at INTEGER NOT NULL, max_uses INTEGER, use_count INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL)"
  )
}

const b64url = (bytes: Uint8Array): string =>
  btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")

/** Canonical shape check: `v2.` + unpadded base64url of 32 bytes. */
export function isCanonicalV2Code(code: string): boolean {
  if (!code.startsWith(V2_PREFIX)) return false
  const encoded = code.slice(V2_PREFIX.length)
  if (!/^[A-Za-z0-9_-]{43}$/.test(encoded)) return false
  try {
    const raw = atob(encoded.replace(/-/g, "+").replace(/_/g, "/") + "=")
    return raw.length === V2_SECRET_LEN && b64url(Uint8Array.from(raw, (c) => c.charCodeAt(0))) === encoded
  } catch {
    return false
  }
}

/** Storage key of a code: bound to the tenant so it cannot verify on another host. */
export const hashCode = (tenant: string, code: string): string =>
  bytesToHex(sha256(utf8ToBytes(`${tenant}\0${code}`)))

export function roleOf(sql: InviteSql, pubkey: string): RelayRole | undefined {
  const rows = sql.exec<{ role: RelayRole }>("SELECT role FROM relay_members WHERE pubkey = ?", pubkey).toArray()
  return rows[0]?.role
}

export function setRole(sql: InviteSql, pubkey: string, role: RelayRole, addedBy: string | null, now: number): void {
  sql.exec(
    "INSERT INTO relay_members (pubkey, role, added_by, created_at) VALUES (?, ?, ?, ?) ON CONFLICT(pubkey) DO UPDATE SET role = excluded.role",
    pubkey,
    role,
    addedBy,
    now
  )
}

export interface MintRequest {
  readonly ttl_secs?: unknown
  readonly max_uses?: unknown
}

export interface MintedInvite {
  readonly code: string
  readonly expires_at: number
  readonly max_uses: number | null
  readonly uses_remaining: number | null
}

/** Mint a code for `tenant`. Only a relay owner or admin may. */
export function mintInvite(
  sql: InviteSql,
  tenant: string,
  minter: string,
  request: MintRequest,
  now: number
): MintedInvite {
  const role = roleOf(sql, minter)
  if (role !== "owner" && role !== "admin") {
    throw new InviteError(403, "only relay owners and admins can create invites")
  }
  const ttl = request.ttl_secs ?? DEFAULT_INVITE_TTL_SECS
  if (typeof ttl !== "number" || !Number.isInteger(ttl) || ttl < MIN_INVITE_TTL_SECS || ttl > MAX_INVITE_TTL_SECS) {
    throw new InviteError(400, `ttl_secs must be between ${MIN_INVITE_TTL_SECS} and ${MAX_INVITE_TTL_SECS}`)
  }
  const maxUses = request.max_uses ?? null
  if (
    maxUses !== null &&
    (typeof maxUses !== "number" || !Number.isInteger(maxUses) || maxUses < 1 || maxUses > MAX_INVITE_USES)
  ) {
    throw new InviteError(400, `max_uses must be between 1 and ${MAX_INVITE_USES}`)
  }
  const code = `${V2_PREFIX}${b64url(crypto.getRandomValues(new Uint8Array(V2_SECRET_LEN)))}`
  const expiresAt = now + ttl
  sql.exec(
    "INSERT INTO relay_invites (token_hash, minted_by, expires_at, max_uses, use_count, created_at) VALUES (?, ?, ?, ?, 0, ?)",
    hashCode(tenant, code),
    minter,
    expiresAt,
    maxUses,
    now
  )
  return { code, expires_at: expiresAt, max_uses: maxUses, uses_remaining: maxUses }
}

export interface ClaimOptions {
  /** Set when the operator requires accepting terms; claims then need a matching receipt. */
  readonly policyVersion?: string | undefined
  readonly policyReceipt?: string | undefined
}

/** Receipt a client presents for `code` under `policyVersion`. */
export const policyReceiptFor = (tenant: string, code: string, policyVersion: string): string =>
  bytesToHex(sha256(utf8ToBytes(`policy\0${tenant}\0${policyVersion}\0${code}`)))

/** Redeem `code` for `claimer`. Errors are Buzz's 403 `invite_*` codes. */
export function claimInvite(
  sql: InviteSql,
  tenant: string,
  claimer: string,
  code: string,
  now: number,
  options: ClaimOptions = {}
): { status: "joined" | "already_member"; role: "member" } {
  if (!isCanonicalV2Code(code)) throw new InviteError(403, "invite_invalid")
  if (
    options.policyVersion !== undefined &&
    options.policyReceipt !== policyReceiptFor(tenant, code, options.policyVersion)
  ) {
    throw new InviteError(403, "join_policy_required")
  }
  const hash = hashCode(tenant, code)
  const row = sql
    .exec<{ max_uses: number | null; use_count: number; expires_at: number }>(
      "SELECT max_uses, use_count, expires_at FROM relay_invites WHERE token_hash = ?",
      hash
    )
    .toArray()[0]
  if (row === undefined) throw new InviteError(403, "invite_invalid")
  // Expiry first, as Buzz: an expired code authorises nothing, even for a member.
  if (row.expires_at <= now) throw new InviteError(403, "invite_expired")
  // An existing member (any role) is idempotent and consumes no use.
  if (roleOf(sql, claimer) !== undefined) return { status: "already_member", role: "member" }
  if (row.max_uses !== null && row.use_count >= row.max_uses) throw new InviteError(403, "invite_exhausted")
  sql.exec("UPDATE relay_invites SET use_count = use_count + 1 WHERE token_hash = ?", hash)
  setRole(sql, claimer, "member", null, now)
  return { status: "joined", role: "member" }
}

/** Parse the optional `DEV_SEED` body. An empty body only binds the tenant. */
export function seedMember(sql: InviteSql, body: unknown, now: number): { role: RelayRole | null } {
  const { role, pubkey } = (typeof body === "object" && body !== null ? body : {}) as { role?: unknown; pubkey?: unknown }
  if (role === undefined && pubkey === undefined) return { role: null }
  if (typeof role !== "string" || !RELAY_ROLES.includes(role as RelayRole)) {
    throw new InviteError(400, "role must be owner, admin or member")
  }
  if (typeof pubkey !== "string" || !HEX64.test(pubkey)) throw new InviteError(400, "pubkey must be 64 hex chars")
  setRole(sql, pubkey, role as RelayRole, null, now)
  return { role: role as RelayRole }
}

export interface InviteRoutesDeps {
  readonly sql: InviteSql
  /** Host key of the tenant this Durable Object serves. */
  readonly tenant: () => string | undefined
  /** `DEV_SEED === "true"`. Read once from the environment. */
  readonly devSeed: boolean
  /** Required terms version, if configured (`JOIN_POLICY_VERSION`). */
  readonly policyVersion?: string | undefined
  /** NIP-98 verification returning the proven pubkey; throws an error carrying `status`. */
  readonly authenticate: (request: Request, url: URL, bodyText: string) => Promise<string>
  readonly corsHeaders: () => Record<string, string>
  readonly now?: () => number
}

const isInviteRoute = (method: string, path: string): boolean =>
  method === "POST" && (path === "/api/invites" || path === "/api/invites/claim" || path === "/dev/seed")

/** Answer the invite and seed routes; `undefined` means the path is not one of them. */
export async function handleInviteRoutes(
  deps: InviteRoutesDeps,
  request: Request,
  url: URL
): Promise<Response | undefined> {
  if (!isInviteRoute(request.method, url.pathname)) return undefined
  const reply = (body: unknown, status = 200): Response =>
    new Response(JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json", ...deps.corsHeaders() },
    })
  // The seed route does not exist unless the dev stage turned it on.
  if (url.pathname === "/dev/seed" && !deps.devSeed) return new Response("not found", { status: 404 })
  try {
    const tenant = deps.tenant()
    if (tenant === undefined) throw new InviteError(404, "not found")
    const bodyText = await request.text()
    if (bodyText.length > MAX_BODY_BYTES) throw new InviteError(413, "body too large")
    const now = (deps.now ?? (() => Math.floor(Date.now() / 1000)))()
    const parse = (): Record<string, unknown> => {
      if (bodyText.trim() === "") return {}
      try {
        const parsed: unknown = JSON.parse(bodyText)
        if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) return parsed as Record<string, unknown>
      } catch {
        // fall through
      }
      throw new InviteError(400, "invalid JSON body")
    }

    if (url.pathname === "/dev/seed") {
      const seeded = seedMember(deps.sql, parse(), now)
      return reply({ ok: true, host: tenant, role: seeded.role })
    }

    // Invites always need a signed NIP-98 token; the unsigned dev header is not accepted.
    if (!request.headers.get("authorization")?.startsWith("Nostr ")) throw new InviteError(401, "missing Nostr auth")
    const pubkey = await deps.authenticate(request, url, bodyText)

    if (url.pathname === "/api/invites") {
      const minted = mintInvite(deps.sql, tenant, pubkey, parse(), now)
      return reply({ ...minted, url: `${url.origin}/invite/${minted.code}` })
    }
    const body = parse()
    if (typeof body.code !== "string") throw new InviteError(400, "invalid claim JSON: code required")
    const claimed = claimInvite(deps.sql, tenant, pubkey, body.code, now, {
      policyVersion: deps.policyVersion,
      policyReceipt: typeof body.policy_receipt === "string" ? body.policy_receipt : undefined,
    })
    return reply({ ...claimed, host: tenant })
  } catch (error) {
    const status = (error as { status?: unknown }).status
    if (typeof status === "number") return reply({ error: (error as Error).message }, status)
    return reply({ error: `internal error: ${(error as Error).message}` }, 500)
  }
}
