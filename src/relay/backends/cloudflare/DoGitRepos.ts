/**
 * Git binding rows, name registry and ref log for the DO relay, behind the
 * git gateway's `RelayAuthority` calls (see RelayAuthority.ts).
 *
 * One Durable Object is one tenant, so no table carries a tenant column.
 * - `git_repos(owner, d, channel, created)`: the channel the repo was bound to
 *   when `repoCreated` ran. `repoAccess` returns null once the live 30617 names
 *   another channel (decision 8: refuse, never wipe). The row outlives a kind 5.
 * - `git_repo_names(d, owner)`: one owner per repo name per tenant, so two
 *   relay-signed 30618 events never share a `d`.
 * - `git_published`: refs of the last 30618 this relay signed per repo.
 * - `git_ref_log`: one row per accepted ref update (a 30618 overwrites itself).
 * - `git_ref_alerts`: a logged `old` that differs from the previous logged
 *   `new`, or a push the gateway marked as not a descendant.
 */
import type { SqlStorage } from "./DoSqliteStore.js"

/** A stable code in the message of every refusal the Durable Object answers with 409. */
export type GitConflict = "name_taken" | "channel_rebind" | "invalid_name"

export class GitConflictError extends Error {
  constructor(
    readonly code: GitConflict,
    message: string
  ) {
    super(message)
    this.name = "GitConflictError"
  }
}

/** A bad argument: answered 400, and a caller bug rather than a denial. */
export class GitArgError extends Error {}

export interface BackfillEntry {
  readonly owner: string
  readonly repo: string
  readonly channel: string
}

export interface BackfillSkip {
  readonly owner: string
  readonly repo: string
  readonly eventId: string
  readonly reason:
    | "invalid_pubkey"
    | "no_d_tag"
    | "no_channel_tag"
    | "broken_channel_tag"
    | "no_role"
    | "channel_rebind"
    | "name_taken"
    | "name_contested"
    | "invalid_name"
    | "bind_failed"
  readonly message: string
}

/** What the one-off binding backfill did: rows written, rows already there, announcements left unbound with the reason. */
export interface BackfillResult {
  readonly bound: readonly BackfillEntry[]
  readonly alreadyBound: readonly BackfillEntry[]
  readonly skipped: readonly BackfillSkip[]
}

export interface GitRepoRow {
  readonly owner: string
  readonly repo: string
  readonly channel: string
  readonly created: number
}

export interface RefUpdate {
  readonly ref: string
  readonly old: string
  readonly new: string
  /** Whether `old` is an ancestor of `new`; null when the gateway could not tell. */
  readonly ancestor: boolean | null
}

export interface RefAlert {
  readonly kind: "old_mismatch" | "not_ancestor"
  readonly owner: string
  readonly repo: string
  readonly ref: string
  readonly detail: string
}

export interface GitRepos {
  get(owner: string, repo: string): GitRepoRow | undefined
  list(): readonly GitRepoRow[]
  /** What {@link GitRepos.create} would do, writing nothing. Throws {@link GitConflictError} for a rebind, a taken name or a name the rule refuses. */
  check(owner: string, repo: string, channel: string): "created" | "exists"
  /** Writes the binding row and the name; idempotent for the same channel and owner. Throws {@link GitConflictError}. */
  create(owner: string, repo: string, channel: string, nowSec?: number): "created" | "exists"
  /** Owner holding `repo` in the tenant-wide name registry, compared ignoring case. */
  holder(repo: string): string | undefined
  /** Counts a binding that failed after its 30617 was stored. */
  recordBindFailure(owner: string, repo: string, reason: string, nowSec?: number): void
  recordPublished(owner: string, repo: string, eventId: string, refs: Readonly<Record<string, string>>, nowSec?: number): void
  lastPublished(owner: string, repo: string): Record<string, string>
  appendLog(owner: string, repo: string, actor: string, updates: readonly RefUpdate[], nowSec?: number): readonly RefAlert[]
  /** Latest logged `new` per ref; a logged delete (all zeros) is an absent ref. */
  lastLogged(owner: string, repo: string): Record<string, string>
}

const OID = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/
const ZERO_OID = /^0+$/
const HEX64 = /^[0-9a-f]{64}$/
const HEX40 = /^[0-9a-fA-F]{40}$/
const REPO_NAME = /^[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}$/
const UUID_IN_NAME = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i
const LONG_HEX_IN_NAME = /[0-9a-f]{64,}/i

/** The repo-name rule of the git gateway (`stacks/git-gateway/cache.ts` `isValidRepoName`), kept identical. */
export const isValidRepoName = (name: string): boolean =>
  REPO_NAME.test(name) && !name.includes("..") && !name.endsWith(".git") && !UUID_IN_NAME.test(name) && !LONG_HEX_IN_NAME.test(name)

/** Rows kept in `git_bind_failures`; older ones are pruned on insert. */
export const MAX_BIND_FAILURES = 1000

/** Most updates one `appendRefLog` call may carry. */
export const MAX_LOG_UPDATES = 500
/** Most refs one `publishRefState` call may carry. */
export const MAX_PUBLISHED_REFS = 5000

const unixNow = (): number => Math.floor(Date.now() / 1000)

export const isOid = (value: unknown): value is string => typeof value === "string" && OID.test(value)

export const initGitSchema = (sql: SqlStorage): void => {
  sql.exec(
    "CREATE TABLE IF NOT EXISTS git_repos (owner TEXT NOT NULL, d TEXT NOT NULL, channel TEXT NOT NULL, created INTEGER NOT NULL, PRIMARY KEY (owner, d))"
  )
  sql.exec(
    "CREATE TABLE IF NOT EXISTS git_repo_names (d TEXT PRIMARY KEY, owner TEXT NOT NULL, created INTEGER NOT NULL)"
  )
  sql.exec(
    "CREATE TABLE IF NOT EXISTS git_bind_failures (id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL, d TEXT NOT NULL, reason TEXT NOT NULL, ts INTEGER NOT NULL)"
  )
  sql.exec(
    "CREATE TABLE IF NOT EXISTS git_published (owner TEXT NOT NULL, d TEXT NOT NULL, event_id TEXT NOT NULL, refs TEXT NOT NULL, ts INTEGER NOT NULL, PRIMARY KEY (owner, d))"
  )
  sql.exec(
    "CREATE TABLE IF NOT EXISTS git_ref_log (id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL, repo TEXT NOT NULL, ref TEXT NOT NULL, old TEXT NOT NULL, new TEXT NOT NULL, actor TEXT NOT NULL, ts INTEGER NOT NULL, ancestor INTEGER)"
  )
  sql.exec("CREATE INDEX IF NOT EXISTS git_ref_log_by_ref ON git_ref_log (owner, repo, ref, id)")
  sql.exec(
    "CREATE TABLE IF NOT EXISTS git_ref_alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL, repo TEXT NOT NULL, ref TEXT NOT NULL, kind TEXT NOT NULL, detail TEXT NOT NULL, ts INTEGER NOT NULL)"
  )
}

interface RepoRow {
  owner: string
  d: string
  channel: string
  created: number
}

export const createGitRepos = (sql: SqlStorage): GitRepos => {
  initGitSchema(sql)
  const toRow = (r: RepoRow): GitRepoRow => ({ owner: r.owner, repo: r.d, channel: r.channel, created: Number(r.created) })
  const get = (owner: string, repo: string): GitRepoRow | undefined => {
    const row = sql
      .exec<RepoRow>("SELECT owner, d, channel, created FROM git_repos WHERE owner = ? AND d = ?", owner, repo)
      .toArray()[0]
    return row === undefined ? undefined : toRow(row)
  }
  const previousNew = (owner: string, repo: string, ref: string): string | undefined =>
    sql
      .exec<{ new: string }>(
        "SELECT new FROM git_ref_log WHERE owner = ? AND repo = ? AND ref = ? ORDER BY id DESC LIMIT 1",
        owner,
        repo,
        ref
      )
      .toArray()[0]?.new

  const holder = (repo: string): string | undefined =>
    sql.exec<{ owner: string }>("SELECT owner FROM git_repo_names WHERE lower(d) = lower(?) ORDER BY created ASC, rowid ASC LIMIT 1", repo).toArray()[0]?.owner

  const check = (owner: string, repo: string, channel: string): "created" | "exists" => {
    if (!isValidRepoName(repo)) throw new GitConflictError("invalid_name", "repo name is not allowed")
    const existing = get(owner, repo)
    if (existing !== undefined) {
      if (existing.channel !== channel) {
        throw new GitConflictError("channel_rebind", "repo is bound to another channel; a rebind is refused")
      }
      return "exists"
    }
    const held = holder(repo)
    if (held !== undefined && held !== owner) {
      throw new GitConflictError("name_taken", "repo name is already taken by another owner")
    }
    return "created"
  }

  return {
    get,
    list: () =>
      sql
        .exec<RepoRow>("SELECT owner, d, channel, created FROM git_repos ORDER BY created ASC, owner ASC, d ASC")
        .toArray()
        .map(toRow),
    check,
    create: (owner, repo, channel, nowSec = unixNow()) => {
      if (check(owner, repo, channel) === "exists") return "exists"
      if (holder(repo) === undefined) {
        sql.exec("INSERT INTO git_repo_names (d, owner, created) VALUES (?, ?, ?)", repo, owner, nowSec)
      }
      sql.exec("INSERT INTO git_repos (owner, d, channel, created) VALUES (?, ?, ?, ?)", owner, repo, channel, nowSec)
      return "created"
    },
    holder,
    recordBindFailure: (owner, repo, reason, nowSec = unixNow()) => {
      sql.exec("INSERT INTO git_bind_failures (owner, d, reason, ts) VALUES (?, ?, ?, ?)", owner, repo, reason, nowSec)
      sql.exec("DELETE FROM git_bind_failures WHERE id <= (SELECT MAX(id) FROM git_bind_failures) - ?", MAX_BIND_FAILURES)
    },
    recordPublished: (owner, repo, eventId, refs, nowSec = unixNow()) => {
      sql.exec(
        `INSERT INTO git_published (owner, d, event_id, refs, ts) VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(owner, d) DO UPDATE SET event_id = excluded.event_id, refs = excluded.refs, ts = excluded.ts`,
        owner,
        repo,
        eventId,
        JSON.stringify(refs),
        nowSec
      )
    },
    lastPublished: (owner, repo) => {
      const row = sql
        .exec<{ refs: string }>("SELECT refs FROM git_published WHERE owner = ? AND d = ?", owner, repo)
        .toArray()[0]
      return row === undefined ? {} : (JSON.parse(row.refs) as Record<string, string>)
    },
    appendLog: (owner, repo, actor, updates, nowSec = unixNow()) => {
      const alerts: RefAlert[] = []
      for (const u of updates) {
        const previous = previousNew(owner, repo, u.ref) ?? "0".repeat(u.old.length)
        const alert = (kind: RefAlert["kind"], detail: string): void => {
          sql.exec(
            "INSERT INTO git_ref_alerts (owner, repo, ref, kind, detail, ts) VALUES (?, ?, ?, ?, ?, ?)",
            owner,
            repo,
            u.ref,
            kind,
            detail,
            nowSec
          )
          alerts.push({ kind, owner, repo, ref: u.ref, detail })
        }
        const previousIsZero = ZERO_OID.test(previous)
        const oldIsZero = ZERO_OID.test(u.old)
        const same = previousIsZero && oldIsZero ? true : previous === u.old
        if (!same) alert("old_mismatch", `logged old ${u.old} differs from the previous logged new ${previous}`)
        if (u.ancestor === false) alert("not_ancestor", `${u.old} is not an ancestor of ${u.new}`)
        sql.exec(
          "INSERT INTO git_ref_log (owner, repo, ref, old, new, actor, ts, ancestor) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
          owner,
          repo,
          u.ref,
          u.old,
          u.new,
          actor,
          nowSec,
          u.ancestor === null ? null : u.ancestor ? 1 : 0
        )
      }
      return alerts
    },
    lastLogged: (owner, repo) => {
      const rows = sql
        .exec<{ ref: string; new: string }>(
          `SELECT ref, new FROM git_ref_log WHERE id IN
             (SELECT MAX(id) FROM git_ref_log WHERE owner = ? AND repo = ? GROUP BY ref)
           ORDER BY ref ASC`,
          owner,
          repo
        )
        .toArray()
      const out: Record<string, string> = {}
      for (const r of rows) if (!ZERO_OID.test(r.new)) out[r.ref] = r.new
      return out
    },
  }
}

/** The refs a 30618 may carry: `refs/heads/*` and `refs/tags/*` with a full object id. Anything else is dropped. */
export const publishableRefs = (refs: Readonly<Record<string, string>>): Record<string, string> => {
  const out: Record<string, string> = {}
  for (const name of Object.keys(refs).sort()) {
    if (!name.startsWith("refs/heads/") && !name.startsWith("refs/tags/")) continue
    const oid = refs[name]
    if (isOid(oid) && !ZERO_OID.test(oid)) out[name] = oid
  }
  return out
}

/** Validates a `refs` argument; throws on anything but a plain object of 40-hex object ids (lowercased). */
export const parseRefsArg = (refs: unknown): Record<string, string> => {
  if (typeof refs !== "object" || refs === null || Array.isArray(refs)) throw new GitArgError("refs must be an object of ref name to object id")
  const entries = Object.entries(refs as Record<string, unknown>)
  if (entries.length > MAX_PUBLISHED_REFS) throw new GitArgError("too many refs")
  const out: Record<string, string> = {}
  for (const [name, oid] of entries) {
    if (typeof oid !== "string") throw new GitArgError(`ref ${name}: object id must be a string`)
    if (!HEX40.test(oid)) throw new GitArgError(`ref ${name}: object id must be 40 hex characters`)
    out[name] = oid.toLowerCase()
  }
  return out
}

/** `refs/heads/<branch>` from a bare or `ref: ` prefixed HEAD; undefined when absent. Throws on a bad value. */
export const parseHeadArg = (head: unknown): string | undefined => {
  if (head === undefined || head === null) return undefined
  if (typeof head !== "string") throw new GitArgError("head must be a string")
  const bare = head.startsWith("ref: ") ? head.slice(5) : head
  if (!bare.startsWith("refs/heads/") || bare.length > 256 || /\s/.test(bare) || bare === "refs/heads/") {
    throw new GitArgError("head must be refs/heads/<branch>")
  }
  return bare
}

/** Validates the `updates` argument of `appendRefLog`. Throws on any bad entry: a partial log is never written. */
export const parseUpdatesArg = (updates: unknown): RefUpdate[] => {
  if (!Array.isArray(updates)) throw new GitArgError("updates must be an array")
  if (updates.length > MAX_LOG_UPDATES) throw new GitArgError("too many updates")
  return updates.map((raw, i) => {
    if (typeof raw !== "object" || raw === null) throw new GitArgError(`updates[${i}] must be an object`)
    const u = raw as Record<string, unknown>
    if (typeof u["ref"] !== "string" || !u["ref"].startsWith("refs/") || u["ref"].length > 256 || /\s/.test(u["ref"])) {
      throw new GitArgError(`updates[${i}].ref must be a ref name`)
    }
    const oldOid = typeof u["old"] === "string" ? u["old"].toLowerCase() : u["old"]
    const newOid = typeof u["new"] === "string" ? u["new"].toLowerCase() : u["new"]
    if (!isOid(oldOid)) throw new GitArgError(`updates[${i}].old must be a hex object id`)
    if (!isOid(newOid)) throw new GitArgError(`updates[${i}].new must be a hex object id`)
    if (oldOid.length !== newOid.length) throw new GitArgError(`updates[${i}]: old and new differ in length`)
    const ancestor = u["ancestor"]
    if (ancestor !== undefined && ancestor !== null && typeof ancestor !== "boolean") {
      throw new GitArgError(`updates[${i}].ancestor must be a boolean or null`)
    }
    return { ref: u["ref"], old: oldOid, new: newOid, ancestor: ancestor ?? null }
  })
}

export const isActor = (value: unknown): value is string => typeof value === "string" && HEX64.test(value)
