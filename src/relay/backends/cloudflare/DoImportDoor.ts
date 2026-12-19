/**
 * The import door, Durable Object side. The Worker (DoImport.ts) has already
 * checked the token and the tenant; this file holds the routes.
 *
 *   GET  status        {phase, tenant, events, digest, members, bans, gitBindings, gitRepos, replaySkipped, channels, channelMembers,
 *                      byKind, perChannel, closedWith?}
 *   POST reset         {confirm:"wipe-this-tenant"}; open phase only
 *   POST events        ndjson, at most 4 MiB and 2000 lines; raw INSERT OR IGNORE
 *   POST members       [{pubkey, role, added_at}]; upsert; owner rows refused
 *   POST bans          [{pubkey, expires_at, reason, actor, updated_at}]; upsert
 *   POST backfill-git  the existing backfillBindings
 *   POST close         {events, digest, members, bans, acceptReplaySkips?}; only when all four equal status,
 *                      and replaySkipped is 0 or acceptReplaySkips is true. Compared on the rows as
 *                      loaded; the object writes its own projections after the phase is closed.
 *   POST reopen        {confirm:"reopen-<tenant>"}; only when RELAY_IMPORT_REOPEN is the tenant
 *
 * Every call answers HTTP 200 JSON on success. Every write but `reopen` answers
 * 409 once the phase is `closed`. Nothing here applies relay policy, fans out or
 * signs: rows go in as the export has them, with `d_tag` filled and replaceable
 * events left unreplaced (a replaceable event is stored raw, like every other).
 */
import { sha256 } from "@noble/hashes/sha256"
import { getEventHash, verifyEvent } from "../../../wrappers/pure.js"
import { getDTagValue, isParameterizedReplaceableKind } from "../../../core/Schema.js"
import type { BackfillResult } from "./DoGitRepos.js"
import { isHexPubkey } from "./DoMembership.js"
import type { SqlStorage } from "./DoSqliteStore.js"
import {
  MAX_CHUNK_BYTES,
  MAX_CHUNK_EVENTS,
  MAX_ROW_BYTES,
  channelState,
  kindCounts,
  tenantCounts,
  type TenantCounts,
  type WireEvent,
} from "./DoSnapshot.js"

export type ImportPhase = "open" | "closed"

/** The door stays shut for a token shorter than this. */
export const MIN_IMPORT_TOKEN_LENGTH = 32

/** The value the Worker puts in the internal marker on a door call. */
export const IMPORT_MARKER = "import"

/**
 * Whether `presented` equals `token`, in time that depends on neither value:
 * both are hashed to 32 bytes first, so the length of the token never shows,
 * and the digests are compared without an early exit.
 */
export const tokensEqual = (presented: string, token: string): boolean => {
  const encoder = new TextEncoder()
  const a = sha256(encoder.encode(presented))
  const b = sha256(encoder.encode(token))
  let diff = 0
  for (let i = 0; i < a.length; i += 1) diff |= (a[i] as number) ^ (b[i] as number)
  return diff === 0
}

/** The token of an `Authorization: Bearer <token>` header, if it has that form. */
export const bearerOf = (request: Request): string | undefined => {
  const header = request.headers.get("authorization")
  if (header === null) return undefined
  return /^Bearer (.+)$/i.exec(header.trim())?.[1]
}

/**
 * Whether a request to the object may use the door: a token of at least
 * {@link MIN_IMPORT_TOKEN_LENGTH} characters is bound, the internal marker is
 * the Worker door's, and the bearer is that token. The object checks the token
 * itself and does not take the marker on trust: a Worker that forwards raw
 * requests (`stubFor(env, name).fetch(request)`) never opens the door to a
 * client that sends `x-relay-internal`.
 */
export const importAuthorized = (request: Request, token: string | undefined, marker: string): boolean => {
  if (token === undefined || token.length < MIN_IMPORT_TOKEN_LENGTH) return false
  if (marker !== IMPORT_MARKER) return false
  const presented = bearerOf(request)
  return presented !== undefined && tokensEqual(presented, token)
}

/** `tenant_meta` key of the numbers a closed import was compared on. */
const CLOSED_WITH_KEY = "import_closed_with"

/** `tenant_meta` key of the phase. */
export const IMPORT_PHASE_KEY = "import_phase"

export const RESET_CONFIRMATION = "wipe-this-tenant"

/** Tables `reset` empties: events and everything derived from them, the git rows, members and bans. */
export const WIPED_TABLES: readonly string[] = [
  "events",
  "relay_members",
  "community_bans",
  "moderation_actions",
  "relay_invites",
  "agent_owners",
  "dm_hidden",
  "git_repos",
  "git_repo_names",
  "git_bind_failures",
  "git_published",
  "git_ref_log",
  "git_ref_alerts",
  "nip98_seen",
]

/** What the door needs from the Durable Object. */
export interface ImportDoorDeps {
  readonly sql: SqlStorage
  /** The tenant this object serves; the door binds it first when the object is new. */
  readonly tenant: () => string
  /** The relay's signing key, whose projection events `status` counts channels from. */
  readonly relayPubkey: () => string
  /** The relay owner (`RELAY_OWNER_PUBKEY`): never stored as a member, so a members row naming it is refused. */
  readonly ownerPubkey: string | undefined
  /** `RELAY_IMPORT_REOPEN`. */
  readonly reopenTenant: string | undefined
  /** What the last rebuild of group state could not apply (events refused, groups never created). */
  readonly replaySkipped: () => number
  /** Groups the last rebuild seeded from their relay-signed projections (no creation event is stored). */
  readonly replaySeeded: () => number
  /** The existing `backfillBindings`, run on group state rebuilt from the rows just imported. */
  readonly backfillGit: () => BackfillResult
  /** Called after `reset`, so state derived from the events (a running backup) is dropped. */
  readonly onWipe: () => void
  /**
   * Rebuild the object's in-memory group state (NIP-29 channels, their members and
   * visibility) from the stored events. The door writes rows beside the protocol,
   * so what the object replayed when it was constructed no longer matches them.
   * Called on `reset`, on `backfill-git` and on `close`.
   */
  readonly rebuild: (persistProjections: boolean) => Promise<void>
}

const LOADING_ROUTES: ReadonlySet<string> = new Set(["reset", "events", "members", "bans"])

export const getPhase = (sql: SqlStorage): ImportPhase => {
  const row = sql.exec<{ v: string }>("SELECT v FROM tenant_meta WHERE k = ?", IMPORT_PHASE_KEY).toArray()[0]
  return row?.v === "closed" ? "closed" : "open"
}

/**
 * An import was begun here and not closed: the phase row says `open`. A tenant the door
 * never wrote to has no row, so a Worker-wide token does not gate the tenants it is not
 * importing. The first write through the door adds the row.
 */
export const importInProgress = (sql: SqlStorage): boolean =>
  sql.exec<{ v: string }>("SELECT v FROM tenant_meta WHERE k = ?", IMPORT_PHASE_KEY).toArray()[0]?.v === "open"

const setPhase = (sql: SqlStorage, phase: ImportPhase): void => {
  sql.exec("INSERT OR REPLACE INTO tenant_meta (k, v) VALUES (?, ?)", IMPORT_PHASE_KEY, phase)
}

const json = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } })

const fail = (status: number, error: string, extra: Record<string, unknown> = {}): Response =>
  json({ error, ...extra }, status)

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value)

const isCount = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value >= 0

/** The seven fields of an event, or why the line is not one. */
const toWireEvent = (value: unknown): WireEvent | string => {
  if (!isRecord(value)) return "not a JSON object"
  const { id, pubkey, created_at, kind, tags, content, sig } = value
  if (typeof id !== "string" || !/^[0-9a-f]{64}$/.test(id)) return "id is not 64 lowercase hex"
  if (typeof pubkey !== "string" || !/^[0-9a-f]{64}$/.test(pubkey)) return "pubkey is not 64 lowercase hex"
  if (typeof sig !== "string" || !/^[0-9a-f]{128}$/.test(sig)) return "sig is not 128 lowercase hex"
  if (typeof created_at !== "number" || !Number.isSafeInteger(created_at) || created_at < 0) return "created_at is not a non-negative integer"
  if (typeof kind !== "number" || !Number.isSafeInteger(kind) || kind < 0 || kind > 65535) return "kind is not an integer in 0..65535"
  if (typeof content !== "string") return "content is not a string"
  if (!Array.isArray(tags) || !tags.every((t) => Array.isArray(t) && t.every((v) => typeof v === "string"))) {
    return "tags is not an array of string arrays"
  }
  return { id, pubkey, created_at, kind, tags: tags as string[][], content, sig }
}

/** Why an event is not its own id and signature, or undefined when it is. */
export const checkEvent = (event: WireEvent): string | undefined => {
  let hash: string
  try {
    hash = getEventHash(event as never)
  } catch {
    return "event cannot be serialized"
  }
  if (hash !== event.id) return "id is not the hash of the event"
  if (!verifyEvent(event as never)) return "signature does not verify"
  return undefined
}

/** `d_tag` as the relay's own store would write it. */
const dTagOf = (event: WireEvent): string | null =>
  isParameterizedReplaceableKind(event.kind) ? (getDTagValue(event as never) ?? "") : null

export interface ImportDoor {
  handle(request: Request, url: URL): Promise<Response>
}

export const createImportDoor = (deps: ImportDoorDeps): ImportDoor => {
  const { sql } = deps

  const status = (): TenantCounts & { phase: ImportPhase; tenant: string; replaySkipped: number; replaySeeded: number } => {
    const counts = tenantCounts(sql, deps.relayPubkey())
    return {
      phase: getPhase(sql),
      tenant: deps.tenant(),
      events: counts.events,
      digest: counts.digest,
      members: counts.members,
      bans: counts.bans,
      gitBindings: counts.gitBindings,
      gitRepos: counts.gitRepos,
      replaySkipped: deps.replaySkipped(),
      replaySeeded: deps.replaySeeded(),
      channels: counts.channels,
      channelMembers: counts.channelMembers,
    }
  }

  /** The numbers an import is compared on. */
  const compared = (s: ReturnType<typeof status>) => ({
    tenant: s.tenant,
    events: s.events,
    digest: s.digest,
    members: s.members,
    bans: s.bans,
    gitBindings: s.gitBindings,
    gitRepos: s.gitRepos,
    replaySkipped: s.replaySkipped,
    replaySeeded: s.replaySeeded,
    channels: s.channels,
    channelMembers: s.channelMembers,
  })

  /** Where the counts sit: events per kind, and members per channel (the manifest's `byKind` and `channelState.perChannel`). */
  const breakdown = () => ({
    byKind: kindCounts(sql),
    perChannel: channelState(sql, deps.relayPubkey()).perChannel,
  })

  /** What the import closed with, kept after the object adds its own events. */
  const closedWith = (): { closedWith?: unknown } => {
    const row = sql.exec<{ v: string }>("SELECT v FROM tenant_meta WHERE k = ?", CLOSED_WITH_KEY).toArray()[0]
    return row === undefined ? {} : { closedWith: JSON.parse(row.v) as unknown }
  }

  const readJson = async (request: Request): Promise<unknown | Response> => {
    try {
      return JSON.parse(await request.text()) as unknown
    } catch {
      return fail(400, "body is not JSON")
    }
  }

  const reset = async (request: Request): Promise<Response> => {
    const body = await readJson(request)
    if (body instanceof Response) return body
    if (!isRecord(body) || body["confirm"] !== RESET_CONFIRMATION) {
      return fail(400, `reset needs {"confirm":"${RESET_CONFIRMATION}"}`)
    }
    const wiped: Record<string, number> = {}
    for (const table of WIPED_TABLES) {
      const n = Number(sql.exec<{ n: number }>(`SELECT COUNT(*) AS n FROM ${table}`).toArray()[0]?.n ?? 0)
      sql.exec(`DELETE FROM ${table}`)
      wiped[table] = n
    }
    // relay_meta is not in the list: it holds the relay's own signing key.
    deps.onWipe()
    await deps.rebuild(false)
    return json({ ok: true, wiped })
  }

  const events = async (request: Request): Promise<Response> => {
    const raw = new Uint8Array(await request.arrayBuffer())
    if (raw.byteLength > MAX_CHUNK_BYTES) return fail(413, `body is over ${MAX_CHUNK_BYTES} bytes`)
    const lines = new TextDecoder().decode(raw).split("\n").filter((l) => l.trim() !== "")
    if (lines.length > MAX_CHUNK_EVENTS) return fail(413, `body has more than ${MAX_CHUNK_EVENTS} lines`)
    let inserted = 0
    let ignored = 0
    const rejected: Array<{ id: string; why: string }> = []
    lines.forEach((line, index) => {
      let parsed: unknown
      try {
        parsed = JSON.parse(line)
      } catch {
        rejected.push({ id: `line:${index + 1}`, why: "not JSON" })
        return
      }
      const event = toWireEvent(parsed)
      if (typeof event === "string") {
        const id = isRecord(parsed) && typeof parsed["id"] === "string" ? parsed["id"] : `line:${index + 1}`
        rejected.push({ id, why: event })
        return
      }
      const size = new TextEncoder().encode(line).byteLength
      if (size > MAX_ROW_BYTES) {
        rejected.push({ id: event.id, why: `row is ${size} bytes, over the ${MAX_ROW_BYTES} a Durable Object row can hold` })
        return
      }
      const why = checkEvent(event)
      if (why !== undefined) {
        rejected.push({ id: event.id, why })
        return
      }
      if (sql.exec("SELECT 1 AS found FROM events WHERE id = ?", event.id).toArray().length > 0) {
        ignored += 1
        return
      }
      sql.exec(
        "INSERT OR IGNORE INTO events (id, pubkey, created_at, kind, tags, content, sig, d_tag) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        event.id,
        event.pubkey,
        event.created_at,
        event.kind,
        JSON.stringify(event.tags),
        event.content,
        event.sig,
        dTagOf(event)
      )
      inserted += 1
    })
    return json({ inserted, ignored, rejected })
  }

  const members = async (request: Request): Promise<Response> => {
    const body = await readJson(request)
    if (body instanceof Response) return body
    if (!Array.isArray(body)) return fail(400, "members must be an array")
    const rows: Array<{ pubkey: string; role: "admin" | "member"; added_at: number }> = []
    for (const [i, row] of body.entries()) {
      if (!isRecord(row)) return fail(400, `members[${i}] is not an object`)
      const { pubkey, role, added_at } = row
      if (!isHexPubkey(pubkey)) return fail(400, `members[${i}].pubkey is not 64 lowercase hex`)
      if (role === "owner" || pubkey === deps.ownerPubkey) return fail(400, `members[${i}] is an owner row: the owner is never imported`)
      if (role !== "admin" && role !== "member") return fail(400, `members[${i}].role must be admin or member`)
      if (!isCount(added_at)) return fail(400, `members[${i}].added_at must be a non-negative integer`)
      rows.push({ pubkey, role, added_at })
    }
    for (const row of rows) {
      sql.exec(
        "INSERT INTO relay_members (pubkey, role, added_at) VALUES (?, ?, ?) ON CONFLICT(pubkey) DO UPDATE SET role = excluded.role, added_at = excluded.added_at",
        row.pubkey,
        row.role,
        row.added_at
      )
    }
    return json({ upserted: rows.length })
  }

  const bans = async (request: Request): Promise<Response> => {
    const body = await readJson(request)
    if (body instanceof Response) return body
    if (!Array.isArray(body)) return fail(400, "bans must be an array")
    const rows: Array<{ pubkey: string; expires_at: number | null; reason: string | null; actor: string; updated_at: number }> = []
    for (const [i, row] of body.entries()) {
      if (!isRecord(row)) return fail(400, `bans[${i}] is not an object`)
      const { pubkey, expires_at, reason, actor, updated_at } = row
      if (!isHexPubkey(pubkey)) return fail(400, `bans[${i}].pubkey is not 64 lowercase hex`)
      if (!isHexPubkey(actor)) return fail(400, `bans[${i}].actor is not 64 lowercase hex`)
      if (expires_at !== null && !isCount(expires_at)) return fail(400, `bans[${i}].expires_at must be null or a non-negative integer`)
      if (reason !== null && typeof reason !== "string") return fail(400, `bans[${i}].reason must be null or a string`)
      if (!isCount(updated_at)) return fail(400, `bans[${i}].updated_at must be a non-negative integer`)
      rows.push({ pubkey, expires_at, reason, actor, updated_at })
    }
    for (const row of rows) {
      sql.exec(
        `INSERT INTO community_bans (pubkey, banned, expires_at, reason, actor, updated_at) VALUES (?, 1, ?, ?, ?, ?)
         ON CONFLICT(pubkey) DO UPDATE SET banned = 1, expires_at = excluded.expires_at, reason = excluded.reason,
           actor = excluded.actor, updated_at = excluded.updated_at`,
        row.pubkey,
        row.expires_at,
        row.reason,
        row.actor,
        row.updated_at
      )
    }
    return json({ upserted: rows.length })
  }

  const close = async (request: Request): Promise<Response> => {
    const body = await readJson(request)
    if (body instanceof Response) return body
    if (!isRecord(body)) return fail(400, "close needs {events, digest, members, bans}")
    if (body["acceptReplaySkips"] !== undefined && typeof body["acceptReplaySkips"] !== "boolean") {
      return fail(400, "acceptReplaySkips must be a boolean")
    }
    const want = { events: body["events"], digest: body["digest"], members: body["members"], bans: body["bans"] }
    if (!isCount(want.events) || typeof want.digest !== "string" || !isCount(want.members) || !isCount(want.bans)) {
      return fail(400, "close needs {events, digest, members, bans}: three counts and the id digest")
    }
    // The group state is replayed from the rows before they are compared and before
    // the tenant can be served: a projection it re-signs shows in the digest here.
    await deps.rebuild(false)
    const got = status()
    const differences = (["events", "digest", "members", "bans"] as const)
      .filter((field) => want[field] !== got[field])
      .map((field) => ({ field, want: want[field], got: got[field] }))
    if (differences.length > 0) return fail(409, "mismatch", { differences, ...breakdown() })
    // Events the rebuild could not apply are state the tenant will not have: say so, and
    // close only when the operator, having read the log, accepts them.
    if (got.replaySkipped > 0 && body["acceptReplaySkips"] !== true) {
      return fail(409, "replay skipped", {
        replaySkipped: got.replaySkipped,
        hint: "the group state replayed from these rows skipped events (see the log); close again with acceptReplaySkips:true to accept",
      })
    }
    setPhase(sql, "closed")
    sql.exec("INSERT OR REPLACE INTO tenant_meta (k, v) VALUES (?, ?)", CLOSED_WITH_KEY, JSON.stringify(compared(got)))
    // Only now does the object write the projections its replay implies (roles, a DM's
    // channel, one a foreign export lacks): they are new state, not part of the rows compared.
    let projectionError: string | undefined
    try {
      await deps.rebuild(true)
    } catch (error) {
      projectionError = (error as Error).message
      console.error(`import: writing projections after close failed: ${projectionError}`)
    }
    const closedBody = { ...compared(got), phase: "closed", afterProjections: compared(status()) }
    if (projectionError !== undefined) {
      // The import is closed and compared; only the object's own writes failed. Not a 2xx:
      // a caller that only checks the status must not read this as a tenant ready to serve.
      return json(
        {
          ok: false,
          error: "projections failed",
          projectionError,
          hint: "the import is closed and matched; restart the object (a deploy does) to write the projections, then check status",
          ...closedBody,
        },
        500
      )
    }
    return json({ ok: true, ...closedBody })
  }

  const reopen = async (request: Request): Promise<Response> => {
    const tenant = deps.tenant()
    if (deps.reopenTenant === undefined || deps.reopenTenant !== tenant) {
      return fail(403, "this tenant cannot be reopened: RELAY_IMPORT_REOPEN is not set to it")
    }
    const body = await readJson(request)
    if (body instanceof Response) return body
    if (!isRecord(body) || body["confirm"] !== `reopen-${tenant}`) return fail(400, `reopen needs {"confirm":"reopen-${tenant}"}`)
    setPhase(sql, "open")
    sql.exec("DELETE FROM tenant_meta WHERE k = ?", CLOSED_WITH_KEY)
    deps.onWipe()
    return json(status())
  }

  return {
    async handle(request, url) {
      const route = url.pathname.slice("/__import/".length)
      if (request.method === "GET" && route === "status") return json({ ...status(), ...breakdown(), ...closedWith() })
      if (request.method !== "POST") return fail(404, "not found")
      if (route === "reopen") return reopen(request)
      const writes = new Map<string, (r: Request) => Promise<Response>>([
        ["reset", reset],
        ["events", events],
        ["members", members],
        ["bans", bans],
        [
          "backfill-git",
          async () => {
            await deps.rebuild(false)
            return json(deps.backfillGit())
          },
        ],
        ["close", close],
      ])
      const handler = writes.get(route)
      if (handler === undefined) return fail(404, "not found")
      if (getPhase(sql) === "closed") return fail(409, "closed", { phase: "closed" })
      // The loading routes begin the import: from here on the object serves nothing until
      // `close`, and a backup run in flight over the old rows is overtaken. `close` and
      // `backfill-git` do not begin one: a refused close must not take a live tenant down.
      if (LOADING_ROUTES.has(route) && !importInProgress(sql)) {
        setPhase(sql, "open")
        deps.onWipe()
      }
      return handler(request)
    },
  }
}
