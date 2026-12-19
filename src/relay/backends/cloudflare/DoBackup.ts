/**
 * Nightly backup of one tenant to R2, from the Durable Object itself.
 *
 * With `env.BACKUP` bound the object keeps a daily alarm at {@link BACKUP_HOUR_UTC}:00 UTC.
 * Each run writes, under `relay-do/<tenant>/<YYYY-MM-DD>/`:
 *
 *   events-NNNN.ndjson.gz   the events by id, at most 2000 lines and 4 MiB (uncompressed) a chunk
 *   members.json            relay_members except the owner row, sorted by pubkey
 *   bans.json               active-flag community_bans, sorted by pubkey
 *   manifest.json           buzz-school's manifest v1, written last
 *
 * A manifest names the chunks it covers, so a run that did not finish has no
 * manifest and is not a backup. In the manifest a chunk's `bytes` and `sha256`
 * are those of the uncompressed ndjson (what the door takes after a gunzip);
 * `exportedAt` is the snapshot time, the moment the run started.
 *
 * A run is cut into slices of {@link SLICE_CHUNKS} chunks, one per alarm
 * invocation, so no invocation reads or compresses a whole large tenant. The
 * cursor (the last event id written) and the totals so far live in
 * `tenant_meta`, and the ids written live in `backup_ids`: the manifest's digest
 * is taken over exactly the ids the chunks hold, even when events arrive or are
 * deleted between slices, which a fresh pass over `events` could not promise.
 * Chunk hashes are streamed line by line.
 */
import { sha256 } from "@noble/hashes/sha256"
import { bytesToHex } from "@noble/hashes/utils"
import type { SqlStorage } from "./DoSqliteStore.js"
import {
  MAX_CHUNK_BYTES,
  MAX_CHUNK_EVENTS,
  channelState,
  duplicateReplaceableCount,
  listBans,
  listMembers,
  lineOf,
  notExportedCounts,
  sha256Hex,
  spotIndexes,
  type ChunkInfo,
  type Manifest,
  type WireEvent,
} from "./DoSnapshot.js"

/** The daily run starts at this hour, UTC. */
export const BACKUP_HOUR_UTC = 8
/** Chunks one alarm invocation writes before it hands the rest to the next. */
export const SLICE_CHUNKS = 3
/** Gap between the slices of one run. */
export const SLICE_DELAY_MS = 1000
/** Wait before a failed slice is tried again. */
export const RETRY_DELAY_MS = 5 * 60 * 1000

const RUN_KEY = "backup_run"
const GENERATION_KEY = "backup_gen"

/** Thrown inside a slice when a reset (or a new run) happened while it awaited R2. */
class StaleRun extends Error {}

/** Counts the runs and resets so far. A slice that finds it changed has been overtaken. */
const generationOf = (sql: SqlStorage): number => {
  const row = sql.exec<{ v: string }>("SELECT v FROM tenant_meta WHERE k = ?", GENERATION_KEY).toArray()[0]
  return row === undefined ? 0 : Number(row.v)
}

const bumpGeneration = (sql: SqlStorage): number => {
  const next = generationOf(sql) + 1
  sql.exec("INSERT OR REPLACE INTO tenant_meta (k, v) VALUES (?, ?)", GENERATION_KEY, String(next))
  return next
}

/** After every await of a slice: the run it is writing is still the current one. */
const stillCurrent = (sql: SqlStorage, generation: number): void => {
  if (generationOf(sql) !== generation) throw new StaleRun("the backup run was reset while a slice was writing")
}

/** The part of an R2 bucket the backup uses. */
export interface BackupBucket {
  put(key: string, value: Uint8Array | string, options?: { httpMetadata?: { contentType?: string } }): Promise<unknown>
  delete(key: string): Promise<unknown>
}

/** Where a run stands; stored as JSON in `tenant_meta`. */
interface RunState {
  date: string
  snapshotAt: number
  cursor: string
  chunks: ChunkInfo[]
  events: number
  bytes: number
  maxRowBytes: number
  byKind: Record<string, number>
  done: boolean
}

export interface BackupDeps {
  readonly sql: SqlStorage
  readonly bucket: BackupBucket
  /** The tenant this object serves. */
  readonly tenant: string
  /** The relay's signing key, whose projection events the channel state is read from. */
  readonly relayPubkey: string
  /** Milliseconds since the epoch. */
  readonly now: () => number
}

/** The next {@link BACKUP_HOUR_UTC}:00 UTC strictly after `nowMs`. */
export const nextBackupTime = (nowMs: number): number => {
  const d = new Date(nowMs)
  const today = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate(), BACKUP_HOUR_UTC)
  return today > nowMs ? today : today + 24 * 60 * 60 * 1000
}

export const backupPrefix = (tenant: string, date: string): string => `relay-do/${tenant}/${date}/`

const ensureIdTable = (sql: SqlStorage): void => {
  sql.exec("CREATE TABLE IF NOT EXISTS backup_ids (id TEXT PRIMARY KEY) WITHOUT ROWID")
}

const loadRun = (sql: SqlStorage): RunState | undefined => {
  const row = sql.exec<{ v: string }>("SELECT v FROM tenant_meta WHERE k = ?", RUN_KEY).toArray()[0]
  return row === undefined ? undefined : (JSON.parse(row.v) as RunState)
}

const saveRun = (sql: SqlStorage, run: RunState): void => {
  sql.exec("INSERT OR REPLACE INTO tenant_meta (k, v) VALUES (?, ?)", RUN_KEY, JSON.stringify(run))
}

/**
 * Forget a run in progress (the events it was walking were wiped). A slice that is
 * awaiting R2 at that moment notices the new generation and writes nothing more.
 */
export const clearBackupRun = (sql: SqlStorage): number => {
  ensureIdTable(sql)
  sql.exec("DELETE FROM tenant_meta WHERE k = ?", RUN_KEY)
  sql.exec("DELETE FROM backup_ids")
  return bumpGeneration(sql)
}

const encoder = new TextEncoder()

export const gzip = async (data: Uint8Array): Promise<Uint8Array> => {
  const stream = new Blob([data]).stream().pipeThrough(new CompressionStream("gzip"))
  return new Uint8Array(await new Response(stream).arrayBuffer())
}

interface EventRow {
  id: string
  pubkey: string
  created_at: number
  kind: number
  tags: string
  content: string
  sig: string
}

const toWire = (row: EventRow): WireEvent => ({
  id: row.id,
  pubkey: row.pubkey,
  created_at: Number(row.created_at),
  kind: Number(row.kind),
  tags: JSON.parse(row.tags) as string[][],
  content: row.content,
  sig: row.sig,
})

const startRun = (sql: SqlStorage, nowMs: number): RunState => {
  clearBackupRun(sql)
  const run: RunState = {
    date: new Date(nowMs).toISOString().slice(0, 10),
    snapshotAt: Math.floor(nowMs / 1000),
    cursor: "",
    chunks: [],
    events: 0,
    bytes: 0,
    maxRowBytes: 0,
    byKind: {},
    done: false,
  }
  saveRun(sql, run)
  return run
}

/** Writes the next chunk; false when there are no events past the cursor. */
const writeChunk = async (deps: BackupDeps, run: RunState, generation: number): Promise<boolean> => {
  const { sql } = deps
  const rows = sql
    .exec<EventRow>(
      "SELECT id, pubkey, created_at, kind, tags, content, sig FROM events WHERE id > ? ORDER BY id LIMIT ?",
      run.cursor,
      MAX_CHUNK_EVENTS
    )
    .toArray()
  if (rows.length === 0) return false

  const hash = sha256.create()
  const lines: string[] = []
  const ids: string[] = []
  const byKind: Record<string, number> = {}
  let bytes = 0
  let maxRow = run.maxRowBytes
  let chunkBytes = 0
  for (const row of rows) {
    const line = lineOf(toWire(row))
    const size = encoder.encode(line).byteLength
    // The same cut as buzz-school's ChunkWriter: a line that would take the chunk over the limit starts the next.
    if (lines.length > 0 && chunkBytes + size + 1 > MAX_CHUNK_BYTES) break
    hash.update(line)
    hash.update("\n")
    lines.push(line)
    ids.push(row.id)
    byKind[String(row.kind)] = (byKind[String(row.kind)] ?? 0) + 1
    bytes += size
    chunkBytes += size + 1
    maxRow = Math.max(maxRow, size)
  }

  const body = encoder.encode(`${lines.join("\n")}\n`)
  const file = `events-${String(run.chunks.length + 1).padStart(4, "0")}.ndjson.gz`
  await deps.bucket.put(`${backupPrefix(deps.tenant, run.date)}${file}`, await gzip(body), {
    httpMetadata: { contentType: "application/gzip" },
  })
  stillCurrent(sql, generation)

  for (const id of ids) sql.exec("INSERT OR IGNORE INTO backup_ids (id) VALUES (?)", id)
  run.chunks.push({ file, events: lines.length, bytes: body.byteLength, sha256: bytesToHex(hash.digest()) })
  run.events += lines.length
  run.bytes += bytes
  run.maxRowBytes = maxRow
  for (const [kind, n] of Object.entries(byKind)) run.byKind[kind] = (run.byKind[kind] ?? 0) + n
  run.cursor = ids[ids.length - 1] as string
  saveRun(sql, run)
  return true
}

/** The manifest's digest and spot ids, from the ids the chunks hold. */
const idsSummary = (sql: SqlStorage, total: number): { digest: string; spot: string[] } => {
  const hash = sha256.create()
  let n = 0
  let after = ""
  for (;;) {
    const rows = sql.exec<{ id: string }>("SELECT id FROM backup_ids WHERE id > ? ORDER BY id LIMIT 5000", after).toArray()
    if (rows.length === 0) break
    for (const row of rows) {
      hash.update(n === 0 ? row.id : `\n${row.id}`)
      n += 1
    }
    after = (rows[rows.length - 1] as { id: string }).id
  }
  const spot = spotIndexes(total).map(
    (index) => sql.exec<{ id: string }>("SELECT id FROM backup_ids ORDER BY id LIMIT 1 OFFSET ?", index).toArray()[0]?.id as string
  )
  return { digest: bytesToHex(hash.digest()), spot }
}

const finish = async (deps: BackupDeps, run: RunState, generation: number): Promise<void> => {
  const { sql, bucket } = deps
  const prefix = backupPrefix(deps.tenant, run.date)
  const members = listMembers(sql)
  const bans = listBans(sql)
  const membersBody = JSON.stringify(members)
  const bansBody = JSON.stringify(bans)
  await bucket.put(`${prefix}members.json`, membersBody, { httpMetadata: { contentType: "application/json" } })
  stillCurrent(sql, generation)
  await bucket.put(`${prefix}bans.json`, bansBody, { httpMetadata: { contentType: "application/json" } })
  stillCurrent(sql, generation)
  const { digest, spot } = idsSummary(sql, run.events)
  const manifest: Manifest = {
    version: 1,
    tenant: deps.tenant,
    community: deps.tenant,
    exportedAt: run.snapshotAt,
    events: run.events,
    byKind: run.byKind,
    bytes: run.bytes,
    maxRowBytes: run.maxRowBytes,
    digest,
    invalid: 0,
    chunks: run.chunks,
    members: { count: members.length, sha256: sha256Hex(membersBody) },
    bans: { count: bans.length, sha256: sha256Hex(bansBody) },
    spot,
    channelState: channelState(sql, deps.relayPubkey),
    duplicateReplaceables: duplicateReplaceableCount(sql),
    notExported: notExportedCounts(sql),
  }
  // Last: its presence says every file it names was written.
  await bucket.put(`${prefix}manifest.json`, `${JSON.stringify(manifest, null, 2)}\n`, {
    httpMetadata: { contentType: "application/json" },
  })
  stillCurrent(sql, generation)
  run.done = true
  saveRun(sql, run)
  sql.exec("DELETE FROM backup_ids")
}

/**
 * One alarm invocation's work. Starts a run when none is in progress and the
 * last one finished on an earlier day; writes up to {@link SLICE_CHUNKS} chunks
 * from the cursor; writes members, bans and the manifest when no events are left.
 * Resolves whether the run is complete (the caller sets the next alarm).
 * A chunk is written to R2 before the cursor moves past it, so a failed slice
 * repeats a chunk, never skips one.
 */
export const runBackupSlice = async (deps: BackupDeps): Promise<{ done: boolean; date: string }> => {
  ensureIdTable(deps.sql)
  const nowMs = deps.now()
  const today = new Date(nowMs).toISOString().slice(0, 10)
  let run = loadRun(deps.sql)
  if (run?.done === true && run.date === today) return { done: true, date: run.date }
  try {
    if (run === undefined || run.done) {
      // The date's earlier manifest (a run a reset overtook, or yesterday's UTC date
      // rerun) goes first: a manifest never sits beside chunks of another run.
      await deps.bucket.delete(`${backupPrefix(deps.tenant, today)}manifest.json`)
      run = startRun(deps.sql, nowMs)
    }
    const generation = generationOf(deps.sql)
    for (let i = 0; i < SLICE_CHUNKS; i += 1) {
      if (!(await writeChunk(deps, run, generation))) {
        await finish(deps, run, generation)
        return { done: true, date: run.date }
      }
    }
    return { done: false, date: run.date }
  } catch (error) {
    // Overtaken by a reset: nothing of this slice is kept; the next one starts a new run.
    if (error instanceof StaleRun) {
      // The slice may have written the manifest before it noticed: take it back (best effort).
      await deps.bucket.delete(`${backupPrefix(deps.tenant, run?.date ?? today)}manifest.json`).catch((e: unknown) => {
        console.error(`backup: removing the manifest of an overtaken run failed for ${deps.tenant}: ${(e as Error).message}`)
      })
      return { done: false, date: run?.date ?? today }
    }
    throw error
  }
}
