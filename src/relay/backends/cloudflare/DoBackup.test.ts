import { createHash } from "node:crypto"
import { afterEach, beforeEach, describe, expect, test, vi } from "vite-plus/test"
import { finalizeEvent, getPublicKey } from "../../../wrappers/pure.js"
import { makeRelay, makeWorld, type MadeRelay, type TestWorld } from "../../../testing/do-relay.js"
import { BACKUP_HOUR_UTC, RETRY_DELAY_MS, SLICE_CHUNKS, SLICE_DELAY_MS, clearBackupRun, nextBackupTime } from "./DoBackup.js"
import { MAX_CHUNK_EVENTS, type Manifest } from "./DoSnapshot.js"
import worker from "./worker.js"

const sk = (n: number) => new Uint8Array(32).fill(n)
const relayOwner = sk(2)
const author = sk(3)
const admin = sk(4)
const member = sk(5)
const pk = getPublicKey
const HOST = "school.test"
const TOKEN = "t".repeat(40)
const NOON = new Date("2026-12-19T12:00:00Z")
const PREFIX = `relay-do/${HOST}/2026-12-19/`

/** An R2 stand-in that remembers what was put, in order. */
const makeBucket = () => {
  const objects = new Map<string, Uint8Array | string>()
  const order: string[] = []
  const failures: Array<(key: string) => boolean> = []
  const hooks: { afterPut?: ((key: string) => Promise<void> | void) | undefined } = {}
  return {
    objects,
    order,
    failures,
    hooks,
    put: async (key: string, value: Uint8Array | string) => {
      if (failures.some((f) => f(key))) throw new Error(`R2 put failed for ${key}`)
      objects.set(key, value)
      order.push(key)
      // R2 answers after the write; the object that asked may have moved on meanwhile.
      await hooks.afterPut?.(key)
      return {}
    },
    delete: async (key: string) => {
      objects.delete(key)
      return {}
    },
  }
}
type Bucket = ReturnType<typeof makeBucket>

const gunzip = async (data: Uint8Array): Promise<string> => {
  const stream = new Blob([data]).stream().pipeThrough(new DecompressionStream("gzip"))
  return new Response(stream).text()
}
const text = (bucket: Bucket, key: string): string => {
  const value = bucket.objects.get(key)
  if (typeof value !== "string") throw new Error(`no text object ${key}`)
  return value
}
const manifestOf = (bucket: Bucket): Manifest => JSON.parse(text(bucket, `${PREFIX}manifest.json`)) as Manifest
const sha = (data: string): string => createHash("sha256").update(data).digest("hex")

const insertFake = (made: MadeRelay, from: number, count: number): string[] => {
  const ids: string[] = []
  for (let i = from; i < from + count; i += 1) {
    const id = sha(`fake ${i}`)
    ids.push(id)
    made.sql.exec(
      "INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig, d_tag) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
      id,
      "a".repeat(64),
      1_700_000_000 + i,
      i % 3,
      JSON.stringify([["t", `n${i}`]]),
      `content ${i}`,
      "b".repeat(128),
      null
    )
  }
  return ids
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] })
  vi.setSystemTime(NOON)
})
afterEach(() => vi.useRealTimers())

const backed = (bucket: Bucket, extra: Record<string, unknown> = {}) =>
  makeRelay({ BACKUP: bucket, RELAY_OWNER_PUBKEY: pk(relayOwner), ...extra })

const settle = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 0))

/** A request that binds the tenant, as any client request does. */
const touch = (made: MadeRelay) => made.relay.fetch(new Request(`https://${HOST}/.well-known/nostr.json?name=x`))

describe("the daily alarm", () => {
  test("nextBackupTime is the next 08:00 UTC strictly after now", () => {
    expect(BACKUP_HOUR_UTC).toBe(8)
    expect(new Date(nextBackupTime(Date.parse("2026-12-19T07:59:59Z"))).toISOString()).toBe("2026-12-19T08:00:00.000Z")
    expect(new Date(nextBackupTime(Date.parse("2026-12-19T08:00:00Z"))).toISOString()).toBe("2026-12-20T08:00:00.000Z")
    expect(new Date(nextBackupTime(Date.parse("2026-12-31T23:00:00Z"))).toISOString()).toBe("2027-01-01T08:00:00.000Z")
  })

  test("with BACKUP bound, the first request that names a tenant sets it; without BACKUP none is set", async () => {
    const bucket = makeBucket()
    const made = backed(bucket)
    expect(made.alarm()).toBeNull()
    await touch(made)
    expect(made.alarm()).toBe(Date.parse("2026-12-20T08:00:00Z"))

    const plain = makeRelay({ RELAY_OWNER_PUBKEY: pk(relayOwner) })
    await touch(plain)
    expect(plain.alarm()).toBeNull()
  })

  test("NIP-11 to an unmapped host binds no tenant and sets no alarm", async () => {
    const made = backed(makeBucket())
    await made.relay.fetch(new Request(`https://${HOST}/info`))
    expect(made.alarm()).toBeNull()
  })

  test("an object that restarts over its storage knows its tenant and sets the alarm again; a new one waits for its tenant", async () => {
    const bucket = makeBucket()
    const first = backed(bucket)
    await touch(first)
    const fresh = backed(bucket)
    await settle()
    expect(fresh.alarm()).toBeNull()
    const revived = makeRelay({ BACKUP: bucket, RELAY_OWNER_PUBKEY: pk(relayOwner) }, first.sql)
    await settle()
    expect(revived.alarm()).toBe(Date.parse("2026-12-20T08:00:00Z"))
  })
})

describe("a run, in slices", () => {
  test("a tenant over several chunks takes several alarms; the manifest is written last and describes the chunks", async () => {
    const bucket = makeBucket()
    const made = backed(bucket)
    await touch(made)
    const total = MAX_CHUNK_EVENTS * SLICE_CHUNKS + 500
    const ids = insertFake(made, 0, total)
    made.sql.exec("INSERT INTO relay_members (pubkey, role, added_at) VALUES (?, ?, ?)", pk(member), "member", 7)
    made.sql.exec("INSERT INTO relay_members (pubkey, role, added_at) VALUES (?, ?, ?)", pk(admin), "admin", 8)
    made.sql.exec("INSERT INTO relay_members (pubkey, role, added_at) VALUES (?, ?, ?)", pk(author), "owner", 9)
    made.sql.exec("INSERT INTO community_bans (pubkey, banned, expires_at, reason, actor, updated_at) VALUES (?, 1, NULL, ?, ?, ?)", pk(member), "spam", pk(admin), 5)
    made.sql.exec("INSERT INTO community_bans (pubkey, banned, expires_at, reason, actor, updated_at) VALUES (?, 0, NULL, NULL, ?, ?)", pk(author), pk(admin), 6)

    // first alarm: SLICE_CHUNKS chunks, no manifest, the next slice soon
    await made.relay.alarm()
    expect(bucket.order).toEqual(Array.from({ length: SLICE_CHUNKS }, (_, i) => `${PREFIX}events-000${i + 1}.ndjson.gz`))
    expect(made.alarm()).toBe(NOON.getTime() + SLICE_DELAY_MS)

    // second alarm: the rest, then members, bans and, last, the manifest
    await made.relay.alarm()
    expect(bucket.order.slice(SLICE_CHUNKS)).toEqual([
      `${PREFIX}events-000${SLICE_CHUNKS + 1}.ndjson.gz`,
      `${PREFIX}members.json`,
      `${PREFIX}bans.json`,
      `${PREFIX}manifest.json`,
    ])
    expect(made.alarm()).toBe(Date.parse("2026-12-20T08:00:00Z"))

    const manifest = manifestOf(bucket)
    expect(manifest).toMatchObject({
      version: 1,
      tenant: HOST,
      community: HOST,
      exportedAt: Math.floor(NOON.getTime() / 1000),
      events: total,
      invalid: 0,
      digest: sha([...ids].sort().join("\n")),
    })
    expect(manifest.chunks.map((c) => c.events)).toEqual([2000, 2000, 2000, 500])
    expect(manifest.chunks.map((c) => c.file)).toEqual([1, 2, 3, 4].map((n) => `events-000${n}.ndjson.gz`))
    expect(Object.values(manifest.byKind).reduce((a, b) => a + b, 0)).toBe(total)
    expect(manifest.spot).toHaveLength(24)
    expect(manifest.spot[0]).toBe([...ids].sort()[0])
    expect(manifest.spot[manifest.spot.length - 1]).toBe([...ids].sort()[total - 1])

    // each chunk, gunzipped, is what the manifest says: size, hash, lines, in id order
    const seen: string[] = []
    for (const chunk of manifest.chunks) {
      const body = await gunzip(bucket.objects.get(`${PREFIX}${chunk.file}`) as Uint8Array)
      expect(Buffer.byteLength(body)).toBe(chunk.bytes)
      expect(sha(body)).toBe(chunk.sha256)
      const lines = body.split("\n")
      expect(lines.pop()).toBe("")
      expect(lines).toHaveLength(chunk.events)
      for (const line of lines) {
        const event = JSON.parse(line) as Record<string, unknown>
        expect(Object.keys(event)).toEqual(["id", "pubkey", "created_at", "kind", "tags", "content", "sig"])
        seen.push(event["id"] as string)
      }
    }
    expect(seen).toEqual([...ids].sort())

    // members without the owner row, bans only where banned
    const members = JSON.parse(text(bucket, `${PREFIX}members.json`)) as unknown[]
    expect(members).toEqual([pk(admin), pk(member)].sort().map((p) => ({ pubkey: p, role: p === pk(admin) ? "admin" : "member", added_at: p === pk(admin) ? 8 : 7 })))
    expect(JSON.parse(text(bucket, `${PREFIX}bans.json`))).toEqual([{ pubkey: pk(member), expires_at: null, reason: "spam", actor: pk(admin), updated_at: 5 }])
    expect(manifest.members).toEqual({ count: 2, sha256: sha(text(bucket, `${PREFIX}members.json`)) })
    expect(manifest.bans).toEqual({ count: 1, sha256: sha(text(bucket, `${PREFIX}bans.json`)) })
    expect(manifest.notExported).toMatchObject({ relay_members_owner_rows: 1, relay_invites: 0, git_repos: 0 })
  })

  test("an empty tenant still writes a manifest, and the digest of nothing", async () => {
    const bucket = makeBucket()
    const made = backed(bucket)
    await touch(made)
    await made.relay.alarm()
    expect(manifestOf(bucket)).toMatchObject({ events: 0, chunks: [], digest: sha(""), spot: [] })
    expect(bucket.order.at(-1)).toBe(`${PREFIX}manifest.json`)
  })

  test("a run that already finished today is not repeated; the next day starts a new one", async () => {
    const bucket = makeBucket()
    const made = backed(bucket)
    await touch(made)
    insertFake(made, 0, 10)
    await made.relay.alarm()
    const puts = bucket.order.length
    await made.relay.alarm()
    expect(bucket.order).toHaveLength(puts)

    vi.setSystemTime(new Date("2026-12-20T08:00:00Z"))
    await made.relay.alarm()
    expect(bucket.objects.has("relay-do/school.test/2026-12-20/manifest.json")).toBe(true)
    expect(bucket.objects.has(`${PREFIX}manifest.json`)).toBe(true)
  })

  test("the cursor lives in storage: an object that restarts between slices carries on", async () => {
    const bucket = makeBucket()
    const made = backed(bucket)
    await touch(made)
    const ids = insertFake(made, 0, MAX_CHUNK_EVENTS * SLICE_CHUNKS + 10)
    await made.relay.alarm()
    const restarted = makeRelay({ BACKUP: bucket, RELAY_OWNER_PUBKEY: pk(relayOwner) }, made.sql)
    await restarted.relay.alarm()
    const manifest = manifestOf(bucket)
    expect(manifest.events).toBe(ids.length)
    expect(manifest.chunks).toHaveLength(SLICE_CHUNKS + 1)
    expect(manifest.digest).toBe(sha([...ids].sort().join("\n")))
  })

  test("events that arrive or go between slices: the manifest describes exactly what the chunks hold", async () => {
    const bucket = makeBucket()
    const made = backed(bucket)
    await touch(made)
    const ids = insertFake(made, 0, MAX_CHUNK_EVENTS * SLICE_CHUNKS + 10)
    await made.relay.alarm()
    // one event sorts before the cursor (never exported), one after it (exported), one already exported goes away
    const sorted = [...ids].sort()
    const late = insertFake(made, 100_000, 3)
    made.sql.exec("DELETE FROM events WHERE id = ?", sorted[0])
    await made.relay.alarm()
    const manifest = manifestOf(bucket)
    const exported: string[] = []
    for (const chunk of manifest.chunks) {
      const body = await gunzip(bucket.objects.get(`${PREFIX}${chunk.file}`) as Uint8Array)
      for (const line of body.split("\n").filter(Boolean)) exported.push((JSON.parse(line) as { id: string }).id)
    }
    expect(manifest.events).toBe(exported.length)
    expect(manifest.digest).toBe(sha([...exported].sort().join("\n")))
    expect(exported).toContain(sorted[0])
    for (const id of late) expect(exported.includes(id) || id < (exported[SLICE_CHUNKS * MAX_CHUNK_EVENTS - 1] ?? "")).toBe(true)
  })

  test("a failed R2 write is retried later from the same chunk; the alarm never throws and is always re-set", async () => {
    const bucket = makeBucket()
    const made = backed(bucket)
    await touch(made)
    const ids = insertFake(made, 0, MAX_CHUNK_EVENTS + 5)
    const error = vi.spyOn(console, "error").mockImplementation(() => undefined)
    bucket.failures.push((key) => key.endsWith("events-0002.ndjson.gz"))
    await expect(made.relay.alarm()).resolves.toBeUndefined()
    expect(made.alarm()).toBe(NOON.getTime() + RETRY_DELAY_MS)
    expect(error.mock.calls.flat().join(" ")).not.toContain("content ")
    expect(bucket.objects.has(`${PREFIX}manifest.json`)).toBe(false)

    bucket.failures.length = 0
    await made.relay.alarm()
    const manifest = manifestOf(bucket)
    expect(manifest.chunks.map((c) => c.events)).toEqual([MAX_CHUNK_EVENTS, 5])
    expect(manifest.digest).toBe(sha([...ids].sort().join("\n")))
    error.mockRestore()
  })

  test("a reset while a slice waits on R2 leaves no mixed run: the next slice starts clean", async () => {
    const bucket = makeBucket()
    const made = backed(bucket)
    await touch(made)
    insertFake(made, 0, MAX_CHUNK_EVENTS + 5)
    let wiped = false
    const fresh: string[] = []
    bucket.hooks.afterPut = (key) => {
      if (wiped || !key.endsWith("events-0001.ndjson.gz")) return
      wiped = true
      // the import door's reset, in the middle of the slice's await
      made.sql.exec("DELETE FROM events")
      clearBackupRun(made.sql)
      fresh.push(...insertFake(made, 1000, 3))
    }
    await made.relay.alarm()
    // the overtaken slice wrote nothing more: no second chunk, no manifest, no ids kept
    expect(bucket.order).toEqual([`${PREFIX}events-0001.ndjson.gz`])
    expect(bucket.objects.has(`${PREFIX}manifest.json`)).toBe(false)
    expect(made.sql.exec("SELECT 1 FROM backup_ids LIMIT 1").toArray()).toHaveLength(0)
    expect(made.sql.exec("SELECT 1 FROM tenant_meta WHERE k = 'backup_run'").toArray()).toHaveLength(0)

    bucket.hooks.afterPut = undefined
    await made.relay.alarm()
    const manifest = manifestOf(bucket)
    expect(manifest.events).toBe(3)
    expect(manifest.digest).toBe(sha([...fresh].sort().join("\n")))
    expect(manifest.chunks.map((c) => c.events)).toEqual([3])
    const chunk = await gunzip(bucket.objects.get(`${PREFIX}events-0001.ndjson.gz`) as Uint8Array)
    expect(chunk.split("\n").filter(Boolean).map((l) => (JSON.parse(l) as { id: string }).id).sort()).toEqual([...fresh].sort())
  })

  test("a slice overtaken while it writes the manifest takes the manifest back", async () => {
    const bucket = makeBucket()
    const made = backed(bucket)
    await touch(made)
    insertFake(made, 0, 4)
    bucket.hooks.afterPut = (key) => {
      if (!key.endsWith("manifest.json")) return
      made.sql.exec("DELETE FROM events")
      clearBackupRun(made.sql)
    }
    await made.relay.alarm()
    expect(bucket.objects.has(`${PREFIX}manifest.json`)).toBe(false)
  })

  test("no slice runs while the import is open: the alarm is set for later and nothing is written", async () => {
    const bucket = makeBucket()
    const w = makeWorld({ ALLOWED_HOSTS: HOST, RELAY_IMPORT_TOKEN: TOKEN }, { BACKUP: bucket, RELAY_OWNER_PUBKEY: pk(relayOwner) })
    const made = w.relayOf(HOST)
    await touch(made)
    insertFake(made, 0, 4)
    made.sql.exec("INSERT OR REPLACE INTO tenant_meta (k, v) VALUES ('import_phase', 'open')")
    await made.relay.alarm()
    expect(bucket.order).toEqual([])
    expect(made.alarm()).toBe(NOON.getTime() + RETRY_DELAY_MS)
    made.sql.exec("INSERT OR REPLACE INTO tenant_meta (k, v) VALUES ('import_phase', 'closed')")
    await made.relay.alarm()
    expect(bucket.objects.has(`${PREFIX}manifest.json`)).toBe(true)
  })

  test("a run starts by deleting the date's earlier manifest, so a manifest never sits beside another run's chunks", async () => {
    const bucket = makeBucket()
    const made = backed(bucket)
    await touch(made)
    insertFake(made, 0, 4)
    await made.relay.alarm()
    expect(bucket.objects.has(`${PREFIX}manifest.json`)).toBe(true)
    // a reset wipes the run record; the next alarm of the same date starts again
    clearBackupRun(made.sql)
    insertFake(made, 10, 1)
    bucket.failures.push((key) => key.endsWith("events-0001.ndjson.gz"))
    const error = vi.spyOn(console, "error").mockImplementation(() => undefined)
    await made.relay.alarm()
    error.mockRestore()
    expect(bucket.objects.has(`${PREFIX}manifest.json`)).toBe(false)
  })

  test("reset forgets a run in progress", async () => {
    const bucket = makeBucket()
    const w: TestWorld = makeWorld({ ALLOWED_HOSTS: HOST, RELAY_IMPORT_TOKEN: TOKEN }, { BACKUP: bucket, RELAY_OWNER_PUBKEY: pk(relayOwner) })
    const made = w.relayOf(HOST)
    insertFake(made, 0, MAX_CHUNK_EVENTS * SLICE_CHUNKS + 10)
    await worker.fetch(new Request(`https://${HOST}/__import/status?tenant=${HOST}`, { headers: { authorization: `Bearer ${TOKEN}` } }), w.env)
    await made.relay.alarm()
    expect(made.sql.exec("SELECT 1 FROM backup_ids LIMIT 1").toArray()).toHaveLength(1)
    const res = await worker.fetch(
      new Request(`https://${HOST}/__import/reset?tenant=${HOST}`, {
        method: "POST",
        headers: { authorization: `Bearer ${TOKEN}` },
        body: JSON.stringify({ confirm: "wipe-this-tenant" }),
      }),
      w.env
    )
    expect(res.status).toBe(200)
    expect(made.sql.exec("SELECT 1 FROM backup_ids LIMIT 1").toArray()).toHaveLength(0)
    expect(made.sql.exec("SELECT 1 FROM tenant_meta WHERE k = 'backup_run'").toArray()).toHaveLength(0)
  })
})

describe("backup, then reset, then import through the door: an equal status", () => {
  const send = async (made: MadeRelay, signer: Uint8Array, kind: number, tags: string[][], content = "") => {
    const res = await made.relay.fetch(
      new Request(`http://${HOST}/events`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-pubkey": pk(signer) },
        body: JSON.stringify(finalizeEvent({ kind, created_at: clock++, tags, content }, signer)),
      })
    )
    const body = (await res.json()) as { accepted?: boolean; message?: string }
    expect(body.accepted, body.message).toBe(true)
  }
  let clock = Math.floor(NOON.getTime() / 1000) - 200

  // A tenant with the import token bound serves nothing while its import is open, so the
  // source data is written through the protocol with the phase set to closed, then reopened.
  const serving = (made: MadeRelay) =>
    made.sql.exec("INSERT OR REPLACE INTO tenant_meta (k, v) VALUES ('import_phase', 'closed')")
  const importing = (made: MadeRelay) => made.sql.exec("DELETE FROM tenant_meta WHERE k = 'import_phase'")

  const door = async (w: TestWorld, route: string, body?: string): Promise<Response> =>
    worker.fetch(
      new Request(`https://${HOST}/__import/${route}?tenant=${HOST}`, {
        method: body === undefined ? "GET" : "POST",
        headers: { authorization: `Bearer ${TOKEN}` },
        ...(body === undefined ? {} : { body }),
      }),
      w.env
    )
  const statusOf = async (w: TestWorld) => (await (await door(w, "status")).json()) as Record<string, unknown>

  test("equal status, and the same bytes where the status cannot see", async () => {
    const bucket = makeBucket()
    const w = makeWorld({ ALLOWED_HOSTS: HOST, RELAY_IMPORT_TOKEN: TOKEN }, { BACKUP: bucket, RELAY_OWNER_PUBKEY: pk(relayOwner) })
    const made = w.relayOf(HOST)

    // a channel with members, a repo announcement bound to it, notes, a ban and relay members
    serving(made)
    const channel = crypto.randomUUID()
    await send(made, relayOwner, 9007, [["h", channel], ["name", "course"], ["visibility", "open"]])
    await send(made, relayOwner, 9000, [["h", channel], ["p", pk(author)], ["role", "admin"]])
    await send(made, relayOwner, 9000, [["h", channel], ["p", pk(member)]])
    await send(made, author, 30617, [["d", "course"], ["name", "course"], ["buzz-channel", channel]])
    await send(made, member, 9, [["h", channel]], "hello")
    await send(made, author, 0, [], '{"name":"author"}')
    made.sql.exec("INSERT INTO relay_members (pubkey, role, added_at) VALUES (?, ?, ?)", pk(member), "member", 11)
    made.sql.exec("INSERT INTO community_bans (pubkey, banned, expires_at, reason, actor, updated_at) VALUES (?, 1, NULL, ?, ?, ?)", pk(admin), "spam", pk(relayOwner), 12)
    importing(made)
    // the ingest bound the repo when the 30617 arrived; the backfill finds it there
    expect(await (await door(w, "backfill-git", "{}")).json()).toMatchObject({ bound: [], alreadyBound: [expect.anything()], skipped: [] })

    const before = await statusOf(w)
    expect(before).toMatchObject({ phase: "open", tenant: HOST, members: 1, bans: 1, gitBindings: 1, channels: 1 })
    expect(before["events"] as number).toBeGreaterThan(6)
    expect(before["channelMembers"] as number).toBeGreaterThanOrEqual(3)
    const eventRowsBefore = made.sql.exec<{ id: string; d_tag: string | null }>("SELECT id, d_tag FROM events ORDER BY id").toArray()

    // backup (the source tenant is live: an import that was begun on it would hold the backup back)
    serving(made)
    await made.relay.alarm()
    importing(made)
    const manifest = manifestOf(bucket)
    expect(manifest).toMatchObject({ events: before["events"], digest: before["digest"], members: { count: 1 }, bans: { count: 1 } })
    // buzz-school manifest v1: every field push.ts reads is present, and the channel numbers equal status
    expect(Object.keys(manifest).sort()).toEqual(
      ["bans", "bytes", "byKind", "channelState", "chunks", "community", "digest", "duplicateReplaceables", "events", "exportedAt", "invalid", "maxRowBytes", "members", "notExported", "spot", "tenant", "version"].sort()
    )
    expect(manifest.channelState).toMatchObject({ channels: before["channels"], members: before["channelMembers"], archived: 0, hidden: 0 })
    expect(manifest.channelState.perChannel[channel]).toBeGreaterThanOrEqual(3)
    expect(manifest.channelState.attributes).toMatch(/^[0-9a-f]{64}$/)
    expect(manifest.duplicateReplaceables).toBe(0)
    expect(manifest.notExported["git_repo_names"]).toBe(before["gitBindings"])

    // reset
    expect((await door(w, "reset", JSON.stringify({ confirm: "wipe-this-tenant" }))).status).toBe(200)
    const wiped = await statusOf(w)
    expect(wiped).toMatchObject({ events: 0, members: 0, bans: 0, gitBindings: 0, channels: 0, channelMembers: 0 })

    // import what the backup holds, as the push tool does: chunks, members, bans, git backfill
    for (const chunk of manifest.chunks) {
      const body = await gunzip(bucket.objects.get(`${PREFIX}${chunk.file}`) as Uint8Array)
      const res = await door(w, "events", body)
      expect(await res.json()).toMatchObject({ inserted: chunk.events, ignored: 0, rejected: [] })
    }
    expect((await door(w, "members", text(bucket, `${PREFIX}members.json`))).status).toBe(200)
    expect((await door(w, "bans", text(bucket, `${PREFIX}bans.json`))).status).toBe(200)
    const backfill = (await (await door(w, "backfill-git", "{}")).json()) as { bound: unknown[]; alreadyBound: unknown[]; skipped: unknown[] }
    expect(backfill.bound).toHaveLength(1)
    expect(backfill.skipped).toEqual([])

    const after = await statusOf(w)
    expect(after).toEqual(before)
    expect(made.sql.exec<{ id: string; d_tag: string | null }>("SELECT id, d_tag FROM events ORDER BY id").toArray()).toEqual(eventRowsBefore)

    // the manifest's numbers close it
    const closed = await door(w, "close", JSON.stringify({ events: manifest.events, digest: manifest.digest, members: manifest.members.count, bans: manifest.bans.count }))
    expect(closed.status).toBe(200)
    expect(await closed.json()).toMatchObject({ phase: "closed" })
  })

  test("backfill-git reads group state from the imported rows, not from the object's stale memory", async () => {
    const source = makeWorld({ ALLOWED_HOSTS: HOST, RELAY_IMPORT_TOKEN: TOKEN }, { RELAY_OWNER_PUBKEY: pk(relayOwner) })
    const from = source.relayOf(HOST)
    serving(from)
    const channel = crypto.randomUUID()
    await send(from, relayOwner, 9007, [["h", channel], ["name", "course"], ["visibility", "open"]])
    await send(from, relayOwner, 9000, [["h", channel], ["p", pk(author)], ["role", "admin"]])
    await send(from, author, 30617, [["d", "course"], ["name", "course"], ["buzz-channel", channel]])
    const rows = from.sql
      .exec<{ id: string; pubkey: string; created_at: number; kind: number; tags: string; content: string; sig: string }>(
        "SELECT id, pubkey, created_at, kind, tags, content, sig FROM events"
      )
      .toArray()
    const ndjson = `${rows.map((r) => JSON.stringify({ ...r, tags: JSON.parse(r.tags) })).join("\n")}\n`

    const w = makeWorld({ ALLOWED_HOSTS: HOST, RELAY_IMPORT_TOKEN: TOKEN }, { RELAY_OWNER_PUBKEY: pk(relayOwner) })
    await door(w, "status") // the object exists, with empty group state
    expect(await (await door(w, "events", ndjson)).json()).toMatchObject({ inserted: rows.length, rejected: [] })
    expect(await statusOf(w)).toMatchObject({ gitBindings: 0, channels: 1 })
    const backfill = (await (await door(w, "backfill-git", "{}")).json()) as { bound: Array<{ repo: string }>; skipped: unknown[] }
    expect(backfill.bound.map((b) => b.repo)).toEqual(["course"])
    expect(backfill.skipped).toEqual([])
    const after = await statusOf(w)
    const original = await statusOf(source)
    expect(after).toMatchObject({ gitBindings: 1, digest: original["digest"], channels: original["channels"], channelMembers: original["channelMembers"] })
  })
})
