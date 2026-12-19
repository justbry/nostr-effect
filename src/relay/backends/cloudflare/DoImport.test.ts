import { createHash } from "node:crypto"
import { describe, expect, test, vi } from "vite-plus/test"
import { finalizeEvent, getPublicKey } from "../../../wrappers/pure.js"
import { makeRelay, makeWorld, type MadeRelay, type TestWorld } from "../../../testing/do-relay.js"
import { ADMISSION_PATH, INTERNAL_HEADER, REPO_ACCESS_PATH } from "./RelayAuthority.js"
import { MAX_IMPORT_BODY_BYTES, MIN_IMPORT_TOKEN_LENGTH, tokensEqual } from "./DoImport.js"
import { stubFor } from "./Namespace.js"
import worker from "./worker.js"

const sk = (n: number) => new Uint8Array(32).fill(n)
const relayOwner = sk(2)
const author = sk(3)
const admin = sk(4)
const member = sk(5)
const pk = getPublicKey
const HOST = "school.test"
const TOKEN = "t".repeat(40)
const EMPTY_DIGEST = createHash("sha256").update("").digest("hex")

/** buzz-school `idDigest`: sha256 of the ids sorted ascending, joined by "\n". */
const buzzDigest = (ids: string[]): string => createHash("sha256").update([...ids].sort().join("\n")).digest("hex")

/** Three fixed notes. Their ids do not depend on the signature, so the digest below is a constant. */
const fixtureEvents = () =>
  [0, 1, 2].map((i) => finalizeEvent({ kind: 1, created_at: 1_700_000_000 + i, tags: [["t", "fixture"]], content: `note ${i}` }, sk(9)))
const FIXTURE_DIGEST = "8dc577b15c3ed9ea3244dc2d06e6644eede3b997d9d16ec911fc5ad98dcf7703"

const ndjson = (events: unknown[]): string => `${events.map((e) => JSON.stringify(e)).join("\n")}\n`

const world = (env: Record<string, unknown> = {}, relayEnv: Record<string, unknown> = {}): TestWorld =>
  makeWorld({ ALLOWED_HOSTS: HOST, RELAY_IMPORT_TOKEN: TOKEN, ...env }, { RELAY_OWNER_PUBKEY: pk(relayOwner), ...relayEnv })

interface DoorOptions {
  method?: string
  body?: string
  token?: string | null
  tenant?: string | null
  headers?: Record<string, string>
  host?: string
}

const call = (w: TestWorld, route: string, o: DoorOptions = {}): Promise<Response> => {
  const headers = new Headers(o.headers)
  if (o.token !== null) headers.set("authorization", `Bearer ${o.token ?? TOKEN}`)
  const tenant = o.tenant === null ? "" : `?tenant=${o.tenant ?? HOST}`
  return worker.fetch(
    new Request(`https://${o.host ?? HOST}/__import/${route}${tenant}`, {
      method: o.method ?? (o.body === undefined ? "GET" : "POST"),
      headers,
      ...(o.body === undefined ? {} : { body: o.body }),
    }),
    w.env
  )
}

const ok = async <T = Record<string, unknown>>(res: Response): Promise<T> => {
  expect(res.status).toBe(200)
  return (await res.json()) as T
}

const status = async (w: TestWorld) => ok<Record<string, unknown>>(await call(w, "status"))
const post = (w: TestWorld, route: string, body: unknown, o: DoorOptions = {}) =>
  call(w, route, { ...o, method: "POST", body: typeof body === "string" ? body : JSON.stringify(body) })

describe("the door is shut without a token", () => {
  test("RELAY_IMPORT_TOKEN unset: 404, even with a bearer", async () => {
    const w = world({ RELAY_IMPORT_TOKEN: undefined })
    expect((await call(w, "status")).status).toBe(404)
    expect((await post(w, "reset", { confirm: "wipe-this-tenant" })).status).toBe(404)
    expect(w.seen).toEqual([])
  })

  test(`a token under ${MIN_IMPORT_TOKEN_LENGTH} characters: 404`, async () => {
    const short = "s".repeat(MIN_IMPORT_TOKEN_LENGTH - 1)
    const w = world({ RELAY_IMPORT_TOKEN: short })
    expect((await call(w, "status", { token: short })).status).toBe(404)
    const exact = "e".repeat(MIN_IMPORT_TOKEN_LENGTH)
    expect((await call(world({ RELAY_IMPORT_TOKEN: exact }), "status", { token: exact })).status).toBe(200)
  })

  test("a missing, malformed or wrong bearer: 401, and no object is touched", async () => {
    const w = world()
    expect((await call(w, "status", { token: null })).status).toBe(401)
    expect((await call(w, "status", { token: "t".repeat(39) })).status).toBe(401)
    expect((await call(w, "status", { token: "T".repeat(40) })).status).toBe(401)
    expect((await call(w, "status", { token: null, headers: { authorization: `Basic ${TOKEN}` } })).status).toBe(401)
    expect((await post(w, "reset", { confirm: "wipe-this-tenant" }, { token: "x".repeat(40) })).status).toBe(401)
    expect(w.seen).toEqual([])
  })

  test("the comparison is on equal-length digests, not on the strings", () => {
    expect(tokensEqual(TOKEN, TOKEN)).toBe(true)
    expect(tokensEqual(TOKEN, `${TOKEN}x`)).toBe(false)
    expect(tokensEqual("", TOKEN)).toBe(false)
  })
})

describe("the tenant", () => {
  test("is required, and must be in ALLOWED_HOSTS", async () => {
    const w = world()
    expect((await call(w, "status", { tenant: null })).status).toBe(400)
    expect((await call(w, "status", { tenant: "evil.test" })).status).toBe(404)
    expect(w.seen).toEqual([])
    // Without ALLOWED_HOSTS every host is a tenant to the Worker; the door still names none.
    expect((await call(world({ ALLOWED_HOSTS: undefined }), "status")).status).toBe(404)
  })

  test("the door answers on any request host, before ALLOWED_HOSTS is consulted", async () => {
    const w = world()
    expect((await call(w, "status", { host: "elsewhere.test" })).status).toBe(200)
    expect((await call(w, "status", { host: "elsewhere.test", token: null })).status).toBe(401)
  })

  test("an unknown route is 404 and a client-sent internal marker is replaced by the Worker's", async () => {
    const w = world()
    expect((await call(w, "nope")).status).toBe(404)
    expect((await call(w, "constructor", { method: "POST", body: "{}" })).status).toBe(404)
    const before = w.seen.length
    await call(w, "status", { headers: { [INTERNAL_HEADER]: "evil", "x-relay-unmapped": "1" } })
    const sent = w.seen.slice(before)[0]
    expect(sent?.request.headers.get(INTERNAL_HEADER)).toBe("import")
    expect(sent?.request.headers.get("x-relay-unmapped")).toBeNull()
    // the object checks the token again, so the bearer travels with the marker
    expect(sent?.request.headers.get("authorization")).toBe(`Bearer ${TOKEN}`)
    expect(sent?.request.url).toBe(`https://${HOST}/__import/status`)
  })

  test("a request that reaches the object without the marker is not answered", async () => {
    const w = world()
    await status(w)
    const res = await w.relayOf(HOST).relay.fetch(new Request(`https://${HOST}/__import/status`))
    expect(res.status).toBe(404)
  })
})

describe("status", () => {
  test("an empty tenant: open, zeros, the digest of nothing", async () => {
    const w = world()
    expect(await status(w)).toEqual({
      phase: "open",
      tenant: HOST,
      events: 0,
      digest: EMPTY_DIGEST,
      members: 0,
      bans: 0,
      gitBindings: 0,
      gitRepos: 0,
      replaySkipped: 0,
      replaySeeded: 0,
      channels: 0,
      channelMembers: 0,
      byKind: {},
      perChannel: {},
    })
  })

  test("the digest is buzz-school's formula, and matches a fixed fixture", async () => {
    const events = fixtureEvents()
    expect(buzzDigest(events.map((e) => e.id))).toBe(FIXTURE_DIGEST)
    const w = world()
    const result = await ok<{ inserted: number }>(await post(w, "events", ndjson(events)))
    expect(result.inserted).toBe(3)
    const s = await status(w)
    expect(s["events"]).toBe(3)
    expect(s["digest"]).toBe(FIXTURE_DIGEST)
  })

  test("the digest does not depend on insertion order or chunking", async () => {
    const events = fixtureEvents()
    const w = world()
    await post(w, "events", ndjson([events[2]]))
    await post(w, "events", ndjson([events[0], events[1]]))
    expect((await status(w))["digest"]).toBe(FIXTURE_DIGEST)
  })

  test("a tenant with more ids than one digest page is still digested whole", async () => {
    const w = world()
    const made = w.relayOf(HOST)
    await status(w)
    const ids: string[] = []
    for (let i = 0; i < 5200; i += 1) {
      const id = createHash("sha256").update(`bulk ${i}`).digest("hex")
      ids.push(id)
      made.sql.exec(
        "INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig, d_tag) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        id,
        "a".repeat(64),
        1,
        1,
        "[]",
        "",
        "b".repeat(128),
        null
      )
    }
    const s = await status(w)
    expect(s["events"]).toBe(5200)
    expect(s["digest"]).toBe(buzzDigest(ids))
  })
})

describe("events", () => {
  test("inserted, ignored (already there) and rejected, each by reason", async () => {
    const [a, b, c] = fixtureEvents() as [ReturnType<typeof finalizeEvent>, ReturnType<typeof finalizeEvent>, ReturnType<typeof finalizeEvent>]
    const w = world()
    await post(w, "events", ndjson([a]))
    const badSig = { ...b, sig: "0".repeat(128) }
    const badId = { ...c, content: "changed after signing" }
    const lines = [JSON.stringify(a), JSON.stringify(b), JSON.stringify(badSig), JSON.stringify(badId), "not json", JSON.stringify({ ...c, id: "XYZ" })].join("\n")
    const result = await ok<{ inserted: number; ignored: number; rejected: Array<{ id: string; why: string }> }>(await post(w, "events", lines))
    expect(result.inserted).toBe(1)
    expect(result.ignored).toBe(1)
    expect(result.rejected).toEqual([
      { id: b.id, why: "signature does not verify" },
      { id: c.id, why: "id is not the hash of the event" },
      { id: "line:5", why: "not JSON" },
      { id: "XYZ", why: "id is not 64 lowercase hex" },
    ])
    expect((await status(w))["events"]).toBe(2)
  })

  test("a replaceable event is stored raw: both versions stay, no replacement", async () => {
    const w = world()
    const v1 = finalizeEvent({ kind: 0, created_at: 1_700_000_000, tags: [], content: '{"name":"old"}' }, sk(9))
    const v2 = finalizeEvent({ kind: 0, created_at: 1_700_000_100, tags: [], content: '{"name":"new"}' }, sk(9))
    const r = await ok<{ inserted: number }>(await post(w, "events", ndjson([v2, v1])))
    expect(r.inserted).toBe(2)
    expect((await status(w))["events"]).toBe(2)
  })

  test("d_tag is filled for parameterized replaceable kinds, null for the rest", async () => {
    const w = world()
    const article = finalizeEvent({ kind: 30023, created_at: 1_700_000_000, tags: [["d", "post-1"]], content: "x" }, sk(9))
    const noD = finalizeEvent({ kind: 30023, created_at: 1_700_000_001, tags: [], content: "y" }, sk(9))
    const note = finalizeEvent({ kind: 1, created_at: 1_700_000_002, tags: [["d", "ignored"]], content: "z" }, sk(9))
    await post(w, "events", ndjson([article, noD, note]))
    const rows = w.relayOf(HOST).sql.exec<{ id: string; d_tag: string | null }>("SELECT id, d_tag FROM events").toArray()
    const dOf = (id: string) => rows.find((r) => r.id === id)?.d_tag
    expect(dOf(article.id)).toBe("post-1")
    expect(dOf(noD.id)).toBe("")
    expect(dOf(note.id)).toBeNull()
  })

  test("imported rows answer the relay's own queries (d_tag index) like stored ones", async () => {
    const w = world()
    const article = finalizeEvent({ kind: 30023, created_at: 1_700_000_000, tags: [["d", "post-1"]], content: "x" }, sk(9))
    await post(w, "events", ndjson([article]))
    // an open import serves nothing: the same query is refused until the door closes
    const refused = await w.relayOf(HOST).relay.fetch(
      new Request(`http://${HOST}/query`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-pubkey": pk(relayOwner) },
        body: JSON.stringify({ kinds: [30023], "#d": ["post-1"] }),
      })
    )
    expect(refused.status).toBe(503)
    await ok(await post(w, "close", { events: 1, digest: buzzDigest([article.id]), members: 0, bans: 0 }))
    const res = await w.relayOf(HOST).relay.fetch(
      new Request(`http://${HOST}/query`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-pubkey": pk(relayOwner) },
        body: JSON.stringify({ kinds: [30023], "#d": ["post-1"] }),
      })
    )
    const body = (await res.json()) as { events?: Array<{ id: string }> } | Array<{ id: string }>
    const events = Array.isArray(body) ? body : (body.events ?? [])
    expect(events.map((e) => e.id)).toEqual([article.id])
  })

  test("limits: 2000 lines, 4 MiB", async () => {
    const w = world()
    const lines = Array.from({ length: 2001 }, (_, i) => JSON.stringify({ n: i })).join("\n")
    expect((await post(w, "events", lines)).status).toBe(413)
    expect((await post(w, "events", "x".repeat(MAX_IMPORT_BODY_BYTES + 1))).status).toBe(413)
    const exactly2000 = Array.from({ length: 2000 }, (_, i) => JSON.stringify({ n: i })).join("\n")
    const res = await ok<{ rejected: unknown[] }>(await post(w, "events", exactly2000))
    expect(res.rejected).toHaveLength(2000)
  })

  test("a row over the Durable Object row limit is rejected, not stored", async () => {
    const w = world()
    const big = finalizeEvent({ kind: 1, created_at: 1_700_000_000, tags: [], content: "x".repeat(1_950_000) }, sk(9))
    const res = await ok<{ inserted: number; rejected: Array<{ id: string }> }>(await post(w, "events", ndjson([big]), {}))
    expect(res.inserted).toBe(0)
    expect(res.rejected.map((r) => r.id)).toEqual([big.id])
  })
})

describe("members and bans", () => {
  test("members upsert; an owner row refuses the whole request", async () => {
    const w = world()
    const m = { pubkey: pk(member), role: "member", added_at: 1_700_000_000 }
    expect(await ok(await post(w, "members", [m, { pubkey: pk(admin), role: "admin", added_at: 5 }]))).toEqual({ upserted: 2 })
    expect((await status(w))["members"]).toBe(2)
    // upsert: same key, new role
    await ok(await post(w, "members", [{ ...m, role: "admin", added_at: 9 }]))
    expect((await status(w))["members"]).toBe(2)
    const row = w.relayOf(HOST).sql.exec<{ role: string; added_at: number }>("SELECT role, added_at FROM relay_members WHERE pubkey = ?", pk(member)).toArray()[0]
    expect(row).toEqual({ role: "admin", added_at: 9 })

    const owner = await post(w, "members", [{ pubkey: pk(author), role: "member", added_at: 1 }, { pubkey: pk(author), role: "owner", added_at: 1 }])
    expect(owner.status).toBe(400)
    const ownerKey = await post(w, "members", [{ pubkey: pk(relayOwner), role: "member", added_at: 1 }])
    expect(ownerKey.status).toBe(400)
    // nothing from the refused requests was written
    expect((await status(w))["members"]).toBe(2)
    expect((await post(w, "members", [{ pubkey: "nope", role: "member", added_at: 1 }])).status).toBe(400)
    expect((await post(w, "members", { not: "an array" })).status).toBe(400)
  })

  test("bans upsert into community_bans and count as active-flag rows", async () => {
    const w = world()
    const ban = { pubkey: pk(member), expires_at: null, reason: "spam", actor: pk(relayOwner), updated_at: 1_700_000_000 }
    expect(await ok(await post(w, "bans", [ban, { ...ban, pubkey: pk(admin), expires_at: 1_700_099_999, reason: null }]))).toEqual({ upserted: 2 })
    expect((await status(w))["bans"]).toBe(2)
    await post(w, "bans", [{ ...ban, reason: "again" }])
    expect((await status(w))["bans"]).toBe(2)
    const row = w.relayOf(HOST).sql.exec<{ banned: number; reason: string }>("SELECT banned, reason FROM community_bans WHERE pubkey = ?", pk(member)).toArray()[0]
    expect(row).toEqual({ banned: 1, reason: "again" })
    expect((await post(w, "bans", [{ ...ban, actor: "short" }])).status).toBe(400)
    expect((await post(w, "bans", [{ ...ban, expires_at: "soon" }])).status).toBe(400)
  })
})

describe("reset", () => {
  test("needs the confirmation, wipes events and derived tables, keeps the relay's own key", async () => {
    // no RELAY_PRIVATE_KEY: the object generates its own and stores it in relay_meta
    const w = world({}, { RELAY_PRIVATE_KEY: undefined })
    const made = w.relayOf(HOST)
    await post(w, "events", ndjson(fixtureEvents()))
    await post(w, "members", [{ pubkey: pk(member), role: "member", added_at: 1 }])
    await post(w, "bans", [{ pubkey: pk(admin), expires_at: null, reason: null, actor: pk(relayOwner), updated_at: 1 }])
    made.sql.exec("INSERT INTO git_repos (owner, d, channel, created) VALUES (?, ?, ?, ?)", pk(author), "course", "c", 1)
    made.sql.exec("INSERT INTO git_repo_names (d, owner, created) VALUES (?, ?, ?)", "course", pk(author), 1)
    const keyBefore = made.sql.exec<{ value: string }>("SELECT value FROM relay_meta WHERE key = 'relay_private_key'").toArray()
    expect(keyBefore).toHaveLength(1)

    expect((await post(w, "reset", {})).status).toBe(400)
    expect((await post(w, "reset", { confirm: "wipe" })).status).toBe(400)
    expect((await status(w))["events"]).toBe(3)

    const result = await ok<{ ok: boolean; wiped: Record<string, number> }>(await post(w, "reset", { confirm: "wipe-this-tenant" }))
    expect(result.wiped).toMatchObject({ events: 3, relay_members: 1, community_bans: 1, git_repos: 1, git_repo_names: 1 })
    expect(await status(w)).toMatchObject({ phase: "open", events: 0, digest: EMPTY_DIGEST, members: 0, bans: 0, gitBindings: 0 })
    expect(made.sql.exec("SELECT value FROM relay_meta WHERE key = 'relay_private_key'").toArray()).toEqual(keyBefore)
    // the tenant binding survives, so the object still knows whose it is
    expect((await status(w))["tenant"]).toBe(HOST)
  })
})

describe("close, and the phase after it", () => {
  const loaded = async () => {
    const w = world()
    await post(w, "events", ndjson(fixtureEvents()))
    await post(w, "members", [{ pubkey: pk(member), role: "member", added_at: 1 }])
    await post(w, "bans", [{ pubkey: pk(admin), expires_at: null, reason: null, actor: pk(relayOwner), updated_at: 1 }])
    return w
  }
  const want = { events: 3, digest: FIXTURE_DIGEST, members: 1, bans: 1 }

  test("close refuses every mismatch with the differences, and stays open", async () => {
    const w = await loaded()
    const res = await post(w, "close", { events: 2, digest: "0".repeat(64), members: 1, bans: 5 })
    expect(res.status).toBe(409)
    expect(await res.json()).toEqual({
      error: "mismatch",
      byKind: { "1": 3 },
      perChannel: {},
      differences: [
        { field: "events", want: 2, got: 3 },
        { field: "digest", want: "0".repeat(64), got: FIXTURE_DIGEST },
        { field: "bans", want: 5, got: 1 },
      ],
    })
    expect((await status(w))["phase"]).toBe("open")
    for (const key of Object.keys(want)) {
      const partial = { ...want, [key]: key === "digest" ? "f".repeat(64) : 99 }
      expect((await post(w, "close", partial)).status).toBe(409)
    }
    expect((await status(w))["phase"]).toBe("open")
  })

  test("close needs all four values", async () => {
    const w = await loaded()
    expect((await post(w, "close", {})).status).toBe(400)
    expect((await post(w, "close", { events: 3, digest: FIXTURE_DIGEST, members: 1 })).status).toBe(400)
    expect((await post(w, "close", { ...want, events: "3" })).status).toBe(400)
    expect((await status(w))["phase"]).toBe("open")
  })

  test("a matching close answers 200 with the status, and every write then answers 409", async () => {
    const w = await loaded()
    expect(await ok(await post(w, "close", want))).toMatchObject({ phase: "closed", ...want })
    const fresh = fixtureEvents()[0]
    for (const [route, body] of [
      ["reset", { confirm: "wipe-this-tenant" }],
      ["events", ndjson([fresh])],
      ["members", []],
      ["bans", []],
      ["backfill-git", {}],
      ["close", want],
    ] as const) {
      const res = await post(w, route, body)
      expect(res.status, route).toBe(409)
      expect(await res.json(), route).toEqual({ error: "closed", phase: "closed" })
    }
    // nothing changed, and status still answers
    expect(await status(w)).toMatchObject({ phase: "closed", ...want })
  })

  test("reopen needs RELAY_IMPORT_REOPEN to equal the tenant, and the confirmation", async () => {
    const w = await loaded()
    await post(w, "close", want)
    expect((await post(w, "reopen", { confirm: `reopen-${HOST}` })).status).toBe(403)
    expect((await status(w))["phase"]).toBe("closed")

    const other = world({}, { RELAY_IMPORT_REOPEN: "other.test" })
    await post(other, "events", ndjson(fixtureEvents()))
    await post(other, "close", { events: 3, digest: FIXTURE_DIGEST, members: 0, bans: 0 })
    expect((await post(other, "reopen", { confirm: `reopen-${HOST}` })).status).toBe(403)

    const reopenable = world({}, { RELAY_IMPORT_REOPEN: HOST })
    await post(reopenable, "events", ndjson(fixtureEvents()))
    await post(reopenable, "close", { events: 3, digest: FIXTURE_DIGEST, members: 0, bans: 0 })
    expect((await status(reopenable))["phase"]).toBe("closed")
    expect((await post(reopenable, "reopen", { confirm: "reopen" })).status).toBe(400)
    expect((await post(reopenable, "reopen", { confirm: `reopen-${HOST}` })).status).toBe(200)
    expect((await status(reopenable))["phase"]).toBe("open")
    expect((await post(reopenable, "events", ndjson([fixtureEvents()[0]]))).status).toBe(200)
  })

  test("the phase is stored, not remembered: a new object over the same storage is still closed", async () => {
    const w = await loaded()
    await post(w, "close", want)
    const made = w.relayOf(HOST)
    const again = makeRelay({ RELAY_OWNER_PUBKEY: pk(relayOwner), RELAY_IMPORT_TOKEN: TOKEN }, made.sql)
    const res = await again.relay.fetch(
      new Request(`https://${HOST}/__import/status`, { headers: { [INTERNAL_HEADER]: "import", authorization: `Bearer ${TOKEN}` } })
    )
    expect(await res.json()).toMatchObject({ phase: "closed" })
  })
})

describe("the object does not trust the marker alone", () => {
  /** The Worker's own call: the stub of the tenant, no door in front of it. */
  const raw = (w: TestWorld, headers: Record<string, string>): Promise<Response> =>
    stubFor(w.env, HOST).fetch(new Request(`https://${HOST}/__import/status`, { headers }))

  test("no token bound at the object: the marker and a bearer still get 404", async () => {
    const w = world({}, { RELAY_IMPORT_TOKEN: undefined })
    expect((await raw(w, { [INTERNAL_HEADER]: "import", authorization: `Bearer ${TOKEN}` })).status).toBe(404)
    expect((await raw(w, { [INTERNAL_HEADER]: "import" })).status).toBe(404)
  })

  test("a token under the minimum is not a token", async () => {
    const short = "s".repeat(MIN_IMPORT_TOKEN_LENGTH - 1)
    const w = world({}, { RELAY_IMPORT_TOKEN: short })
    expect((await raw(w, { [INTERNAL_HEADER]: "import", authorization: `Bearer ${short}` })).status).toBe(404)
  })

  test("the marker without a bearer, or with the wrong one, gets 404", async () => {
    const w = world()
    expect((await raw(w, { [INTERNAL_HEADER]: "import" })).status).toBe(404)
    expect((await raw(w, { [INTERNAL_HEADER]: "import", authorization: `Bearer ${"x".repeat(40)}` })).status).toBe(404)
    expect((await raw(w, { [INTERNAL_HEADER]: "import", authorization: TOKEN })).status).toBe(404)
  })

  test("the right bearer without the import marker gets 404, and so does another marker's value", async () => {
    const w = world()
    expect((await raw(w, { authorization: `Bearer ${TOKEN}` })).status).toBe(404)
    expect((await raw(w, { [INTERNAL_HEADER]: "admission", authorization: `Bearer ${TOKEN}` })).status).toBe(404)
  })

  test("the marker and the right bearer answer", async () => {
    const w = world()
    const res = await raw(w, { [INTERNAL_HEADER]: "import", authorization: `Bearer ${TOKEN}` })
    expect(res.status).toBe(200)
    expect(await res.json()).toMatchObject({ phase: "open", tenant: HOST })
  })

  test("a refused call binds no tenant and creates nothing", async () => {
    const w = world({}, { RELAY_IMPORT_TOKEN: undefined })
    await raw(w, { [INTERNAL_HEADER]: "import", authorization: `Bearer ${TOKEN}` })
    expect(w.relayOf(HOST).sql.exec("SELECT 1 FROM tenant_meta WHERE k = 'tenant'").toArray()).toEqual([])
  })
})

describe("an imported private channel", () => {
  const outsider = sk(8)
  const at = (n: number) => 1_700_000_000 + n
  const query = (made: MadeRelay, signer: Uint8Array, channel: string) =>
    made.relay.fetch(
      new Request(`http://${HOST}/query`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-pubkey": pk(signer) },
        body: JSON.stringify({ kinds: [9], "#h": [channel] }),
      })
    )
  const idsOf = async (res: Response): Promise<string[]> => {
    const body = (await res.json()) as { events?: Array<{ id: string }> } | Array<{ id: string }>
    return (Array.isArray(body) ? body : (body.events ?? [])).map((e) => e.id)
  }

  /**
   * A private channel as a live relay holds it, exported: the group events, the
   * relay-signed projection rows, and a message by a member. The source object
   * serves while its import phase is closed, like any live relay.
   */
  const fixture = async () => {
    const source = world()
    const made = source.relayOf(HOST)
    made.sql.exec("INSERT OR REPLACE INTO tenant_meta (k, v) VALUES ('import_phase', 'closed')")
    const channel = crypto.randomUUID()
    const base = Math.floor(Date.now() / 1000) - 100
    const send = async (signer: Uint8Array, kind: number, tags: string[][], content: string, n: number) => {
      const res = await made.relay.fetch(
        new Request(`http://${HOST}/events`, {
          method: "POST",
          headers: { "content-type": "application/json", "x-pubkey": pk(signer) },
          body: JSON.stringify(finalizeEvent({ kind, created_at: base + n, tags, content }, signer)),
        })
      )
      const body = (await res.json()) as { accepted?: boolean; message?: string }
      expect(body.accepted, body.message).toBe(true)
    }
    await send(relayOwner, 9007, [["h", channel], ["name", "secret"], ["visibility", "private"]], "", 1)
    await send(relayOwner, 9000, [["h", channel], ["p", pk(member)]], "", 2)
    await send(member, 9, [["h", channel]], "private words", 3)
    const rows = made.sql
      .exec<{ id: string; pubkey: string; created_at: number; kind: number; tags: string; content: string; sig: string }>(
        "SELECT id, pubkey, created_at, kind, tags, content, sig FROM events"
      )
      .toArray()
    const message = rows.find((r) => r.kind === 9)
    if (message === undefined) throw new Error("no message")
    return {
      channel,
      lines: ndjson(rows.map((r) => ({ ...r, tags: JSON.parse(r.tags) }))),
      count: rows.length,
      digest: buzzDigest(rows.map((r) => r.id)),
      messageId: message.id,
    }
  }

  test("nobody reads it while the import is open; after close only its members do", async () => {
    const { channel, lines, count, digest, messageId } = await fixture()
    const w = world()
    await ok(await post(w, "events", lines))
    const made = w.relayOf(HOST)

    // open: the rows are there but the engine has not seen the group; nobody is served
    expect((await query(made, outsider, channel)).status).toBe(503)
    expect((await query(made, member, channel)).status).toBe(503)
    expect(
      (await made.relay.fetch(new Request(`http://${HOST}/count`, { method: "POST", headers: { "x-pubkey": pk(outsider) }, body: "{}" }))).status
    ).toBe(503)

    await ok(await post(w, "close", { events: count, digest, members: 0, bans: 0 }))

    // closed: group state is rebuilt from the rows, so the outsider is out and the member is in
    expect(await idsOf(await query(made, outsider, channel))).toEqual([])
    expect(await idsOf(await query(made, member, channel))).toEqual([messageId])
  })

  test("a message of a group the engine does not know is not readable by a stranger", async () => {
    const w = world()
    const made = w.relayOf(HOST)
    const channel = crypto.randomUUID()
    const orphan = finalizeEvent({ kind: 9, created_at: at(5), tags: [["h", channel]], content: "no group event" }, member)
    await ok(await post(w, "events", ndjson([orphan])))
    await ok(await post(w, "close", { events: 1, digest: buzzDigest([orphan.id]), members: 0, bans: 0 }))
    expect(await idsOf(await query(made, outsider, channel))).toEqual([])
  })
})

describe("an open import serves only static NIP-11 and preflights", () => {
  test("HTTP routes answer 503; NIP-11 and OPTIONS still answer", async () => {
    const w = world()
    const made = w.relayOf(HOST)
    await ok(await post(w, "events", ndjson(fixtureEvents())))
    const get = (path: string, init: RequestInit = {}) => made.relay.fetch(new Request(`https://${HOST}${path}`, init))
    expect((await get("/.well-known/nostr.json?name=x")).status).toBe(503)
    expect((await get("/events", { method: "POST", body: "{}" })).status).toBe(503)
    expect((await get("/info")).status).toBe(200)
    expect((await get("/", { headers: { accept: "application/nostr+json" } })).status).toBe(200)
    expect((await get("/", { method: "OPTIONS" })).status).toBe(204)
  })

  test("a tenant the door never wrote to is served even with the token bound; the first write opens the gate", async () => {
    const w = world()
    const made = w.relayOf(HOST)
    const nip05 = () => made.relay.fetch(new Request(`https://${HOST}/.well-known/nostr.json?name=x`))
    expect((await nip05()).status).not.toBe(503)
    await status(w) // a read does not begin an import
    expect((await nip05()).status).not.toBe(503)
    await ok(await post(w, "events", ndjson(fixtureEvents())))
    expect((await nip05()).status).toBe(503)
  })

  test("an import left open stays shut when the token is unbound: re-binding it is how it is closed", async () => {
    const w = world({}, { RELAY_IMPORT_TOKEN: undefined })
    const made = w.relayOf(HOST)
    made.sql.exec("INSERT OR REPLACE INTO tenant_meta (k, v) VALUES ('import_phase', 'open')")
    expect((await made.relay.fetch(new Request(`https://${HOST}/.well-known/nostr.json?name=x`))).status).toBe(503)
  })

  test("a refused close or a backfill does not begin an import on a live tenant", async () => {
    const w = world()
    const made = w.relayOf(HOST)
    expect((await post(w, "close", { events: 5, digest: "0".repeat(64), members: 0, bans: 0 })).status).toBe(409)
    await ok(await post(w, "backfill-git", {}))
    expect((await made.relay.fetch(new Request(`https://${HOST}/.well-known/nostr.json?name=x`))).status).not.toBe(503)
  })

  test("the Worker's admission and repo-access questions are refused while the import is open", async () => {
    const w = world()
    await ok(await post(w, "events", ndjson(fixtureEvents())))
    for (const path of [ADMISSION_PATH, REPO_ACCESS_PATH]) {
      const res = await stubFor(w.env, HOST).fetch(
        new Request(`https://${HOST}${path}`, { method: "POST", headers: { [INTERNAL_HEADER]: "admission" }, body: "{}" })
      )
      expect(res.status).toBe(503)
    }
  })
})

describe("status counts", () => {
  test("gitBindings counts git_repo_names (what buzz-school compares); gitRepos counts git_repos", async () => {
    const w = world()
    const made = w.relayOf(HOST)
    made.sql.exec("INSERT INTO git_repo_names (d, owner, created) VALUES (?, ?, ?)", "alpha", pk(author), 1)
    made.sql.exec("INSERT INTO git_repo_names (d, owner, created) VALUES (?, ?, ?)", "beta", pk(author), 2)
    made.sql.exec("INSERT INTO git_repos (owner, d, channel, created) VALUES (?, ?, ?, ?)", pk(author), "alpha", "c1", 1)
    expect(await status(w)).toMatchObject({ gitBindings: 2, gitRepos: 1 })
  })
})

describe("close and events the group replay could not apply", () => {
  /** A group created twice: the engine refuses the second creation when it replays. */
  const duplicateCreate = () => {
    const channel = crypto.randomUUID()
    const at = Math.floor(Date.now() / 1000) - 100
    const tags = [["h", channel], ["name", "twice"], ["visibility", "private"]]
    return [
      finalizeEvent({ kind: 9007, created_at: at, tags, content: "" }, relayOwner),
      finalizeEvent({ kind: 9007, created_at: at + 1, tags, content: "again" }, relayOwner),
    ]
  }

  test("status reports the skip; close refuses until it is accepted", async () => {
    const events = duplicateCreate()
    const w = world()
    await ok(await post(w, "events", ndjson(events)))
    // the replay signs the projections of the group these rows lack: take the numbers after it
    await ok(await post(w, "backfill-git", {}))
    const settled = await status(w)
    const want = { events: settled["events"], digest: settled["digest"], members: 0, bans: 0 }
    // close replays group state before it compares; the refusal names the count
    const refused = await post(w, "close", want)
    expect(refused.status).toBe(409)
    expect(await refused.json()).toMatchObject({ error: "replay skipped", replaySkipped: 1 })
    expect(await status(w)).toMatchObject({ phase: "open", replaySkipped: 1 })

    expect((await post(w, "close", { ...want, acceptReplaySkips: "yes" })).status).toBe(400)
    const accepted = await post(w, "close", { ...want, acceptReplaySkips: true })
    expect(accepted.status).toBe(200)
    expect(await accepted.json()).toMatchObject({ phase: "closed", replaySkipped: 1 })
  })

  test("a mismatch is still the first refusal, and a clean replay needs no flag", async () => {
    const events = duplicateCreate()
    const w = world()
    await ok(await post(w, "events", ndjson(events)))
    const res = await post(w, "close", { events: 99, digest: "0".repeat(64), members: 0, bans: 0, acceptReplaySkips: true })
    expect(res.status).toBe(409)
    expect(await res.json()).toMatchObject({ error: "mismatch" })

    const clean = world()
    await ok(await post(clean, "events", ndjson(fixtureEvents())))
    await ok(await post(clean, "close", { events: 3, digest: FIXTURE_DIGEST, members: 0, bans: 0 }))
  })
})

describe("close against an export that lacks what the relay writes at startup", () => {
  const kindsOf = (made: MadeRelay): Record<string, number> => {
    const out: Record<string, number> = {}
    for (const r of made.sql.exec<{ kind: number; n: number }>("SELECT kind, COUNT(*) AS n FROM events GROUP BY kind").toArray()) out[String(r.kind)] = Number(r.n)
    return out
  }

  /**
   * An export shaped like Buzz's: channels with their creation, DM opens, and relay-signed
   * 39000/39001/39002 for each channel but no 39003 (roles), no projections for one DM,
   * and a channel whose projections survive without its creation events.
   */
  const buzzShapedExport = async () => {
    const source = world()
    const made = source.relayOf(HOST)
    const base = Math.floor(Date.now() / 1000) - 500
    let n = 0
    const send = async (signer: Uint8Array, kind: number, tags: string[][], content = "") => {
      const res = await made.relay.fetch(
        new Request(`http://${HOST}/events`, {
          method: "POST",
          headers: { "content-type": "application/json", "x-pubkey": pk(signer) },
          body: JSON.stringify(finalizeEvent({ kind, created_at: base + n++, tags, content }, signer)),
        })
      )
      const body = (await res.json()) as { accepted?: boolean; message?: string }
      expect(body.accepted, body.message).toBe(true)
    }
    const chans = [crypto.randomUUID(), crypto.randomUUID(), crypto.randomUUID()]
    for (const [i, ch] of chans.entries()) {
      await send(relayOwner, 9007, [["h", ch], ["name", `c${i}`], ["visibility", i === 0 ? "private" : "open"]])
      await send(relayOwner, 9000, [["h", ch], ["p", pk(member)]])
      await send(member, 9, [["h", ch]], `hello ${i}`)
    }
    // two DMs, one opened twice
    await send(relayOwner, 41010, [["p", pk(member)]])
    await send(relayOwner, 41010, [["p", pk(member)]], "again")
    await send(relayOwner, 41010, [["p", pk(author)]])

    type Row = { id: string; pubkey: string; created_at: number; kind: number; tags: string; content: string; sig: string }
    const rows = made.sql.exec<Row>("SELECT id, pubkey, created_at, kind, tags, content, sig FROM events").toArray()
    const dmGroups = rows
      .filter((r) => r.kind === 39000 && (JSON.parse(r.tags) as string[][]).some((t) => t[0] === "t" && t[1] === "dm"))
      .map((r) => (JSON.parse(r.tags) as string[][]).find((t) => t[0] === "d")?.[1] as string)
    const dOf = (r: Row) => (JSON.parse(r.tags) as string[][]).find((t) => t[0] === "d")?.[1]
    const lastChannel = chans[2] as string
    const kept = rows.filter((r) => {
      if (r.kind === 39003) return false // Buzz does not project roles
      if ([39000, 39001, 39002].includes(r.kind) && dOf(r) === dmGroups[0]) return false // one DM without projections
      // the last channel keeps its projections and loses everything that created it
      if (r.kind !== 39000 && r.kind !== 39001 && r.kind !== 39002 && (JSON.parse(r.tags) as string[][]).some((t) => t[0] === "h" && t[1] === lastChannel)) return false
      return true
    })
    return { kept, dmGroups, lines: ndjson(kept.map((r) => ({ ...r, tags: JSON.parse(r.tags) }))), digest: buzzDigest(kept.map((r) => r.id)), count: kept.length, chans }
  }

  test("what the relay writes while it rebuilds does not break close, and is written after it", async () => {
    const exported = await buzzShapedExport()
    expect(exported.dmGroups.length).toBe(2)
    const w = world()
    const made = w.relayOf(HOST)
    await ok(await post(w, "events", exported.lines))
    const loaded = await status(w)
    expect(loaded).toMatchObject({ events: exported.count, digest: exported.digest })

    // the replay inspects the rows and writes nothing while the import is open
    await ok(await post(w, "backfill-git", {}))
    // the channel whose projections survive without its creation is seeded from them
    expect(await status(w)).toMatchObject({ events: exported.count, digest: exported.digest, replaySkipped: 0, replaySeeded: 1 })
    expect(kindsOf(made)["39003"]).toBeUndefined()

    // close compares the rows as loaded, then the object writes its derived events
    const closed = await ok<Record<string, unknown>>(await post(w, "close", { events: exported.count, digest: exported.digest, members: 0, bans: 0 }))
    expect(closed).toMatchObject({ ok: true, phase: "closed", events: exported.count, digest: exported.digest })
    const served = await status(w)
    expect(served["events"] as number).toBeGreaterThan(exported.count)
    expect(served).toMatchObject({ closedWith: { events: exported.count, digest: exported.digest } })
    expect(kindsOf(made)["39003"]).toBeGreaterThan(0)
  })

  test("status breaks the numbers down by kind and by channel", async () => {
    const exported = await buzzShapedExport()
    const w = world()
    await ok(await post(w, "events", exported.lines))
    const s = await status(w)
    const byKind = s["byKind"] as Record<string, number>
    expect(byKind["39000"]).toBeGreaterThan(0)
    expect(Object.values(byKind).reduce((a, b) => a + b, 0)).toBe(exported.count)
    const perChannel = s["perChannel"] as Record<string, number>
    expect(Object.keys(perChannel).length).toBe(s["channels"])
    expect(Object.values(perChannel).reduce((a, b) => a + b, 0)).toBe(s["channelMembers"])
  })

  test("a mismatch names where the counts differ", async () => {
    const exported = await buzzShapedExport()
    const w = world()
    await ok(await post(w, "events", exported.lines))
    const res = await post(w, "close", { events: exported.count + 1, digest: exported.digest, members: 0, bans: 0 })
    expect(res.status).toBe(409)
    const body = (await res.json()) as { differences: unknown[]; byKind: Record<string, number>; perChannel: Record<string, number> }
    expect(body.differences).toHaveLength(1)
    expect(Object.values(body.byKind).reduce((a, b) => a + b, 0)).toBe(exported.count)
    expect(Object.keys(body.perChannel).length).toBeGreaterThan(0)
  })

  test("an object that restarts while the import is open writes nothing; one that restarts after close does", async () => {
    const exported = await buzzShapedExport()
    const w = world()
    const made = w.relayOf(HOST)
    await ok(await post(w, "events", exported.lines))
    const reborn = makeRelay({ RELAY_OWNER_PUBKEY: pk(relayOwner), RELAY_IMPORT_TOKEN: TOKEN }, made.sql)
    expect(kindsOf(reborn)["39003"]).toBeUndefined()
    expect(Number(made.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM events").toArray()[0]?.n)).toBe(exported.count)

    // closed without the object's own write (as if it had failed), the next start writes them
    made.sql.exec("INSERT OR REPLACE INTO tenant_meta (k, v) VALUES ('import_phase', 'closed')")
    const afterClose = makeRelay({ RELAY_OWNER_PUBKEY: pk(relayOwner), RELAY_IMPORT_TOKEN: TOKEN }, made.sql)
    expect(kindsOf(afterClose)["39003"]).toBeGreaterThan(0)
  })

  test("reopen forgets what the last close compared", async () => {
    const exported = await buzzShapedExport()
    const w = world({}, { RELAY_IMPORT_REOPEN: HOST })
    await ok(await post(w, "events", exported.lines))
    await ok(await post(w, "close", { events: exported.count, digest: exported.digest, members: 0, bans: 0 }))
    expect(await status(w)).toHaveProperty("closedWith")
    await ok(await post(w, "reopen", { confirm: `reopen-${HOST}` }))
    expect(await status(w)).not.toHaveProperty("closedWith")
  })

  test("a failed write of the projections after close is a 500 with ok:false; the phase stays closed and a restart writes them", async () => {
    const exported = await buzzShapedExport()
    const w = world()
    const made = w.relayOf(HOST)
    await ok(await post(w, "events", exported.lines))
    made.sql.exec("CREATE TRIGGER no_roles BEFORE INSERT ON events WHEN NEW.kind = 39003 BEGIN SELECT RAISE(ABORT, 'disk full'); END")
    const error = vi.spyOn(console, "error").mockImplementation(() => undefined)
    const res = await post(w, "close", { events: exported.count, digest: exported.digest, members: 0, bans: 0 })
    error.mockRestore()
    expect(res.status).toBe(500)
    expect(await res.json()).toMatchObject({ ok: false, error: "projections failed", phase: "closed", events: exported.count, digest: exported.digest })
    expect(await status(w)).toMatchObject({ phase: "closed", closedWith: { events: exported.count, digest: exported.digest } })

    made.sql.exec("DROP TRIGGER no_roles")
    const restarted = makeRelay({ RELAY_OWNER_PUBKEY: pk(relayOwner), RELAY_IMPORT_TOKEN: TOKEN }, made.sql)
    expect(kindsOf(restarted)["39003"]).toBeGreaterThan(0)
  })
})

