import { readFileSync } from "node:fs"
import { join } from "node:path"
import { DatabaseSync } from "node:sqlite"
import { afterEach, describe, expect, test, vi } from "vite-plus/test"
import { finalizeEvent, getPublicKey } from "../../../wrappers/pure.js"
import { NostrRelayDO } from "./NostrRelayDO.js"
import type { SqlStorage } from "./DoSqliteStore.js"
import { parseHeadArg, parseRefsArg, parseUpdatesArg, publishableRefs } from "./DoGitRepos.js"
import {
  GIT_CALL_PATHS,
  isInternalPath,
  requestAppendRefLog,
  requestListBoundRepos,
  requestPublishRefState,
  requestRepoAccess,
  requestRepoCreated,
} from "./RelayAuthority.js"

const sk = (n: number) => new Uint8Array(32).fill(n)
const relayOwner = sk(2)
const author = sk(3)
const rival = sk(7)
const admin = sk(4)
const member = sk(5)
const outsider = sk(6)
const pk = getPublicKey
const HOST = "school.test"
const OTHER_HOST = "other.test"
const SHA_A = "a".repeat(40)
const SHA_B = "b".repeat(40)
const ZERO = "0".repeat(40)
let clock = Math.floor(Date.now() / 1000)

const makeSql = (): SqlStorage => {
  const db = new DatabaseSync(":memory:")
  return {
    exec: (query: string, ...params: unknown[]) => {
      const stmt = db.prepare(query)
      const isRead = /^\s*(select|pragma)/i.test(query)
      const rows = isRead ? (stmt.all(...(params as never[])) as never[]) : []
      if (!isRead) stmt.run(...(params as never[]))
      return { toArray: () => rows, one: () => rows[0] ?? null, rowsRead: 0, rowsWritten: 1 } as never
    },
  } as SqlStorage
}

const makeRelay = (extra: Record<string, string> = {}) => {
  const sql = makeSql()
  const state = {
    storage: { sql },
    getTags: (ws: { tags: string[] }) => ws.tags,
    blockConcurrencyWhile: <T>(fn: () => Promise<T>) => fn(),
    getWebSockets: () => [] as never[],
    acceptWebSocket: () => undefined,
  }
  const relay = new NostrRelayDO(
    state as never,
    { DEV_PUBKEY_HEADER: "true", RELAY_PRIVATE_KEY: "11".repeat(32), RELAY_OWNER_PUBKEY: pk(relayOwner), ...extra } as never
  )
  return { relay, sql }
}

type Made = ReturnType<typeof makeRelay>

const setup = (extra: Record<string, string> = {}, others: Record<string, Made> = {}) => {
  const main = makeRelay(extra)
  const relays: Record<string, Made> = { [HOST]: main, ...others }
  const env = {
    ALLOWED_HOSTS: extra["ALLOWED_HOSTS"],
    NOSTR_RELAY: {
      idFromName: (n: string) => n,
      get: (n: string) => ({ fetch: (r: Request) => (relays[n] ?? main).relay.fetch(r) }),
    },
  } as never
  const send = async (signer: Uint8Array, kind: number, tags: string[][], host = HOST) => {
    const relay = (relays[host] ?? main).relay
    const res = await relay.fetch(
      new Request(`http://${host}/events`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-pubkey": pk(signer) },
        body: JSON.stringify(finalizeEvent({ kind, created_at: clock++, tags, content: "" }, signer)),
      })
    )
    return (await res.json()) as { accepted?: boolean; message?: string }
  }
  const queryAs = async (viewer: Uint8Array, filter: Record<string, unknown>, host = HOST) => {
    const relay = (relays[host] ?? main).relay
    const res = await relay.fetch(
      new Request(`http://${host}/query`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-pubkey": pk(viewer) },
        body: JSON.stringify(filter),
      })
    )
    const body = (await res.json()) as { events?: Array<{ id: string; pubkey: string; kind: number; tags: string[][] }> }
    return body.events ?? (body as unknown as Array<{ id: string; pubkey: string; kind: number; tags: string[][] }>)
  }
  const query = (filter: Record<string, unknown>, host = HOST) => queryAs(relayOwner, filter, host)
  const repoArgs = (over: Record<string, unknown> = {}) => ({ tenant: HOST, owner: pk(author), repo: "course", ...over })
  const created = (over: Record<string, unknown> = {}) => requestRepoCreated(env, repoArgs(over) as never)
  const publish = (over: Record<string, unknown> = {}) =>
    requestPublishRefState(env, { ...repoArgs(), refs: { "refs/heads/main": SHA_A }, head: "refs/heads/main", ...over } as never)
  const log = (over: Record<string, unknown> = {}) =>
    requestAppendRefLog(env, {
      ...repoArgs(),
      actor: pk(admin),
      updates: [{ ref: "refs/heads/main", old: ZERO, new: SHA_A, ancestor: null }],
      ...over,
    } as never)
  const list = (...tenant: unknown[]) => requestListBoundRepos(env, { tenant: tenant.length === 0 ? HOST : tenant[0] } as never)
  const access = (who: Uint8Array, over: Record<string, unknown> = {}) =>
    requestRepoAccess(env, { ...repoArgs(), pubkey: pk(who), ...over } as never)
  return { main, env, send, query, queryAs, repoArgs, created, publish, log, list, access }
}

type S = ReturnType<typeof setup>

const announce = async (s: S, who: Uint8Array, channel: string, repo = "course", extra: string[][] = []) => {
  const res = await s.send(who, 30617, [["d", repo], ["name", repo], ["buzz-channel", channel], ...extra])
  expect(res.accepted).toBe(true)
}

const channel = async (s: S, visibility = "open"): Promise<string> => {
  const ch = crypto.randomUUID()
  expect((await s.send(relayOwner, 9007, [["h", ch], ["name", "course"], ["visibility", visibility]])).accepted).toBe(true)
  expect((await s.send(relayOwner, 9000, [["h", ch], ["p", pk(admin)], ["role", "admin"]])).accepted).toBe(true)
  expect((await s.send(relayOwner, 9000, [["h", ch], ["p", pk(author)], ["role", "admin"]])).accepted).toBe(true)
  expect((await s.send(relayOwner, 9000, [["h", ch], ["p", pk(member)]])).accepted).toBe(true)
  return ch
}

const rows = (s: S, table: string): Array<Record<string, unknown>> =>
  s.main.sql.exec<Record<string, unknown>>(`SELECT * FROM ${table}`).toArray()

afterEach(() => vi.restoreAllMocks())

describe("every call throws without a tenant, and for a tenant outside ALLOWED_HOSTS", () => {
  test("missing tenant on each of the six calls", async () => {
    const s = setup()
    const none = { tenant: undefined }
    await expect(requestRepoAccess(s.env, { ...s.repoArgs(none), pubkey: pk(admin) } as never)).rejects.toThrow("tenant required")
    await expect(s.created(none)).rejects.toThrow("repoCreated: tenant required")
    await expect(s.publish(none)).rejects.toThrow("publishRefState: tenant required")
    await expect(s.log(none)).rejects.toThrow("appendRefLog: tenant required")
    await expect(s.list(undefined)).rejects.toThrow("listBoundRepos: tenant required")
    await expect(s.created({ tenant: "  " })).rejects.toThrow("tenant required")
  })

  test("a tenant not in ALLOWED_HOSTS is an error, never a default tenant", async () => {
    const s = setup({ ALLOWED_HOSTS: HOST })
    await expect(s.created({ tenant: "evil.test" })).rejects.toThrow("unknown tenant")
    await expect(s.publish({ tenant: "evil.test" })).rejects.toThrow("unknown tenant")
    await expect(s.log({ tenant: "evil.test" })).rejects.toThrow("unknown tenant")
    await expect(s.list("evil.test")).rejects.toThrow("unknown tenant")
  })

  test("a tenant picks its own Durable Object: another tenant's repos are not listed", async () => {
    const other = makeRelay()
    const s = setup({}, { [OTHER_HOST]: other })
    const ch = await channel(s)
    await announce(s, author, ch)
    await s.created()
    expect(await s.list(HOST)).toHaveLength(1)
    expect(await s.list(OTHER_HOST)).toEqual([])
    await expect(s.created({ tenant: OTHER_HOST })).rejects.toThrow("409")
  })
})

describe("repoCreated (create-only entrypoint)", () => {
  test("writes the binding row at the channel the live 30617 names, idempotently", async () => {
    const s = setup()
    const ch = await channel(s)
    await announce(s, author, ch)
    await s.created()
    await s.created()
    expect(rows(s, "git_repos")).toEqual([{ owner: pk(author), d: "course", channel: ch, created: expect.any(Number) }])
    expect(rows(s, "git_repo_names")).toMatchObject([{ d: "course", owner: pk(author) }])
  })

  test("takes no actor: an actor argument changes nothing it writes", async () => {
    const s = setup()
    const ch = await channel(s)
    await announce(s, author, ch)
    await s.created({ actor: pk(rival) })
    expect(rows(s, "git_repos")).toHaveLength(1)
    expect(rows(s, "git_ref_log")).toHaveLength(0)
  })

  test("a repo with no live bound 30617 (missing, unbound, broken, deleted) throws and writes nothing", async () => {
    const s = setup()
    await expect(s.created()).rejects.toThrow("409")
    await announce(s, author, "not-a-uuid", "bent")
    await s.send(author, 30617, [["d", "loose"]])
    await expect(s.created({ repo: "bent" })).rejects.toThrow("409")
    await expect(s.created({ repo: "loose" })).rejects.toThrow("409")
    const ch = await channel(s)
    await announce(s, author, ch)
    expect((await s.send(author, 5, [["a", `30617:${pk(author)}:course`]])).accepted).toBe(true)
    await expect(s.created()).rejects.toThrow("409")
    expect(rows(s, "git_repos")).toHaveLength(0)
    expect(rows(s, "git_repo_names")).toHaveLength(0)
  })

  test("name collision: a second owner announcing a taken name is refused and the first keeps it", async () => {
    const s = setup()
    const ch = await channel(s)
    await announce(s, author, ch)
    await s.created()
    expect((await s.send(relayOwner, 9000, [["h", ch], ["p", pk(rival)], ["role", "admin"]])).accepted).toBe(true)
    await announce(s, rival, ch)
    await expect(s.created({ owner: pk(rival) })).rejects.toThrow("name_taken")
    expect(rows(s, "git_repos")).toHaveLength(1)
    expect(rows(s, "git_repo_names")).toMatchObject([{ d: "course", owner: pk(author) }])
    expect(await s.access(admin, { owner: pk(rival) })).toBeNull() // the loser's repo is unbound, so unreadable
    await expect(s.publish({ owner: pk(rival) })).rejects.toThrow("409") // and signs nothing under the taken d
    expect(await s.access(admin)).toMatchObject({ role: "admin" }) // the first owner is untouched
  })

  test("rebind refusal: after a re-announcement on another channel repoCreated throws and the row keeps the first channel", async () => {
    const s = setup()
    const ch = await channel(s)
    await announce(s, author, ch)
    await s.created()
    const other = await channel(s)
    await announce(s, author, other)
    await expect(s.created()).rejects.toThrow("channel_rebind")
    expect(rows(s, "git_repos")).toMatchObject([{ channel: ch }])
  })

  test("bad arguments throw", async () => {
    const s = setup()
    await expect(s.created({ owner: "zz" })).rejects.toThrow("owner must be 64 hex")
    await expect(s.created({ repo: "" })).rejects.toThrow("repo required")
    await expect(requestRepoCreated(s.env, undefined as never)).rejects.toThrow("arguments required")
  })
})

describe("repoCreated requires a channel role for the announcement author", () => {
  const joined = async (s: S, ch: string, who: Uint8Array, role?: string) =>
    expect((await s.send(relayOwner, 9000, [["h", ch], ["p", pk(who)], ...(role === undefined ? [] : [["role", role]])])).accepted).toBe(true)
  const writesNothing = (s: S) => {
    expect(rows(s, "git_repos")).toEqual([])
    expect(rows(s, "git_repo_names")).toEqual([])
  }

  test("a relay member who is not in the channel is denied and writes no binding row and no name row", async () => {
    const s = setup()
    const ch = await channel(s)
    await announce(s, outsider, ch)
    await expect(s.created({ owner: pk(outsider) })).rejects.toThrow("403")
    writesNothing(s)
  })

  test("a plain member and a guest are denied", async () => {
    const s = setup()
    const ch = await channel(s)
    await announce(s, member, ch)
    await expect(s.created({ owner: pk(member) })).rejects.toThrow("403")
    await joined(s, ch, rival, "guest")
    await announce(s, rival, ch, "other")
    await expect(s.created({ owner: pk(rival), repo: "other" })).rejects.toThrow("403")
    writesNothing(s)
  })

  test("a channel owner, admin and bot are allowed", async () => {
    const s = setup()
    const ch = await channel(s)
    const botKey = sk(9)
    await joined(s, ch, botKey, "bot")
    await announce(s, relayOwner, ch, "by-owner")
    await announce(s, admin, ch, "by-admin")
    await announce(s, botKey, ch, "by-bot")
    for (const [who, repo] of [[relayOwner, "by-owner"], [admin, "by-admin"], [botKey, "by-bot"]] as const) {
      await s.created({ owner: pk(who), repo })
    }
    expect(rows(s, "git_repos").map((r) => r["d"]).sort()).toEqual(["by-admin", "by-bot", "by-owner"])
  })

  test("a squatter cannot take a name the real owner then claims", async () => {
    const s = setup()
    const ch = await channel(s)
    await announce(s, outsider, ch, "wiki-ana")
    await expect(s.created({ owner: pk(outsider), repo: "wiki-ana" })).rejects.toThrow("403")
    await announce(s, author, ch, "wiki-ana")
    await s.created({ repo: "wiki-ana" })
    expect(rows(s, "git_repo_names")).toMatchObject([{ d: "wiki-ana", owner: pk(author) }])
    expect(rows(s, "git_repos")).toMatchObject([{ owner: pk(author), d: "wiki-ana", channel: ch }])
  })

  test("the role is read in the channel the first valid buzz-channel tag names, not another one", async () => {
    const s = setup()
    const ch = await channel(s)
    const elsewhere = await channel(s)
    expect((await s.send(relayOwner, 9001, [["h", elsewhere], ["p", pk(author)]])).accepted).toBe(true)
    await announce(s, author, elsewhere)
    await expect(s.created()).rejects.toThrow("403")
    expect((await s.send(author, 30617, [["d", "two"], ["buzz-channel", "not-a-uuid"], ["buzz-channel", ch]])).accepted).toBe(true)
    await expect(s.created({ repo: "two" })).rejects.toThrow("409")
    writesNothing(s)
  })
})

describe("repoAccess checks the binding row", () => {
  test("a repo with no binding row is null even when its 30617 is fine (fail closed)", async () => {
    const s = setup()
    await announce(s, author, await channel(s))
    expect(await s.access(admin)).toBeNull()
    await s.created()
    expect(await s.access(admin)).toMatchObject({ role: "admin" })
  })

  test("rebind refusal: a 30617 naming another channel returns null for members of either channel, and the row is not wiped", async () => {
    const s = setup()
    const ch = await channel(s)
    await announce(s, author, ch)
    await s.created()
    const other = await channel(s)
    await announce(s, author, other)
    expect(await s.access(admin)).toBeNull()
    expect(await s.access(relayOwner)).toBeNull()
    expect(rows(s, "git_repos")).toMatchObject([{ channel: ch }])
    await announce(s, author, ch) // announcing the recorded channel again restores it
    expect(await s.access(admin)).toMatchObject({ channelId: ch })
  })

  test("a deleted announcement is null and the row survives it", async () => {
    const s = setup()
    await announce(s, author, await channel(s))
    await s.created()
    await s.send(author, 5, [["a", `30617:${pk(author)}:course`]])
    expect(await s.access(admin)).toBeNull()
    expect(rows(s, "git_repos")).toHaveLength(1)
  })

  test("a banned key gets null, an unbanned one reads again", async () => {
    const s = setup()
    await announce(s, author, await channel(s))
    await s.created()
    await s.send(relayOwner, 9040, [["p", pk(admin)]])
    expect(await s.access(admin)).toBeNull()
    expect(await s.access(member)).toMatchObject({ role: "member" })
    await s.send(relayOwner, 9041, [["p", pk(admin)]])
    expect(await s.access(admin)).toMatchObject({ role: "admin" })
  })

  test("a non-member gets null, and an announcer who left the channel gets no owner bypass", async () => {
    const s = setup()
    const ch = await channel(s)
    await announce(s, author, ch)
    await s.created()
    expect(await s.access(outsider)).toBeNull()
    expect(await s.access(author)).toMatchObject({ role: "admin" })
    expect((await s.send(relayOwner, 9001, [["h", ch], ["p", pk(author)]])).accepted).toBe(true)
    expect(await s.access(author)).toBeNull()
  })

  test("an archived channel reads and says so", async () => {
    const s = setup()
    const ch = await channel(s)
    await announce(s, author, ch)
    await s.created()
    await s.send(relayOwner, 9002, [["h", ch], ["archived", "true"]])
    expect(await s.access(admin)).toMatchObject({ archived: true, role: "admin" })
  })

  test("a malformed buzz-protect tag still reads, flagged so the gateway keeps the repo read-only", async () => {
    const s = setup()
    await announce(s, author, await channel(s), "course", [["buzz-protect", "refs/x"]])
    await s.created()
    expect(await s.access(admin)).toMatchObject({ role: "admin", protect: [], protectMalformed: true })
  })
})

describe("publishRefState", () => {
  const setupBound = async (extra: Record<string, string> = {}) => {
    const s = setup(extra)
    const ch = await channel(s)
    await announce(s, author, ch)
    await s.created()
    return { s, ch }
  }

  test("signs a 30618 with the relay key: d, heads and tags sorted, HEAD with the ref prefix, p for the actor, h for the channel", async () => {
    const { s, ch } = await setupBound()
    const id = await s.publish({
      refs: { "refs/tags/v1": SHA_B, "refs/heads/main": SHA_A, "refs/notes/x": SHA_B, "refs/heads/zero": ZERO, "HEAD": SHA_A },
      actor: pk(admin),
    })
    expect(id).toMatch(/^[0-9a-f]{64}$/)
    const [event] = await s.query({ kinds: [30618], "#d": ["course"] })
    expect(event?.id).toBe(id)
    expect(event?.pubkey).toBe(pk(sk(0x11)))
    expect(event?.pubkey).not.toBe(pk(author))
    expect(event?.tags).toEqual([
      ["d", "course"],
      ["refs/heads/main", SHA_A],
      ["refs/tags/v1", SHA_B],
      ["HEAD", "ref: refs/heads/main"],
      ["p", pk(admin)],
      ["h", ch],
    ])
  })

  test("a cron call has no actor, so no p tag; a second call replaces the first", async () => {
    const { s } = await setupBound()
    await s.publish({ actor: pk(admin) })
    const id = await s.publish({ refs: { "refs/heads/main": SHA_B } })
    const events = await s.query({ kinds: [30618], "#d": ["course"] })
    expect(events).toHaveLength(1)
    expect(events[0]?.id).toBe(id)
    expect(events[0]?.tags.some((t) => t[0] === "p")).toBe(false)
    expect(await s.list()).toMatchObject([{ lastPublished: { "refs/heads/main": SHA_B } }])
  })

  test("a repo with no binding row throws; null and nothing signed for a deleted or rebound 30617", async () => {
    const s = setup()
    const ch = await channel(s)
    await announce(s, author, ch)
    await expect(s.publish()).rejects.toThrow("409") // announced, never created
    await s.created()
    await s.send(author, 5, [["a", `30617:${pk(author)}:course`]])
    expect(await s.publish()).toBeNull()
    const s2 = await setupBound()
    const other = await channel(s2.s)
    await announce(s2.s, author, other)
    expect(await s2.s.publish()).toBeNull()
    expect(await s.query({ kinds: [30618] })).toEqual([])
    expect(await s2.s.query({ kinds: [30618] })).toEqual([])
  })

  test("bad arguments throw and publish nothing", async () => {
    const { s } = await setupBound()
    await expect(s.publish({ refs: "x" })).rejects.toThrow("refs must be an object")
    await expect(s.publish({ head: "main" })).rejects.toThrow("head must be refs/heads")
    await expect(s.publish({ actor: "nope" })).rejects.toThrow("actor must be 64")
    await expect(s.publish({ owner: "zz" })).rejects.toThrow("owner must be 64 hex")
    expect(await s.query({ kinds: [30618] })).toEqual([])
  })
})

describe("who reads the relay-signed 30618", () => {
  const boundIn = async (visibility: string) => {
    const s = setup()
    const ch = await channel(s, visibility)
    await announce(s, author, ch)
    await s.created()
    const id = await s.publish({ actor: pk(admin) })
    return { s, ch, id }
  }
  const readers = async (s: S) => ({
    member: (await s.queryAs(member, { kinds: [30618] })).length,
    outsider: (await s.queryAs(outsider, { kinds: [30618] })).length,
  })

  test("carries an h tag with the bound channel id", async () => {
    const { s, ch } = await boundIn("open")
    const [event] = await s.query({ kinds: [30618] })
    expect(event?.tags.filter((t) => t[0] === "h")).toEqual([["h", ch]])
  })

  test("private channel: a member reads it on REQ, a relay member outside the channel gets nothing", async () => {
    const { s, id } = await boundIn("private")
    expect(await readers(s)).toEqual({ member: 1, outsider: 0 })
    expect((await s.queryAs(member, { kinds: [30618] }))[0]?.id).toBe(id)
    expect(await s.queryAs(outsider, { ids: [id as string] })).toEqual([])
  })

  test("private channel: live delivery reaches a member and not an outsider", async () => {
    const { s, ch } = await boundIn("private")
    const host = (s.main.relay as unknown as { nip29: { canRead: (e: unknown, v: string) => boolean; publishRelaySigned: (k: number, d: string, t: string[][]) => unknown } }).nip29
    const event = host.publishRelaySigned(30618, "course", [["d", "course"], ["h", ch]])
    expect(host.canRead(event, pk(member))).toBe(true)
    expect(host.canRead(event, pk(outsider))).toBe(false)
    expect(host.canRead(event, undefined as never)).toBe(false)
  })

  test("open channel: readable by any relay reader, like the channel's own events", async () => {
    const { s } = await boundIn("open")
    expect(await readers(s)).toEqual({ member: 1, outsider: 1 })
  })

  test("a private channel's 30618 stays scoped after the channel goes private later", async () => {
    const { s, ch } = await boundIn("open")
    expect((await s.send(relayOwner, 9002, [["h", ch], ["visibility", "private"]])).accepted).toBe(true)
    expect(await readers(s)).toEqual({ member: 1, outsider: 0 })
  })
})

describe("appendRefLog", () => {
  const bound = async () => {
    const s = setup()
    await announce(s, author, await channel(s))
    await s.created()
    return s
  }

  test("appends one row per update with the actor and the ancestor flag", async () => {
    const s = await bound()
    await s.log({
      updates: [
        { ref: "refs/heads/main", old: ZERO, new: SHA_A, ancestor: null },
        { ref: "refs/tags/v1", old: ZERO, new: SHA_B, ancestor: true },
      ],
    })
    expect(rows(s, "git_ref_log")).toMatchObject([
      { owner: pk(author), repo: "course", ref: "refs/heads/main", old: ZERO, new: SHA_A, actor: pk(admin), ancestor: null },
      { ref: "refs/tags/v1", new: SHA_B, ancestor: 1 },
    ])
    expect(rows(s, "git_ref_alerts")).toEqual([])
  })

  test("an old that differs from the previous logged new, and a non-ancestor, raise an alert; the log still lands", async () => {
    const spy = vi.spyOn(console, "error").mockImplementation(() => undefined)
    const s = await bound()
    await s.log()
    await s.log({ updates: [{ ref: "refs/heads/main", old: SHA_A, new: SHA_B, ancestor: true }] })
    expect(rows(s, "git_ref_alerts")).toEqual([])
    await s.log({ updates: [{ ref: "refs/heads/main", old: SHA_A, new: SHA_B, ancestor: false }] }) // old is stale and rewritten
    expect(rows(s, "git_ref_alerts").map((r) => r["kind"])).toEqual(["old_mismatch", "not_ancestor"])
    expect(spy).toHaveBeenCalledTimes(2)
    expect(rows(s, "git_ref_log")).toHaveLength(3)
  })

  test("unbound repo throws; bad update writes nothing; missing tenant, bad actor and bad shape throw", async () => {
    const s = await bound()
    await expect(s.log({ repo: "ghost" })).rejects.toThrow("409")
    await expect(s.log({ updates: [{ ref: "refs/heads/main", old: ZERO, new: SHA_A }, { ref: "main", old: ZERO, new: SHA_A }] })).rejects.toThrow("updates[1].ref")
    await expect(s.log({ updates: [{ ref: "refs/heads/main", old: "xyz", new: SHA_A }] })).rejects.toThrow("updates[0].old")
    await expect(s.log({ updates: "x" })).rejects.toThrow("updates must be an array")
    await expect(s.log({ actor: "nope" })).rejects.toThrow("actor must be 64")
    await expect(s.log({ actor: undefined })).rejects.toThrow("actor must be 64")
    expect(rows(s, "git_ref_log")).toEqual([])
  })

  test("the log outlives a kind 5 delete of the announcement", async () => {
    const s = await bound()
    await s.send(author, 5, [["a", `30617:${pk(author)}:course`]])
    await s.log()
    expect(rows(s, "git_ref_log")).toHaveLength(1)
  })
})

describe("listBoundRepos", () => {
  test("every bound repo with live, lastPublished and lastLogged; a logged delete is an absent ref", async () => {
    const s = setup()
    const ch = await channel(s)
    await announce(s, author, ch)
    await announce(s, author, ch, "second")
    await s.created()
    await s.created({ repo: "second" })
    await s.publish({ refs: { "refs/heads/main": SHA_A, "refs/tags/v1": SHA_B } })
    await s.log({
      updates: [
        { ref: "refs/heads/main", old: ZERO, new: SHA_A },
        { ref: "refs/heads/gone", old: ZERO, new: SHA_B },
      ],
    })
    await s.log({ updates: [{ ref: "refs/heads/gone", old: SHA_B, new: ZERO }] })
    expect(await s.list()).toEqual([
      {
        owner: pk(author),
        repo: "course",
        live: true,
        lastPublished: { "refs/heads/main": SHA_A, "refs/tags/v1": SHA_B },
        lastLogged: { "refs/heads/main": SHA_A },
      },
      { owner: pk(author), repo: "second", live: true, lastPublished: {}, lastLogged: {} },
    ])
  })

  test("live is false for a deleted 30617 and for a rebound one; the row stays listed", async () => {
    const s = setup()
    const ch = await channel(s)
    await announce(s, author, ch)
    await announce(s, author, ch, "moved")
    await s.created()
    await s.created({ repo: "moved" })
    await s.send(author, 5, [["a", `30617:${pk(author)}:course`]])
    await announce(s, author, await channel(s), "moved")
    expect(await s.list()).toMatchObject([
      { repo: "course", live: false },
      { repo: "moved", live: false },
    ])
  })

  test("a tenant with no bound repos lists none", async () => {
    expect(await setup().list()).toEqual([])
  })
})

describe("the calls are not reachable from outside", () => {
  test("the Durable Object answers its git paths only to a request with the internal marker", async () => {
    const s = setup()
    for (const path of GIT_CALL_PATHS) {
      expect(isInternalPath(path)).toBe(true)
      const res = await s.main.relay.fetch(
        new Request(`http://${HOST}${path}`, { method: "POST", headers: { "x-pubkey": pk(admin) }, body: "{}" })
      )
      expect(res.status).not.toBe(200)
    }
    expect(rows(s, "git_repos")).toEqual([])
  })

  test("appendRefLog, publishRefState and listBoundRepos are not on the create-only entrypoint", () => {
    const source = readFileSync(join(import.meta.dirname, "entry.ts"), "utf8")
    const creation = source.slice(source.indexOf("export class RepoCreation"))
    expect(creation).toContain("repoCreated(")
    for (const name of ["appendRefLog", "publishRefState", "listBoundRepos", "repoAccess", "admission("]) {
      expect(creation).not.toContain(name)
    }
    const authority = source.slice(source.indexOf("export class RelayAuthority"), source.indexOf("export class RepoCreation"))
    expect(authority).not.toContain("repoCreated(")
  })
})

describe("argument parsers", () => {
  test("publishableRefs keeps heads and tags with a real object id", () => {
    expect(publishableRefs({ "refs/heads/a": SHA_A, "refs/notes/n": SHA_A, "refs/tags/t": ZERO, "refs/tags/u": "short" })).toEqual({ "refs/heads/a": SHA_A })
  })
  test("parseHeadArg accepts bare or prefixed, rejects the rest", () => {
    expect(parseHeadArg(undefined)).toBeUndefined()
    expect(parseHeadArg("ref: refs/heads/main")).toBe("refs/heads/main")
    expect(() => parseHeadArg("refs/tags/v1")).toThrow()
    expect(() => parseHeadArg(5)).toThrow()
  })
  test("parseRefsArg and parseUpdatesArg reject non-objects and unequal oid lengths", () => {
    expect(() => parseRefsArg([])).toThrow()
    expect(() => parseRefsArg({ a: 1 })).toThrow()
    expect(() => parseUpdatesArg([{ ref: "refs/heads/a", old: ZERO, new: "a".repeat(64) }])).toThrow("differ in length")
    expect(() => parseUpdatesArg([{ ref: "refs/heads/a", old: ZERO, new: SHA_A, ancestor: "yes" }])).toThrow("ancestor")
  })
})
