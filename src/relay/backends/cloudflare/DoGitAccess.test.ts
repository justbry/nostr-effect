import { DatabaseSync } from "node:sqlite"
import { describe, expect, test } from "vite-plus/test"
import { schnorr } from "@noble/curves/secp256k1"
import { sha256 } from "@noble/hashes/sha256"
import { bytesToHex } from "@noble/hashes/utils"
import { finalizeEvent, getPublicKey } from "../../../wrappers/pure.js"
import { NostrRelayDO } from "./NostrRelayDO.js"
import type { SqlStorage } from "./DoSqliteStore.js"
import { authorizeGitRead, parseProtectTags, resolveRepoBinding, type GitAccessFacts } from "./DoGitAccess.js"
import { requestRepoAccess, requestRepoCreated } from "./RelayAuthority.js"

const CH = "0b0a5b4e-6b7a-4f6c-9d38-1a2b3c4d5e6f"
const OWNER = "aa".repeat(32)
const ME = "bb".repeat(32)

describe("resolveRepoBinding (Buzz binding.rs)", () => {
  test("no tag, a UUID, a bad value, a missing value", () => {
    expect(resolveRepoBinding([["d", "x"]])).toEqual({ type: "not_bound" })
    expect(resolveRepoBinding([["buzz-channel", CH]])).toEqual({ type: "bound", channelId: CH })
    expect(resolveRepoBinding([["buzz-channel", CH.toUpperCase()]])).toEqual({ type: "bound", channelId: CH })
    expect(resolveRepoBinding([["buzz-channel", "not-a-uuid"]])).toEqual({ type: "broken" })
    expect(resolveRepoBinding([["buzz-channel"]])).toEqual({ type: "broken" })
  })
  test("only the first tag counts, so a later valid one cannot rescue a broken one or switch channels", () => {
    expect(resolveRepoBinding([["buzz-channel", "not-a-uuid"], ["buzz-channel", CH]])).toEqual({ type: "broken" })
    const other = "11111111-2222-4333-8444-555555555555"
    expect(resolveRepoBinding([["buzz-channel", CH], ["buzz-channel", other]])).toEqual({ type: "bound", channelId: CH })
  })
})

describe("parseProtectTags", () => {
  test("the course shape and combined rules", () => {
    expect(parseProtectTags([["buzz-protect", "refs/**", "push:admin"]])).toEqual({
      ok: true,
      rules: [{ pattern: "refs/**", pushRole: "admin", noForcePush: false, noDelete: false, requirePatch: false }],
    })
    expect(parseProtectTags([["buzz-protect", "refs/heads/main", "push:member", "push:owner", "no-force-push", "no-delete", "require-patch", "future-rule"]])).toEqual({
      ok: true,
      rules: [{ pattern: "refs/heads/main", pushRole: "owner", noForcePush: true, noDelete: true, requirePatch: true }],
    })
    expect(parseProtectTags([["d", "x"]])).toEqual({ ok: true, rules: [] })
  })
  test("a malformed tag fails the whole parse", () => {
    for (const tag of [["buzz-protect"], ["buzz-protect", "refs/heads/*"], ["buzz-protect", "heads/*", "push:admin"], ["buzz-protect", "refs/x", "push:bot"], ["buzz-protect", "refs/x", "push:guest"], ["buzz-protect", "refs/x", "push:root"]]) {
      expect(parseProtectTags([tag]).ok).toBe(false)
    }
    const many = Array.from({ length: 51 }, () => ["buzz-protect", "refs/x", "no-delete"])
    expect(parseProtectTags(many).ok).toBe(false)
  })
})

describe("authorizeGitRead", () => {
  const facts = (over: Partial<GitAccessFacts> = {}): GitAccessFacts => ({
    announcementTags: () => [["d", "r"], ["buzz-channel", CH], ["buzz-protect", "refs/**", "push:admin"]],
    roleIn: () => "member",
    isArchived: () => false,
    ...over,
  })
  test("a member reads, and gets the protect rules and the archived flag", () => {
    expect(authorizeGitRead(facts({ isArchived: () => true }), OWNER, "r", ME)).toMatchObject({
      channelId: CH,
      role: "member",
      archived: true,
      protectMalformed: false,
      protect: [{ pattern: "refs/**", pushRole: "admin" }],
    })
  })
  test("every denial is null", () => {
    expect(authorizeGitRead(facts({ announcementTags: () => undefined }), OWNER, "r", ME)).toBeNull() // missing or deleted
    expect(authorizeGitRead(facts({ announcementTags: () => [["d", "r"]] }), OWNER, "r", ME)).toBeNull() // unbound
    expect(authorizeGitRead(facts({ announcementTags: () => [["buzz-channel", "x"]] }), OWNER, "r", ME)).toBeNull() // broken
    expect(authorizeGitRead(facts({ roleIn: () => undefined }), OWNER, "r", ME)).toBeNull() // non-member
    expect(authorizeGitRead(facts({ roleIn: () => "superuser" as never }), OWNER, "r", ME)).toBeNull() // unknown role
    expect(authorizeGitRead(facts(), "nothex", "r", ME)).toBeNull()
    expect(authorizeGitRead(facts(), OWNER, "", ME)).toBeNull()
    expect(authorizeGitRead(facts(), OWNER, "r", "nothex")).toBeNull()
  })
  test("no owner bypass: the announcement author is judged by channel role like anyone", () => {
    expect(authorizeGitRead(facts({ roleIn: (_c, p) => (p === OWNER ? undefined : "member") }), OWNER, "r", OWNER)).toBeNull()
  })
  test("a malformed protect tag is flagged, not thrown", () => {
    const f = facts({ announcementTags: () => [["buzz-channel", CH], ["buzz-protect", "refs/x"]] })
    expect(authorizeGitRead(f, OWNER, "r", ME)).toMatchObject({ protect: [], protectMalformed: true })
  })
  test("all five roles read; a bot and a guest are readers", () => {
    for (const role of ["owner", "admin", "member", "guest", "bot"] as const) {
      expect(authorizeGitRead(facts({ roleIn: () => role }), OWNER, "r", ME)?.role).toBe(role)
    }
  })
})

// ---------------------------------------------------------------------------
// Through the real Durable Object
// ---------------------------------------------------------------------------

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
const sk = (n: number) => new Uint8Array(32).fill(n)
const relayOwner = sk(2) // community owner and first channel owner
const author = sk(3) // announces the repo
const admin = sk(4)
const member = sk(5)
const outsider = sk(6)
const agent = sk(8)
const pk = getPublicKey
const HOST = "school.test"
let clock = Math.floor(Date.now() / 1000)

const setup = (extra: Record<string, string> = {}) => {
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
  const env = {
    NOSTR_RELAY: { idFromName: (n: string) => n, get: () => ({ fetch: (r: Request) => relay.fetch(r) }) },
  } as never
  const send = async (signer: Uint8Array, kind: number, tags: string[][], content = "") => {
    const res = await relay.fetch(
      new Request(`http://${HOST}/events`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-pubkey": pk(signer) },
        body: JSON.stringify(finalizeEvent({ kind, created_at: clock++, tags, content }, signer)),
      })
    )
    const j = (await res.json()) as { accepted?: boolean; message?: string }
    return j
  }
  const access = (who: Uint8Array, over: Partial<{ owner: string; repo: string; authTag: string[]; authCreatedAt: number }> = {}) =>
    requestRepoAccess(env, { tenant: HOST, owner: pk(author), repo: "course", pubkey: pk(who), ...over })
  const created = (over: Partial<{ owner: string; repo: string }> = {}) =>
    requestRepoCreated(env, { tenant: HOST, owner: pk(author), repo: "course", ...over })
  const plant = (who: Uint8Array, tags: string[][]): void => {
    const event = finalizeEvent({ kind: 30617, created_at: clock++, tags, content: "" }, who)
    const d = tags.find((t) => t[0] === "d")?.[1] ?? ""
    sql.exec("DELETE FROM events WHERE pubkey = ? AND kind = 30617 AND d_tag = ?", event.pubkey, d)
    sql.exec(
      "INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig, d_tag) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
      event.id,
      event.pubkey,
      event.created_at,
      event.kind,
      JSON.stringify(event.tags),
      event.content,
      event.sig,
      d
    )
  }
  return { relay, send, access, created, plant }
}

const channelWithRepo = async (s: ReturnType<typeof setup>, announceTags: string[][] = [["buzz-protect", "refs/**", "push:admin"]]) => {
  const ch = crypto.randomUUID()
  expect((await s.send(relayOwner, 9007, [["h", ch], ["name", "course"], ["visibility", "open"]])).accepted).toBe(true)
  expect((await s.send(relayOwner, 9000, [["h", ch], ["p", pk(admin)], ["role", "admin"]])).accepted).toBe(true)
  expect((await s.send(relayOwner, 9000, [["h", ch], ["p", pk(member)]])).accepted).toBe(true)
  expect((await s.send(relayOwner, 9000, [["h", ch], ["p", pk(author)], ["role", "admin"]])).accepted).toBe(true)
  const announce = await s.send(author, 30617, [["d", "course"], ["name", "course"], ["buzz-channel", ch], ...announceTags])
  expect(announce.accepted).toBe(true)
  await s.created()
  return ch
}

describe("repoAccess through the Durable Object", () => {
  test("channel roles read; an outsider and an announcer who left the channel do not (no owner bypass)", async () => {
    const s = setup()
    const ch = await channelWithRepo(s)
    expect(await s.access(relayOwner)).toMatchObject({ channelId: ch, role: "owner", archived: false })
    expect(await s.access(admin)).toMatchObject({ role: "admin", protect: [{ pattern: "refs/**", pushRole: "admin" }], protectMalformed: false })
    expect(await s.access(member)).toMatchObject({ role: "member" })
    expect(await s.access(outsider)).toBeNull()
    expect(await s.access(author)).toMatchObject({ role: "admin" })
    expect((await s.send(relayOwner, 9001, [["h", ch], ["p", pk(author)]])).accepted).toBe(true)
    expect(await s.access(author)).toBeNull() // announced it, then left: the announcement grants nothing
  })

  test("a removed member loses read at once", async () => {
    const s = setup()
    const ch = await channelWithRepo(s)
    expect(await s.access(member)).not.toBeNull()
    expect((await s.send(relayOwner, 9001, [["h", ch], ["p", pk(member)]])).accepted).toBe(true)
    expect(await s.access(member)).toBeNull()
  })

  test("missing, other-owner, other-name, unbound and broken announcements are null", async () => {
    const s = setup()
    await channelWithRepo(s)
    expect(await s.access(admin, { repo: "other" })).toBeNull()
    expect(await s.access(admin, { owner: pk(outsider) })).toBeNull()
    await s.send(author, 30617, [["d", "loose"]])
    s.plant(author, [["d", "bent"], ["buzz-channel", "not-a-uuid"]])
    expect(await s.access(admin, { repo: "loose" })).toBeNull()
    expect(await s.access(admin, { repo: "bent" })).toBeNull()
  })

  test("a re-announcement on another channel is refused, not followed (the binding row keeps the first channel); a deleted announcement resolves to null", async () => {
    const s = setup()
    await channelWithRepo(s)
    const other = crypto.randomUUID()
    await s.send(relayOwner, 9007, [["h", other], ["name", "other"], ["visibility", "open"]])
    s.plant(author, [["d", "course"], ["buzz-channel", other]]) // as stored before ingest refused rebinds
    expect(await s.access(admin)).toBeNull() // admin is in the first channel only
    expect(await s.access(relayOwner)).toBeNull() // owner of the new channel: the row still says the first one
    const del = await s.send(author, 5, [["a", `30617:${pk(author)}:course`]])
    expect(del.accepted).toBe(true)
    expect(await s.access(relayOwner)).toBeNull()
  })

  test("an archived channel still reads and says so", async () => {
    const s = setup()
    const ch = await channelWithRepo(s)
    expect((await s.send(relayOwner, 9002, [["h", ch], ["archived", "true"]])).accepted).toBe(true)
    expect(await s.access(admin)).toMatchObject({ role: "admin", archived: true })
    expect((await s.send(relayOwner, 9002, [["h", ch], ["archived", "false"]])).accepted).toBe(true)
    expect(await s.access(admin)).toMatchObject({ archived: false })
  })

  test("a malformed buzz-protect tag still reads, flagged", async () => {
    const s = setup()
    await channelWithRepo(s, [["buzz-protect", "refs/x"]])
    expect(await s.access(admin)).toMatchObject({ role: "admin", protect: [], protectMalformed: true })
  })

  test("a banned key and a banned attested owner get null; unban restores", async () => {
    const s = setup()
    await channelWithRepo(s)
    const tag = ["auth", pk(admin), "", bytesToHex(schnorr.sign(sha256(new TextEncoder().encode(`nostr:agent-auth:${pk(agent)}:`)), admin))]
    // the agent is a channel member too, so only the ban decides
    const chOf = (await s.access(admin))!.channelId
    await s.send(relayOwner, 9000, [["h", chOf], ["p", pk(agent)]])
    const args = { authTag: tag, authCreatedAt: clock }
    expect(await s.access(agent, args)).toMatchObject({ role: "member" })
    await s.send(relayOwner, 9040, [["p", pk(admin)]])
    expect(await s.access(admin)).toBeNull()
    expect(await s.access(agent, args)).toBeNull() // banned owner binds the agent
    expect(await s.access(agent)).toMatchObject({ role: "member" }) // no tag, no stored link
    await s.send(relayOwner, 9041, [["p", pk(admin)]])
    expect(await s.access(admin)).toMatchObject({ role: "admin" })
  })

  test("with the allowlist on, a non-member is null even in the channel", async () => {
    const s = setup({ REQUIRE_RELAY_MEMBERSHIP: "true" })
    await s.send(relayOwner, 9030, [["p", pk(author)]])
    await s.send(relayOwner, 9030, [["p", pk(admin)], ["role", "admin"]])
    await channelWithRepo(s)
    expect(await s.access(admin)).not.toBeNull()
    expect(await s.access(member)).toBeNull() // channel member, not a relay member
  })

  test("bad arguments throw", async () => {
    const s = setup()
    await expect(s.access(admin, { owner: "zz" })).rejects.toThrow("owner must be 64 hex")
    await expect(s.access(admin, { repo: "" })).rejects.toThrow("repo required")
  })
})
