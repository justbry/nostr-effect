import { DatabaseSync } from "node:sqlite"
import { describe, expect, test } from "vite-plus/test"
import { schnorr } from "@noble/curves/secp256k1"
import { sha256 } from "@noble/hashes/sha256"
import { bytesToHex } from "@noble/hashes/utils"
import { finalizeEvent, getPublicKey } from "../../../wrappers/pure.js"
import { NostrRelayDO } from "./NostrRelayDO.js"
import type { SqlStorage } from "./DoSqliteStore.js"
import { BAN_MESSAGE } from "./DoBans.js"
import { ADMISSION_PATH, INTERNAL_HEADER, requestAdmission, stripInternal } from "./RelayAuthority.js"
import worker from "./worker.js"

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
const ownerSk = sk(2)
const memberSk = sk(4)
const outsiderSk = sk(5)
const agentSk = sk(8)
const pk = getPublicKey
const now = () => Math.floor(Date.now() / 1000)

const makeDo = (extra: Record<string, string> = {}) => {
  const state = {
    storage: { sql: makeSql() },
    getTags: (ws: { tags: string[] }) => ws.tags,
    blockConcurrencyWhile: <T>(fn: () => Promise<T>) => fn(),
    getWebSockets: () => [] as never[],
    acceptWebSocket: () => undefined,
  }
  const env = {
    DEV_PUBKEY_HEADER: "true",
    RELAY_PRIVATE_KEY: "11".repeat(32),
    RELAY_OWNER_PUBKEY: pk(ownerSk),
    ...extra,
  }
  return new NostrRelayDO(state as never, env as never)
}

/** A namespace of real Durable Objects, one per tenant, remembering what each was sent. */
const makeNamespace = (extra: Record<string, string> = {}) => {
  const dos = new Map<string, NostrRelayDO>()
  const seen: Request[] = []
  const namespace = {
    idFromName: (name: string) => name,
    get: (id: string) => {
      let relay = dos.get(id)
      if (relay === undefined) {
        relay = makeDo(extra)
        dos.set(id, relay)
      }
      const target = relay
      return {
        fetch: (request: Request) => {
          seen.push(request.clone())
          return target.fetch(request)
        },
      }
    },
  }
  return { namespace: namespace as never, dos, seen }
}

const command = async (relay: NostrRelayDO, host: string, signer: Uint8Array, kind: number, tags: string[][]) => {
  const res = await relay.fetch(
    new Request(`http://${host}/events`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-pubkey": pk(signer) },
      body: JSON.stringify(finalizeEvent({ kind, created_at: now(), tags, content: "" }, signer)),
    })
  )
  return (await res.json()) as { accepted?: boolean; message?: string }
}

const ownerTag = (agent: Uint8Array, owner: Uint8Array, conditions = ""): string[] => [
  "auth",
  pk(owner),
  conditions,
  bytesToHex(schnorr.sign(sha256(new TextEncoder().encode(`nostr:agent-auth:${pk(agent)}:${conditions}`)), owner)),
]

describe("requestAdmission", () => {
  test("open relay: admitted, then banned, per tenant", async () => {
    const { namespace, dos } = makeNamespace()
    const env = { NOSTR_RELAY: namespace } as never
    const args = (tenant: string) => ({ tenant, pubkey: pk(outsiderSk) })
    expect(await requestAdmission(env, args("a.test"))).toEqual({ ok: true, via: "open" })
    expect(await requestAdmission(env, args("b.test"))).toEqual({ ok: true, via: "open" })
    expect((await command(dos.get("a.test")!, "a.test", ownerSk, 9040, [["p", pk(outsiderSk)]])).accepted).toBe(true)
    expect(await requestAdmission(env, args("a.test"))).toEqual({ ok: false, reason: "banned", message: BAN_MESSAGE })
    expect(await requestAdmission(env, args("b.test"))).toEqual({ ok: true, via: "open" }) // another tenant, another store
    await command(dos.get("a.test")!, "a.test", ownerSk, 9041, [["p", pk(outsiderSk)]])
    expect(await requestAdmission(env, args("a.test"))).toEqual({ ok: true, via: "open" })
  })

  test("the tenant is the host, normalised like the Worker does", async () => {
    const { namespace, dos } = makeNamespace()
    const env = { NOSTR_RELAY: namespace } as never
    await requestAdmission(env, { tenant: "School.Example.", pubkey: pk(memberSk) })
    expect([...dos.keys()]).toEqual(["school.example"])
  })

  test("membership on: member, non-member, and the owner's agent only when the flag allows it", async () => {
    const strict = makeNamespace({ REQUIRE_RELAY_MEMBERSHIP: "true" })
    const env = { NOSTR_RELAY: strict.namespace } as never
    const t = "school.test"
    await requestAdmission(env, { tenant: t, pubkey: pk(ownerSk) }) // creates the DO
    await command(strict.dos.get(t)!, t, ownerSk, 9030, [["p", pk(memberSk)]])
    expect(await requestAdmission(env, { tenant: t, pubkey: pk(memberSk) })).toEqual({ ok: true, via: "member" })
    expect(await requestAdmission(env, { tenant: t, pubkey: pk(outsiderSk) })).toMatchObject({
      ok: false,
      reason: "relay_membership_required",
    })
    const tag = ownerTag(agentSk, memberSk)
    const agent = { tenant: t, pubkey: pk(agentSk), authTag: tag, authCreatedAt: now() }
    expect(await requestAdmission(env, agent)).toMatchObject({ ok: false, reason: "relay_membership_required" })

    const open = makeNamespace({ REQUIRE_RELAY_MEMBERSHIP: "true", ALLOW_NIP_OA_AUTH: "true" })
    const env2 = { NOSTR_RELAY: open.namespace } as never
    await requestAdmission(env2, { tenant: t, pubkey: pk(ownerSk) })
    await command(open.dos.get(t)!, t, ownerSk, 9030, [["p", pk(memberSk)]])
    expect(await requestAdmission(env2, agent)).toEqual({ ok: true, via: "owner", owner: pk(memberSk) })
    // The tag as JSON text works too, and a time window the NIP-98 event misses voids it.
    expect(await requestAdmission(env2, { ...agent, authTag: JSON.stringify(tag) })).toMatchObject({ ok: true, via: "owner" })
    const windowed = ownerTag(agentSk, memberSk, `created_at<${now() - 5}`)
    expect(await requestAdmission(env2, { ...agent, authTag: windowed })).toMatchObject({ ok: false })
    expect(await requestAdmission(env2, { ...agent, authCreatedAt: undefined as never })).toMatchObject({ ok: false })
  })

  test("a ban on the attested owner refuses the agent", async () => {
    const { namespace, dos } = makeNamespace()
    const env = { NOSTR_RELAY: namespace } as never
    const t = "school.test"
    const agent = { tenant: t, pubkey: pk(agentSk), authTag: ownerTag(agentSk, outsiderSk), authCreatedAt: now() }
    expect(await requestAdmission(env, agent)).toEqual({ ok: true, via: "open" })
    await command(dos.get(t)!, t, ownerSk, 9040, [["p", pk(outsiderSk)]])
    expect(await requestAdmission(env, agent)).toEqual({ ok: false, reason: "banned", message: BAN_MESSAGE })
    expect(await requestAdmission(env, { tenant: t, pubkey: pk(agentSk) })).toEqual({ ok: true, via: "open" })
  })

  test("bad arguments and unknown tenants throw instead of answering", async () => {
    const { namespace } = makeNamespace()
    const env = { NOSTR_RELAY: namespace, ALLOWED_HOSTS: "school.test" } as never
    const ok = { tenant: "school.test", pubkey: pk(memberSk) }
    expect(await requestAdmission(env, ok)).toEqual({ ok: true, via: "open" })
    await expect(requestAdmission(env, { ...ok, tenant: "evil.test" })).rejects.toThrow("unknown tenant")
    await expect(requestAdmission(env, { ...ok, tenant: "" })).rejects.toThrow("tenant required")
    await expect(requestAdmission(env, { ...ok, pubkey: "abc" })).rejects.toThrow("64 lowercase hex")
    await expect(requestAdmission(env, { ...ok, pubkey: pk(memberSk).toUpperCase() })).rejects.toThrow("64 lowercase hex")
    await expect(requestAdmission(env, { ...ok, authCreatedAt: 1.5 })).rejects.toThrow("integer")
    await expect(requestAdmission(env, { ...ok, authTag: [1] as never })).rejects.toThrow("authTag")
    await expect(requestAdmission(env, undefined as never)).rejects.toThrow("arguments required")
  })

  test("a Durable Object that fails is an error, not a refusal", async () => {
    const env = {
      NOSTR_RELAY: { idFromName: (n: string) => n, get: () => ({ fetch: async () => new Response("boom", { status: 500 }) }) },
    } as never
    await expect(requestAdmission(env, { tenant: "t.test", pubkey: pk(memberSk) })).rejects.toThrow("relay answered 500")
  })
})

describe("the internal path stays internal", () => {
  const post = (url: string, headers: Record<string, string> = {}) =>
    new Request(url, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify({ pubkey: pk(memberSk) }) })

  test("the public Worker answers 404 on the path, with or without the marker", async () => {
    const { namespace, seen } = makeNamespace()
    const env = { NOSTR_RELAY: namespace } as never
    for (const headers of [{}, { [INTERNAL_HEADER]: "admission" }]) {
      const res = await worker.fetch(post(`https://school.test${ADMISSION_PATH}`, headers), env)
      expect(res.status).toBe(404)
    }
    expect(seen).toEqual([])
  })

  test("the public Worker deletes a client-sent marker before the Durable Object sees the request", async () => {
    const { namespace, seen } = makeNamespace()
    const env = { NOSTR_RELAY: namespace } as never
    await worker.fetch(post("https://school.test/query", { [INTERNAL_HEADER]: "admission", "x-pubkey": pk(memberSk) }), env)
    expect(seen).toHaveLength(1)
    expect(seen[0]!.headers.has(INTERNAL_HEADER)).toBe(false)
  })

  test("without the marker the Durable Object does not answer the admission question", async () => {
    const relay = makeDo()
    const res = await relay.fetch(post(`https://school.test${ADMISSION_PATH}`, {}))
    expect(res.status).not.toBe(200)
    expect(await res.text()).not.toContain('"ok"')
  })

  test("the admission question does not bind a tenant or add a NIP-42 authority", async () => {
    const relay = makeDo({ RELAY_URLS: "ws://school.test" })
    const res = await relay.fetch(post(`https://school.test${ADMISSION_PATH}`, { [INTERNAL_HEADER]: "admission" }))
    expect(res.status).toBe(200)
    // A later public request on another host still binds fresh: nothing was fixed by the internal call.
    const other = await relay.fetch(
      new Request("http://other.test/query", { method: "POST", headers: { "x-pubkey": pk(memberSk) }, body: JSON.stringify({ kinds: [1] }) })
    )
    expect(other.status).toBe(200)
  })

  test("stripInternal returns the request itself when it has no marker", () => {
    const req = new Request("https://x.test/")
    expect(stripInternal(req)).toBe(req)
    const marked = new Request("https://x.test/", { headers: { [INTERNAL_HEADER]: "1", accept: "text/plain" } })
    const clean = stripInternal(marked)
    expect(clean.headers.has(INTERNAL_HEADER)).toBe(false)
    expect(clean.headers.get("accept")).toBe("text/plain")
  })
})
