import { readFileSync } from "node:fs"
import { DatabaseSync } from "node:sqlite"
import { describe, expect, test } from "vite-plus/test"
import { schnorr } from "@noble/curves/secp256k1"
import { bytesToHex } from "@noble/hashes/utils"
import {
  claimInvite,
  handleInviteRoutes,
  initInviteSchema,
  mintInvite,
  policyReceiptFor,
  type InviteRoutesDeps,
  type InviteSql,
  type MemberStore,
} from "./DoInvites.js"
import { createMembership } from "./DoMembership.js"
import type { SqlStorage } from "./DoSqliteStore.js"
import { devOnlyVars, isDevStage } from "./DevFlags.js"

const makeSql = (): InviteSql => {
  const db = new DatabaseSync(":memory:")
  return {
    exec: (query: string, ...params: unknown[]) => {
      const stmt = db.prepare(query)
      const reads = /^\s*(select|pragma)/i.test(query)
      const rows = reads ? (stmt.all(...(params as never[])) as never[]) : []
      if (!reads) stmt.run(...(params as never[]))
      return { toArray: () => rows } as never
    },
  }
}

const pk = () => bytesToHex(schnorr.getPublicKey(schnorr.utils.randomPrivateKey()))
const NOW = 1_000_000

const setup = () => {
  const sql = makeSql()
  initInviteSchema(sql)
  const m = createMembership(sql as unknown as SqlStorage, { enforced: false })
  const owner = pk()
  m.setRole(owner, "owner")
  return { sql, m, owner }
}

const errorOf = (fn: () => unknown): { status: number; message: string } => {
  try {
    fn()
  } catch (e) {
    return { status: (e as { status: number }).status, message: (e as Error).message }
  }
  throw new Error("expected an InviteError")
}

describe("mint", () => {
  test("owner and admin mint; member and stranger get 403", () => {
    const { sql, m, owner } = setup()
    const admin = pk()
    const member = pk()
    m.setRole(admin, "admin")
    m.setRole(member, "member")
    expect(mintInvite(sql, m, "h", owner, {}, NOW).code).toMatch(/^v2\.[A-Za-z0-9_-]{43}$/)
    expect(mintInvite(sql, m, "h", admin, {}, NOW).code).toMatch(/^v2\./)
    expect(errorOf(() => mintInvite(sql, m, "h", member, {}, NOW)).status).toBe(403)
    expect(errorOf(() => mintInvite(sql, m, "h", pk(), {}, NOW)).status).toBe(403)
  })

  test("validates ttl and max_uses", () => {
    const { sql, m, owner } = setup()
    expect(errorOf(() => mintInvite(sql, m, "h", owner, { ttl_secs: 5 }, NOW)).status).toBe(400)
    expect(errorOf(() => mintInvite(sql, m, "h", owner, { max_uses: 0 }, NOW)).status).toBe(400)
    expect(mintInvite(sql, m, "h", owner, { max_uses: 3 }, NOW).uses_remaining).toBe(3)
  })

  test("stores only a hash of the code", () => {
    const { sql, m, owner } = setup()
    const { code } = mintInvite(sql, m, "h", owner, {}, NOW)
    const rows = sql.exec<{ token_hash: string }>("SELECT token_hash FROM relay_invites").toArray()
    expect(rows).toHaveLength(1)
    expect(rows[0]?.token_hash).not.toContain(code.slice(3))
  })
})

describe("claim", () => {
  test("joins once, then reports already_member without consuming a use", () => {
    const { sql, m, owner } = setup()
    const { code } = mintInvite(sql, m, "h", owner, { max_uses: 1 }, NOW)
    const joiner = pk()
    expect(claimInvite(sql, m, "h", joiner, code, NOW)).toEqual({ status: "joined", role: "member" })
    expect(m.roleOf(joiner)).toBe("member")
    expect(claimInvite(sql, m, "h", joiner, code, NOW).status).toBe("already_member")
  })

  test("an exhausted code refuses a new key", () => {
    const { sql, m, owner } = setup()
    const { code } = mintInvite(sql, m, "h", owner, { max_uses: 1 }, NOW)
    claimInvite(sql, m, "h", pk(), code, NOW)
    expect(errorOf(() => claimInvite(sql, m, "h", pk(), code, NOW))).toEqual({ status: 403, message: "invite_exhausted" })
  })

  test("an expired code is invite_expired", () => {
    const { sql, m, owner } = setup()
    const { code } = mintInvite(sql, m, "h", owner, { ttl_secs: 60 }, NOW)
    expect(errorOf(() => claimInvite(sql, m, "h", pk(), code, NOW + 60))).toEqual({ status: 403, message: "invite_expired" })
  })

  test("garbage and unknown codes are invite_invalid", () => {
    const { sql, m } = setup()
    expect(errorOf(() => claimInvite(sql, m, "h", pk(), "garbage.code", NOW)).message).toBe("invite_invalid")
    const unknown = `v2.${"A".repeat(43)}`
    expect(errorOf(() => claimInvite(sql, m, "h", pk(), unknown, NOW)).message).toBe("invite_invalid")
  })

  test("a code minted for one host fails on another with 403", () => {
    const { sql, m, owner } = setup()
    const { code } = mintInvite(sql, m, "a.example", owner, {}, NOW)
    const joiner = pk()
    expect(errorOf(() => claimInvite(sql, m, "b.example", joiner, code, NOW))).toEqual({ status: 403, message: "invite_invalid" })
    expect(m.roleOf(joiner)).toBeUndefined()
    expect(claimInvite(sql, m, "a.example", joiner, code, NOW).status).toBe("joined")
  })

  test("a configured policy needs the matching receipt", () => {
    const { sql, m, owner } = setup()
    const { code } = mintInvite(sql, m, "h", owner, {}, NOW)
    const opts = { policyVersion: "v1" }
    expect(errorOf(() => claimInvite(sql, m, "h", pk(), code, NOW, opts)).message).toBe("join_policy_required")
    expect(
      errorOf(() => claimInvite(sql, m, "h", pk(), code, NOW, { ...opts, policyReceipt: "nope" })).message
    ).toBe("join_policy_required")
    const receipt = policyReceiptFor("h", code, "v1")
    expect(claimInvite(sql, m, "h", pk(), code, NOW, { ...opts, policyReceipt: receipt }).status).toBe("joined")
  })
})

describe("routes", () => {
  const deps = (sql: InviteSql, m: MemberStore, over: Partial<InviteRoutesDeps> = {}): InviteRoutesDeps => ({
    sql,
    members: m,
    tenant: () => "h",
    devSeed: false,
    authenticate: async (request) => request.headers.get("x-test-pubkey") ?? "",
    corsHeaders: () => ({}),
    now: () => NOW,
    ...over,
  })
  const post = (path: string, body: unknown, headers: Record<string, string> = {}) =>
    new Request(`http://h.example${path}`, {
      method: "POST",
      body: JSON.stringify(body),
      headers: { authorization: "Nostr x", ...headers },
    })
  const run = (d: InviteRoutesDeps, req: Request) => handleInviteRoutes(d, req, new URL(req.url))

  test("/dev/seed is 404 unless DEV_SEED is on, and seeds nothing when off", async () => {
    const { sql, m } = setup()
    const who = pk()
    const off = await run(deps(sql, m), post("/dev/seed", { role: "owner", pubkey: who }))
    expect(off?.status).toBe(404)
    expect(m.roleOf(who)).toBeUndefined()
    const on = await run(deps(sql, m, { devSeed: true }), post("/dev/seed", { role: "owner", pubkey: who }))
    expect(on?.status).toBe(200)
    expect(m.roleOf(who)).toBe("owner")
  })

  test("/dev/seed rejects a bad role or pubkey", async () => {
    const { sql, m } = setup()
    const d = deps(sql, m, { devSeed: true })
    expect((await run(d, post("/dev/seed", { role: "root", pubkey: pk() })))?.status).toBe(400)
    expect((await run(d, post("/dev/seed", { role: "owner", pubkey: "zz" })))?.status).toBe(400)
    expect((await run(d, post("/dev/seed", {})))?.status).toBe(200)
  })

  test("a non-admin mint is 403 and an admin mint returns code and url", async () => {
    const { sql, m, owner } = setup()
    const d = deps(sql, m)
    const member = pk()
    m.setRole(member, "member")
    const denied = await run(d, post("/api/invites", {}, { "x-test-pubkey": member }))
    expect(denied?.status).toBe(403)
    const ok = await run(d, post("/api/invites", {}, { "x-test-pubkey": owner }))
    const json = (await ok?.json()) as { code: string; url: string }
    expect(ok?.status).toBe(200)
    expect(json.url).toBe(`http://h.example/invite/${json.code}`)
  })

  test("claim over HTTP: wrong host 403, right host joined, unsigned 401", async () => {
    const { sql, m, owner } = setup()
    const minted = (await (await run(deps(sql, m), post("/api/invites", {}, { "x-test-pubkey": owner })))?.json()) as { code: string }
    const joiner = pk()
    const claim = post("/api/invites/claim", { code: minted.code }, { "x-test-pubkey": joiner })
    const wrong = await run(deps(sql, m, { tenant: () => "other" }), claim.clone())
    expect(wrong?.status).toBe(403)
    const unsigned = new Request("http://h.example/api/invites/claim", { method: "POST", body: "{}" })
    expect((await run(deps(sql, m), unsigned))?.status).toBe(401)
    const right = await run(deps(sql, m), claim)
    expect(((await right?.json()) as { status: string }).status).toBe("joined")
  })

  test("other paths are not handled", async () => {
    const { sql, m } = setup()
    const req = new Request("http://h.example/events", { method: "POST", body: "{}" })
    expect(await run(deps(sql, m), req)).toBeUndefined()
  })
})

describe("dev flags never reach prod", () => {
  test("only dev-like stages count as dev", () => {
    for (const s of ["dev", "local", "dev_jmac", "dev-jmac"]) expect(isDevStage(s)).toBe(true)
    for (const s of ["prod", "production", "staging", "pr-12", "devops", "development"]) expect(isDevStage(s)).toBe(false)
  })

  test("DEV_SEED and DEV_PUBKEY_HEADER are bound on a dev stage", () => {
    const env = { DEV_SEED: "true", DEV_PUBKEY_HEADER: "true" }
    expect(devOnlyVars("dev_jmac", env, ["dev"])).toEqual(env)
    expect(devOnlyVars("dev_jmac", {}, ["dev"])).toEqual({})
  })

  test("prod, any non-dev stage, and deploy refuse them", () => {
    for (const name of ["DEV_SEED", "DEV_PUBKEY_HEADER"]) {
      expect(() => devOnlyVars("prod", { [name]: "true" }, ["deploy"])).toThrow(/dev-only/)
      expect(() => devOnlyVars("staging", { [name]: "true" }, ["dev"])).toThrow(/dev-only/)
      expect(() => devOnlyVars("dev", { [name]: "true" }, ["deploy"])).toThrow(/dev-only/)
    }
    expect(devOnlyVars("prod", {}, ["deploy"])).toEqual({})
  })

  test("alchemy.run.ts binds them only through devOnlyVars", () => {
    const stack = readFileSync("alchemy.run.ts", "utf8")
    expect(stack).toContain("devOnlyVars(stage, process.env, process.argv)")
    const optionalList = stack.match(/optional\(\[([^\]]*)\]/)?.[1] ?? ""
    expect(optionalList).not.toContain("DEV_")
  })
})
