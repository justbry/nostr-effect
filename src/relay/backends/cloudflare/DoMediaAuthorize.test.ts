/**
 * The relay object's media authorize call (MEDIA_AUTHORIZE_PATH): the one
 * question the Worker's media path asks per request. See media/hooks.ts.
 */
import { describe, expect, test } from "vite-plus/test"
import { finalizeEvent, getPublicKey } from "../../../wrappers/pure.js"
import { makeRelay, makeWorld, type MadeRelay } from "../../../testing/do-relay.js"
import { INTERNAL_HEADER, MEDIA_AUTHORIZE_PATH, MEDIA_GATE_HEADER } from "./RelayAuthority.js"
import { KIND_BAN } from "./DoBans.js"
import { UPLOAD_RATE_LIMIT } from "./DoMedia.js"
import { DELETE_TOKEN_MARGIN_SECS } from "./NostrRelayDO.js"
import { RELAY_CORS_HEADERS } from "./Cors.js"
import worker from "./worker.js"

const HOST = "relay.test"
const sk = (n: number) => new Uint8Array(32).fill(n)
const ownerSk = sk(2)
const adminSk = sk(3)
const memberSk = sk(4)
const outsiderSk = sk(5)
const pk = getPublicKey
const now = () => Math.floor(Date.now() / 1000)

const ENFORCED = { REQUIRE_RELAY_MEMBERSHIP: "true", RELAY_OWNER_PUBKEY: pk(ownerSk) }

const authorize = (relay: MadeRelay["relay"], body: unknown, host = HOST, headers: Record<string, string> = { [INTERNAL_HEADER]: "admission" }) =>
  relay.fetch(
    new Request(`https://${host}${MEDIA_AUTHORIZE_PATH}`, {
      method: "POST",
      headers: { "content-type": "application/json", ...headers },
      body: JSON.stringify(body),
    })
  )

const answer = async (relay: MadeRelay["relay"], body: unknown) => {
  const res = await authorize(relay, body)
  expect(res.status).toBe(200)
  expect(res.headers.has(MEDIA_GATE_HEADER)).toBe(false)
  return res.json()
}

const command = async (relay: MadeRelay["relay"], signer: Uint8Array, kind: number, tags: string[][]) => {
  const res = await relay.fetch(
    new Request(`https://${HOST}/events`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-pubkey": pk(signer) },
      body: JSON.stringify(finalizeEvent({ kind, created_at: now(), tags, content: "" }, signer)),
    })
  )
  expect(((await res.json()) as { accepted?: boolean }).accepted).toBe(true)
}

const DENIED = { ok: false, kind: "denied", status: 403, message: "relay membership required" }

describe("media authorize: the gate", () => {
  test("an open import answers the public 503, marked as the gate's refusal", async () => {
    const made = makeRelay()
    made.sql.exec("INSERT OR REPLACE INTO tenant_meta (k, v) VALUES ('import_phase', 'open')")
    for (const body of [{ verb: "get" }, { verb: "upload", pubkey: pk(memberSk) }]) {
      const res = await authorize(made.relay, body)
      expect(res.status).toBe(503)
      expect(res.headers.get(MEDIA_GATE_HEADER)).toBe("refused")
      expect(res.headers.get("retry-after")).toBe("60")
      expect(res.headers.get("access-control-allow-origin")).toBe("*")
      expect(await res.json()).toEqual({ error: "import in progress" })
    }
  })

  test("an object bound to another tenant answers the public 404, marked", async () => {
    const made = makeRelay()
    expect(await answer(made.relay, { verb: "get" })).toEqual({ ok: true, role: "open" })
    const res = await authorize(made.relay, { verb: "get" }, "other.test")
    expect(res.status).toBe(404)
    expect(res.headers.get(MEDIA_GATE_HEADER)).toBe("refused")
    expect(await res.text()).toBe("not found")
  })

  test("the call binds the tenant and sets the backup alarm, as a public request does", async () => {
    const made = makeRelay({ BACKUP: {} })
    expect(made.alarm()).toBeNull()
    await answer(made.relay, { verb: "get" })
    expect(made.alarm()).not.toBeNull()
    // bound: another host is now refused
    expect((await authorize(made.relay, { verb: "get" }, "other.test")).status).toBe(404)
    expect(made.sql.exec("SELECT v FROM tenant_meta WHERE k = 'tenant'").toArray()).toEqual([{ v: HOST }])
    // the key only: the internal URL's authority is not learned for NIP-42
    expect(made.sql.exec("SELECT k FROM tenant_meta WHERE k LIKE 'authority:%'").toArray()).toEqual([])
  })

  test("without a pubkey it is gate-only: open, even for a members-only relay", async () => {
    const made = makeRelay(ENFORCED)
    expect(await answer(made.relay, { verb: "get" })).toEqual({ ok: true, role: "open" })
    expect(await answer(made.relay, { verb: "upload" })).toEqual({ ok: true, role: "open" })
  })

  test("a malformed question is a 400, never an answer", async () => {
    const made = makeRelay()
    expect((await authorize(made.relay, { verb: "mirror" })).status).toBe(400)
    // delete needs the token id (64 hex) and its created_at
    expect((await authorize(made.relay, { verb: "delete", pubkey: pk(memberSk), authCreatedAt: now() })).status).toBe(400)
    expect((await authorize(made.relay, { verb: "delete", pubkey: pk(memberSk), tokenId: "x", authCreatedAt: now() })).status).toBe(400)
    expect((await authorize(made.relay, { verb: "delete", pubkey: pk(memberSk), tokenId: "a".repeat(64) })).status).toBe(400)
    expect((await authorize(made.relay, { verb: "get", pubkey: "ABC" })).status).toBe(400)
    const res = await made.relay.fetch(
      new Request(`https://${HOST}${MEDIA_AUTHORIZE_PATH}`, { method: "POST", headers: { [INTERNAL_HEADER]: "admission" }, body: "{" })
    )
    expect(res.status).toBe(400)
  })
})

describe("media authorize: admission", () => {
  test("membership enforced: roles for members, the media 403 for an outsider and a banned member", async () => {
    const made = makeRelay(ENFORCED)
    await command(made.relay, ownerSk, 9030, [["p", pk(adminSk)], ["role", "admin"]])
    await command(made.relay, ownerSk, 9030, [["p", pk(memberSk)]])
    expect(await answer(made.relay, { verb: "get", pubkey: pk(ownerSk) })).toEqual({ ok: true, role: "owner" })
    expect(await answer(made.relay, { verb: "get", pubkey: pk(adminSk) })).toEqual({ ok: true, role: "admin" })
    expect(await answer(made.relay, { verb: "upload", pubkey: pk(memberSk) })).toEqual({ ok: true, role: "member" })
    expect(await answer(made.relay, { verb: "get", pubkey: pk(outsiderSk) })).toEqual(DENIED)
    expect(await answer(made.relay, { verb: "upload", pubkey: pk(outsiderSk) })).toEqual(DENIED)
    await command(made.relay, ownerSk, KIND_BAN, [["p", pk(memberSk)]])
    expect(await answer(made.relay, { verb: "get", pubkey: pk(memberSk) })).toEqual(DENIED)
  })

  test("membership off: anyone is open, and a ban still refuses", async () => {
    const made = makeRelay({ RELAY_OWNER_PUBKEY: pk(ownerSk) })
    expect(await answer(made.relay, { verb: "get", pubkey: pk(outsiderSk) })).toEqual({ ok: true, role: "open" })
    await command(made.relay, ownerSk, KIND_BAN, [["p", pk(outsiderSk)]])
    expect(await answer(made.relay, { verb: "get", pubkey: pk(outsiderSk) })).toEqual(DENIED)
  })
})

describe("media authorize: the upload rate limit", () => {
  test("each upload takes one slot; the 31st in a minute is a rate answer; get takes none", async () => {
    const made = makeRelay()
    const key = pk(memberSk)
    for (let i = 0; i < 2 * UPLOAD_RATE_LIMIT; i++) await answer(made.relay, { verb: "get", pubkey: key })
    for (let i = 0; i < UPLOAD_RATE_LIMIT; i++) {
      expect(await answer(made.relay, { verb: "upload", pubkey: key })).toEqual({ ok: true, role: "open" })
    }
    const limited = (await answer(made.relay, { verb: "upload", pubkey: key })) as Record<string, unknown>
    expect(limited).toMatchObject({ ok: false, kind: "rate" })
    expect(limited.message).toMatch(/^Upload limit reached: at most 30 uploads per minute per key\. Try again in \d+ seconds?\.$/)
    expect(limited.retryAfterSecs).toBeGreaterThanOrEqual(59)
    // per key, and a get is still answered
    expect(await answer(made.relay, { verb: "upload", pubkey: pk(outsiderSk) })).toEqual({ ok: true, role: "open" })
    expect(await answer(made.relay, { verb: "get", pubkey: key })).toEqual({ ok: true, role: "open" })
  })

  test("a gate-only upload question and a refused one take no slot", async () => {
    const made = makeRelay(ENFORCED)
    for (let i = 0; i < 2 * UPLOAD_RATE_LIMIT; i++) {
      await answer(made.relay, { verb: "upload" })
      expect(await answer(made.relay, { verb: "upload", pubkey: pk(outsiderSk) })).toEqual(DENIED)
    }
    for (let i = 0; i < UPLOAD_RATE_LIMIT; i++) {
      expect(await answer(made.relay, { verb: "upload", pubkey: pk(ownerSk) })).toEqual({ ok: true, role: "owner" })
    }
  })
})

describe("media authorize: delete (BUD-12)", () => {
  const del = (pubkey: string, tokenId: string, authCreatedAt = now()) => ({ verb: "delete", pubkey, tokenId, authCreatedAt })
  const tokenRows = (made: MadeRelay) => made.sql.exec("SELECT id, keep_until FROM media_delete_tokens ORDER BY id").toArray()

  test("a token is one-time: the second use is a 401 denial", async () => {
    const made = makeRelay()
    const id = "a".repeat(64)
    const createdAt = now()
    expect(await answer(made.relay, del(pk(memberSk), id, createdAt))).toEqual({ ok: true, role: "open" })
    expect(await answer(made.relay, del(pk(memberSk), id, createdAt))).toEqual({
      ok: false,
      kind: "denied",
      status: 401,
      message: "delete token already used",
    })
    // kept until created_at + 3600, the end of the proof window, plus the margin
    expect(tokenRows(made)).toEqual([{ id, keep_until: createdAt + 3600 + DELETE_TOKEN_MARGIN_SECS }])
  })

  test("a token the Worker accepted at the window's edge cannot replay when this object's clock reads later", async () => {
    const made = makeRelay()
    const relay = made.relay as unknown as { consumeDeleteToken(id: string, createdAt: number, nowSec: number): boolean }
    const id = "9".repeat(64)
    const createdAt = 1_800_000_000
    expect(relay.consumeDeleteToken(id, createdAt, createdAt + 10)).toBe(true)
    // The Worker accepts until created_at + 3600 by its own clock; the object reads its clock after that.
    for (const late of [3600, 3601, 3600 + DELETE_TOKEN_MARGIN_SECS]) {
      expect(relay.consumeDeleteToken(id, createdAt, createdAt + late)).toBe(false)
    }
    // A token created 5 s in the future (the skew allowed) is kept as long past its own window.
    const future = "8".repeat(64)
    expect(relay.consumeDeleteToken(future, createdAt + 5, createdAt)).toBe(true)
    expect(relay.consumeDeleteToken(future, createdAt + 5, createdAt + 5 + 3601)).toBe(false)
  })

  test("a far-future created_at cannot pin a row past now + 5 s + 3600 s", async () => {
    const made = makeRelay()
    const at = now()
    await answer(made.relay, del(pk(memberSk), "b".repeat(64), at + 10 * 365 * 86400))
    const [row] = tokenRows(made) as Array<{ keep_until: number }>
    expect(row!.keep_until).toBeGreaterThanOrEqual(at + 5 + 3600 + DELETE_TOKEN_MARGIN_SECS)
    expect(row!.keep_until).toBeLessThanOrEqual(at + 5 + 3600 + DELETE_TOKEN_MARGIN_SECS + 2)
  })

  test("expired ids are pruned on the next delete question", async () => {
    const made = makeRelay()
    made.sql.exec("INSERT INTO media_delete_tokens (id, keep_until) VALUES (?, ?)", "c".repeat(64), now() - 1)
    await answer(made.relay, del(pk(memberSk), "d".repeat(64)))
    expect(tokenRows(made).map((r) => r.id)).toEqual(["d".repeat(64)])
  })

  test("a refused signer's token is not consumed; get and upload never record one", async () => {
    const made = makeRelay(ENFORCED)
    const id = "e".repeat(64)
    expect(await answer(made.relay, del(pk(outsiderSk), id))).toEqual(DENIED)
    await answer(made.relay, { verb: "upload", pubkey: pk(ownerSk), tokenId: "f".repeat(64), authCreatedAt: now() })
    expect(tokenRows(made)).toEqual([])
    await command(made.relay, ownerSk, 9030, [["p", pk(outsiderSk)]])
    expect(await answer(made.relay, del(pk(outsiderSk), id))).toEqual({ ok: true, role: "member" })
  })

  test("membership enforced: owner, admin and member roles", async () => {
    const made = makeRelay(ENFORCED)
    await command(made.relay, ownerSk, 9030, [["p", pk(adminSk)], ["role", "admin"]])
    await command(made.relay, ownerSk, 9030, [["p", pk(memberSk)]])
    expect(await answer(made.relay, del(pk(ownerSk), "1".repeat(64)))).toEqual({ ok: true, role: "owner" })
    expect(await answer(made.relay, del(pk(adminSk), "2".repeat(64)))).toEqual({ ok: true, role: "admin" })
    expect(await answer(made.relay, del(pk(memberSk), "3".repeat(64)))).toEqual({ ok: true, role: "member" })
  })

  test("membership off: the owner still has its role (an open relay stores no admins)", async () => {
    const made = makeRelay({ RELAY_OWNER_PUBKEY: pk(ownerSk) })
    expect(await answer(made.relay, del(pk(ownerSk), "1".repeat(64)))).toEqual({ ok: true, role: "owner" })
    expect(await answer(made.relay, del(pk(outsiderSk), "3".repeat(64)))).toEqual({ ok: true, role: "open" })
    // a get still answers "open" for everyone on an open relay, as before
    expect(await answer(made.relay, { verb: "get", pubkey: pk(ownerSk) })).toEqual({ ok: true, role: "open" })
  })

  test("only RELAY_OWNER_PUBKEY is the owner; a stored owner row answers admin", async () => {
    for (const env of [ENFORCED, { RELAY_OWNER_PUBKEY: pk(ownerSk) }, {}]) {
      const made = makeRelay(env)
      made.sql.exec("INSERT INTO relay_members (pubkey, role, added_at) VALUES (?, 'owner', 0)", pk(adminSk))
      expect(await answer(made.relay, del(pk(adminSk), "5".repeat(64)))).toEqual({ ok: true, role: "admin" })
      if (env === ENFORCED) {
        expect(await answer(made.relay, { verb: "upload", pubkey: pk(adminSk) })).toEqual({ ok: true, role: "admin" })
        expect(await answer(made.relay, del(pk(ownerSk), "6".repeat(64)))).toEqual({ ok: true, role: "owner" })
      }
    }
  })

  test("a banned uploader cannot delete", async () => {
    const made = makeRelay({ RELAY_OWNER_PUBKEY: pk(ownerSk) })
    await command(made.relay, ownerSk, KIND_BAN, [["p", pk(memberSk)]])
    expect(await answer(made.relay, del(pk(memberSk), "4".repeat(64)))).toEqual(DENIED)
  })
})

describe("media authorize: who can reach it", () => {
  test("without the internal marker the object does not answer it", async () => {
    const made = makeRelay()
    const res = await authorize(made.relay, { verb: "get" }, HOST, {})
    expect(res.status).not.toBe(200)
    expect(res.headers.has(MEDIA_GATE_HEADER)).toBe(false)
  })

  test("the Worker 404s the path from outside, marker or not, and calls no object", async () => {
    const w = makeWorld()
    for (const headers of [{}, { [INTERNAL_HEADER]: "admission" }]) {
      const res = await worker.fetch(
        new Request(`https://${HOST}${MEDIA_AUTHORIZE_PATH}`, { method: "POST", headers, body: JSON.stringify({ verb: "get" }) }),
        w.env
      )
      expect(res.status).toBe(404)
    }
    expect(w.seen).toEqual([])
  })
})

describe("the object's own media branch", () => {
  const get = (relay: MadeRelay["relay"]) => relay.fetch(new Request(`https://${HOST}/media/${"a".repeat(64)}`))

  test("is closed unless MEDIA_VIA_OBJECT is true (the Worker serves media)", async () => {
    const res = await get(makeRelay().relay)
    expect(res.status).toBe(404)
    expect(await res.text()).toBe("not found")
  })

  test("serves media under the rollback switch, with the shared CORS headers", async () => {
    const res = await get(makeRelay({ MEDIA_VIA_OBJECT: "true" }).relay)
    expect(res.status).toBe(501) // no MEDIA bucket bound
    for (const [name, value] of Object.entries(RELAY_CORS_HEADERS)) expect(res.headers.get(name)).toBe(value)
  })
})
