/**
 * The Worker's media path (placement B): media is served in the Worker from R2,
 * and every media request makes exactly ONE call to the tenant's object, to
 * MEDIA_AUTHORIZE_PATH (BE-4). `MEDIA_VIA_OBJECT=true` forwards media to the
 * object as before.
 */
import { describe, expect, test } from "vite-plus/test"
import { finalizeEvent, getPublicKey } from "../../../../wrappers/pure.js"
import { makeWorld } from "../../../../testing/do-relay.js"
import { INTERNAL_HEADER, MEDIA_AUTHORIZE_PATH, MEDIA_GATE_HEADER } from "../RelayAuthority.js"
import { RELAY_CORS_HEADERS } from "../Cors.js"
import worker from "../worker.js"
import { fakeBucket, type FakeMediaBucket } from "./FakeMediaBucket.js"

const HOST = "relay.test"
const sk = (n: number) => new Uint8Array(32).fill(n)
const ownerSk = sk(2)
const memberSk = sk(4)
const outsiderSk = sk(5)
const pk = getPublicKey
const now = () => Math.floor(Date.now() / 1000)

const BODY = new TextEncoder().encode("hello media")
const sha256 = async (bytes: Uint8Array): Promise<string> =>
  Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)), (b) => b.toString(16).padStart(2, "0")).join("")

const token = (verb: "get" | "upload" | "delete", sha: string, key: Uint8Array = memberSk, extra: string[][] = []): string => {
  const event = finalizeEvent(
    {
      kind: 24242,
      created_at: now(),
      content: verb,
      tags: [["t", verb], ["x", sha], ["expiration", String(now() + 55)], ["server", HOST], ...extra],
    },
    key
  )
  return `Nostr ${btoa(JSON.stringify(event)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")}`
}

const put = async (key: Uint8Array = memberSk, extra: Record<string, string> = {}): Promise<Request> => {
  const sha = await sha256(BODY)
  return new Request(`https://${HOST}/upload`, {
    method: "PUT",
    headers: { authorization: token("upload", sha, key), "x-sha-256": sha, ...extra },
    body: BODY,
  })
}
const read = async (method: "GET" | "HEAD", key: Uint8Array = memberSk, extra: Record<string, string> = {}): Promise<Request> => {
  const sha = await sha256(BODY)
  return new Request(`https://${HOST}/media/${sha}`, { method, headers: { authorization: token("get", sha, key), ...extra } })
}

interface Seen {
  readonly tenant: string
  readonly method: string
  readonly path: string
  readonly internal: string | null
  readonly body: string
}

/** A NOSTR_RELAY namespace whose stub answers with `respond` and records every fetch. */
const fakeWorld = (respond: (request: Request) => Response | Promise<Response>, env: Record<string, unknown> = {}) => {
  const seen: Seen[] = []
  const bucket = fakeBucket()
  const namespace = {
    idFromName: (name: string) => name,
    get: (tenant: string) => ({
      fetch: async (request: Request) => {
        const url = new URL(request.url)
        seen.push({
          tenant,
          method: request.method,
          path: url.pathname,
          internal: request.headers.get(INTERNAL_HEADER),
          body: request.method === "POST" ? await request.clone().text() : "",
        })
        return respond(request)
      },
    }),
  }
  return { env: { NOSTR_RELAY: namespace, MEDIA: bucket, ...env } as never, seen, bucket }
}

const okJson = (body: unknown) => new Response(JSON.stringify(body), { headers: { "content-type": "application/json" } })
const member = () => okJson({ ok: true, role: "member" })

/** Store BODY in the bucket, as an upload would. */
const seed = async (bucket: FakeMediaBucket) => {
  const sha = await sha256(BODY)
  bucket.store.set(`${sha}.bin`, { data: BODY, meta: { mime: "application/octet-stream", ext: "bin", size: String(BODY.byteLength), uploaded: "1" } })
  bucket.calls.length = 0
}

const expectOneAuthorize = (seen: Seen[], verb: "get" | "upload", pubkey?: string) => {
  expect(seen).toHaveLength(1)
  expect(seen[0]).toMatchObject({ tenant: HOST, method: "POST", path: MEDIA_AUTHORIZE_PATH, internal: "admission" })
  const body = JSON.parse(seen[0]?.body ?? "{}") as Record<string, unknown>
  expect(body.verb).toBe(verb)
  expect(body.pubkey).toBe(pubkey)
  return body
}

const expectCors = (res: Response) => {
  for (const [name, value] of Object.entries(RELAY_CORS_HEADERS)) expect(res.headers.get(name)).toBe(value)
}

describe("Worker media: exactly one object call per request, to the authorize path", () => {
  test("GET and HEAD of a stored blob", async () => {
    for (const method of ["GET", "HEAD"] as const) {
      const w = fakeWorld(member)
      await seed(w.bucket)
      const res = await worker.fetch(await read(method), w.env)
      expect(res.status).toBe(200)
      expectCors(res)
      if (method === "GET") expect(new Uint8Array(await res.arrayBuffer())).toEqual(BODY)
      expectOneAuthorize(w.seen, "get", pk(memberSk))
      expect(w.bucket.calls).toEqual(method === "GET" ? ["list", "head", "get"] : ["list", "head"])
    }
  })

  test("PUT stores the blob and answers the descriptor", async () => {
    const w = fakeWorld(member)
    const res = await worker.fetch(await put(), w.env)
    expect(res.status).toBe(200)
    expectCors(res)
    expect(await res.json()).toMatchObject({ sha256: await sha256(BODY), size: BODY.byteLength })
    expectOneAuthorize(w.seen, "upload", pk(memberSk))
    // The uploader marker, then the blob if absent, then one head for a racing
    // delete and one of the marker for a racing takedown.
    expect(w.bucket.calls).toEqual(["put", "head", "put", "head", "head"])
  })

  test("the NIP-OA tag and the proof's created_at ride along", async () => {
    const w = fakeWorld(member)
    const tag = JSON.stringify(["auth", pk(ownerSk), "", "0".repeat(128)])
    await worker.fetch(await read("GET", memberSk, { "x-auth-tag": tag }), w.env)
    const body = expectOneAuthorize(w.seen, "get", pk(memberSk))
    expect(body.authTag).toBe(tag)
    expect(typeof body.authCreatedAt).toBe("number")
  })

  test("a request failing a local check asks gate-only, then answers its own error", async () => {
    for (const method of ["GET", "HEAD", "PUT"] as const) {
      const w = fakeWorld(() => okJson({ ok: true, role: "open" }))
      const path = method === "PUT" ? "/upload" : `/media/${"a".repeat(64)}`
      const res = await worker.fetch(new Request(`https://${HOST}${path}`, { method }), w.env)
      expect(res.status).toBe(401)
      expectOneAuthorize(w.seen, method === "PUT" ? "upload" : "get")
      expect(w.bucket.calls).toEqual([])
    }
  })

  test("denied: the object's status and message, no storage touched", async () => {
    for (const make of [() => put(outsiderSk), () => read("GET", outsiderSk), () => read("HEAD", outsiderSk)]) {
      const w = fakeWorld(() => okJson({ ok: false, kind: "denied", status: 403, message: "relay membership required" }))
      const request = await make()
      const res = await worker.fetch(request, w.env)
      expect(res.status).toBe(403)
      if (request.method !== "HEAD") expect(await res.json()).toEqual({ error: "relay membership required" })
      expect(w.seen).toHaveLength(1)
      expect(w.seen[0]?.path).toBe(MEDIA_AUTHORIZE_PATH)
      expect(w.bucket.calls).toEqual([])
    }
  })

  test("rate: 429 with Retry-After and retry_after_secs", async () => {
    const message = "Upload limit reached: at most 30 uploads per minute per key. Try again in 42 seconds."
    const w = fakeWorld(() => okJson({ ok: false, kind: "rate", message, retryAfterSecs: 42 }))
    const res = await worker.fetch(await put(), w.env)
    expect(res.status).toBe(429)
    expect(res.headers.get("retry-after")).toBe("42")
    expect(await res.json()).toEqual({ error: message, retry_after_secs: 42 })
    expectOneAuthorize(w.seen, "upload", pk(memberSk))
    expect(w.bucket.calls).toEqual([])
  })

  test("the gate's refusal is answered as the object sent it, without the marker", async () => {
    for (const make of [() => put(), () => read("GET"), () => read("HEAD")]) {
      const w = fakeWorld(
        () =>
          new Response(JSON.stringify({ error: "import in progress" }), {
            status: 503,
            headers: { "content-type": "application/json", "retry-after": "60", [MEDIA_GATE_HEADER]: "refused" },
          })
      )
      const res = await worker.fetch(await make(), w.env)
      expect(res.status).toBe(503)
      expect(res.headers.get("retry-after")).toBe("60")
      expect(res.headers.has(MEDIA_GATE_HEADER)).toBe(false)
      expect(w.seen).toHaveLength(1)
      expect(w.bucket.calls).toEqual([])
    }
  })

  test("an object that cannot answer is a 503, never a refusal", async () => {
    const answers: Array<() => Response | Promise<Response>> = [
      () => new Response("boom", { status: 500 }),
      () => new Response(JSON.stringify({ error: "pubkey must be 64 lowercase hex" }), { status: 400 }),
      () => new Response("not json"),
      () => okJson({ ok: "maybe" }),
      () => Promise.reject(new Error("object down")),
    ]
    for (const respond of answers) {
      const w = fakeWorld(respond)
      const res = await worker.fetch(await read("GET"), w.env)
      expect(res.status).toBe(503)
      expect(await res.json()).toEqual({ error: "media authorization unavailable" })
      expect(w.seen).toHaveLength(1)
      expect(w.bucket.calls).toEqual([])
    }
  })

  test("without a MEDIA bucket: gate-only call, then 501", async () => {
    const w = fakeWorld(member, { MEDIA: undefined })
    const res = await worker.fetch(await put(), w.env)
    expect(res.status).toBe(501)
    expect(await res.json()).toEqual({ error: "media storage is not configured" })
    expectOneAuthorize(w.seen, "upload")
  })
})

describe("Worker media: what still goes to the object", () => {
  test("MEDIA_VIA_OBJECT=true forwards the original request, once, and the Worker touches no storage", async () => {
    for (const make of [() => put(), () => read("GET"), () => read("HEAD")]) {
      const w = fakeWorld(() => new Response("from the object"), { MEDIA_VIA_OBJECT: "true" })
      const request = await make()
      const res = await worker.fetch(request, w.env)
      expect(await res.text()).toBe("from the object")
      expect(w.seen).toHaveLength(1)
      expect(w.seen[0]).toMatchObject({ method: request.method, path: new URL(request.url).pathname, internal: null })
      expect(w.bucket.calls).toEqual([])
    }
  })

  test("OPTIONS preflights still go to the object", async () => {
    const w = fakeWorld(() => new Response(null, { status: 204 }))
    const res = await worker.fetch(new Request(`https://${HOST}/upload`, { method: "OPTIONS" }), w.env)
    expect(res.status).toBe(204)
    expect(w.seen).toEqual([expect.objectContaining({ method: "OPTIONS", path: "/upload" })])
  })

  test("a host ALLOWED_HOSTS does not name gets 404: no object fetch, no R2 call", async () => {
    const w = fakeWorld(member, { ALLOWED_HOSTS: "other.test" })
    for (const make of [() => put(), () => read("GET"), () => read("HEAD")]) {
      expect((await worker.fetch(await make(), w.env)).status).toBe(404)
    }
    expect(w.seen).toEqual([])
    expect(w.bucket.calls).toEqual([])
  })

  test("an unmapped host's NIP-11-shaped media GET goes to the unmapped object, never to media", async () => {
    const w = fakeWorld(() => new Response("not found", { status: 404 }), { ALLOWED_HOSTS: "other.test" })
    await worker.fetch(await read("GET", memberSk, { accept: "application/nostr+json" }), w.env)
    expect(w.seen).toEqual([expect.objectContaining({ tenant: "!unmapped", method: "GET" })])
    expect(w.bucket.calls).toEqual([])
  })
})

describe("Worker media end to end, with real relay objects", () => {
  test("upload then read: two requests, two authorize calls, nothing else reaches the object", async () => {
    const bucket = fakeBucket()
    const w = makeWorld({ MEDIA: bucket })
    const up = await worker.fetch(await put(), w.env)
    expect(up.status).toBe(200)
    const descriptor = (await up.json()) as { url: string; sha256: string }
    expect(descriptor.url).toBe(`https://${HOST}/media/${descriptor.sha256}.bin`)
    const got = await worker.fetch(await read("GET"), w.env)
    expect(got.status).toBe(200)
    expect(new Uint8Array(await got.arrayBuffer())).toEqual(BODY)
    expect(w.seen.map((s) => new URL(s.request.url).pathname)).toEqual([MEDIA_AUTHORIZE_PATH, MEDIA_AUTHORIZE_PATH])
    expect(w.seen.map((s) => s.tenant)).toEqual([HOST, HOST])
  })

  test("membership enforced: a non-member gets the media 403; the owner is served", async () => {
    const bucket = fakeBucket()
    const w = makeWorld({ MEDIA: bucket }, { REQUIRE_RELAY_MEMBERSHIP: "true", RELAY_OWNER_PUBKEY: pk(ownerSk) })
    const refused = await worker.fetch(await put(outsiderSk), w.env)
    expect(refused.status).toBe(403)
    expect(await refused.json()).toEqual({ error: "relay membership required" })
    expect(bucket.store.size).toBe(0)
    expect((await worker.fetch(await put(ownerSk), w.env)).status).toBe(200)
    expect([...bucket.store.keys()].filter((k) => !k.startsWith("_uploads/"))).toHaveLength(1)
  })

  test("an open import: the object's 503 reaches the client, unmarked, with CORS", async () => {
    const bucket = fakeBucket()
    const w = makeWorld({ MEDIA: bucket })
    w.relayOf(HOST).sql.exec("INSERT OR REPLACE INTO tenant_meta (k, v) VALUES ('import_phase', 'open')")
    for (const make of [() => put(), () => read("GET"), () => new Request(`https://${HOST}/upload`, { method: "PUT" })]) {
      const res = await worker.fetch(await make(), w.env)
      expect(res.status).toBe(503)
      expect(await res.json()).toEqual({ error: "import in progress" })
      expect(res.headers.get("retry-after")).toBe("60")
      expect(res.headers.has(MEDIA_GATE_HEADER)).toBe(false)
      expectCors(res)
    }
    expect(bucket.calls).toEqual([])
  })

  test("the upload rate limit holds across requests through the object", async () => {
    const w = makeWorld({ MEDIA: fakeBucket() })
    for (let i = 0; i < 30; i++) expect((await worker.fetch(await put(), w.env)).status).toBe(200)
    const limited = await worker.fetch(await put(), w.env)
    expect(limited.status).toBe(429)
    expect(Number(limited.headers.get("retry-after"))).toBeGreaterThanOrEqual(59)
    // reads are not limited
    expect((await worker.fetch(await read("GET"), w.env)).status).toBe(200)
  })
})

describe("Worker media: BUD-12 delete, with real relay objects", () => {
  const del = async (authorization: string, path?: string): Promise<Request> =>
    new Request(`https://${HOST}${path ?? `/${await sha256(BODY)}`}`, { method: "DELETE", headers: { authorization } })

  test("the uploader deletes once: 204, one authorize call, bytes in _trash/; the same token again is 401", async () => {
    const bucket = fakeBucket()
    const w = makeWorld({ MEDIA: bucket })
    expect((await worker.fetch(await put(), w.env)).status).toBe(200)
    const sha = await sha256(BODY)
    const tok = token("delete", sha)
    const res = await worker.fetch(await del(tok), w.env)
    expect(res.status).toBe(204)
    expectCors(res)
    expect([...bucket.store.keys()]).toEqual([`_trash/${sha}.bin`])
    expect(w.seen.map((s) => new URL(s.request.url).pathname)).toEqual([MEDIA_AUTHORIZE_PATH, MEDIA_AUTHORIZE_PATH])
    const again = await worker.fetch(await del(tok), w.env)
    expect(again.status).toBe(401)
    expect(await again.json()).toEqual({ error: "delete token already used" })
    expect((await worker.fetch(await read("GET"), w.env)).status).toBe(404)
  })

  test("membership enforced: another member is refused 403, the owner takes it down, an outsider is 403", async () => {
    const bucket = fakeBucket()
    const w = makeWorld({ MEDIA: bucket }, { REQUIRE_RELAY_MEMBERSHIP: "true", RELAY_OWNER_PUBKEY: pk(ownerSk) })
    const sha = await sha256(BODY)
    expect((await worker.fetch(await put(ownerSk), w.env)).status).toBe(200)
    // The owner adds a member who did not upload this blob.
    const add = await worker.fetch(
      new Request(`https://${HOST}/events`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-pubkey": pk(ownerSk) },
        body: JSON.stringify(finalizeEvent({ kind: 9030, created_at: now(), tags: [["p", pk(memberSk)]], content: "" }, ownerSk)),
      }),
      w.env
    )
    expect(((await add.json()) as { accepted?: boolean }).accepted).toBe(true)
    const outsider = await worker.fetch(await del(token("delete", sha, outsiderSk)), w.env)
    expect(outsider.status).toBe(403)
    expect(await outsider.json()).toEqual({ error: "relay membership required" })
    const member = await worker.fetch(await del(token("delete", sha, memberSk)), w.env)
    expect(member.status).toBe(403)
    expect(await member.json()).toEqual({ error: "not allowed by server policy" })
    const purge = await worker.fetch(await del(token("delete", sha, ownerSk, [["purge", "true"]]), `/media/${sha}.bin`), w.env)
    expect(purge.status).toBe(204)
    expect([...bucket.store.keys()]).toEqual([])
  })

  test("the CORS preflight names DELETE", async () => {
    const w = makeWorld({ MEDIA: fakeBucket() })
    const res = await worker.fetch(new Request(`https://${HOST}/${"a".repeat(64)}`, { method: "OPTIONS" }), w.env)
    expect(res.status).toBe(204)
    expect(res.headers.get("access-control-allow-methods")).toContain("DELETE")
  })

  test("MEDIA_VIA_OBJECT=true: a DELETE goes to the object, which has no delete route", async () => {
    const bucket = fakeBucket()
    const w = makeWorld({ MEDIA: bucket, MEDIA_VIA_OBJECT: "true" }, { MEDIA: bucket, MEDIA_VIA_OBJECT: "true" })
    expect((await worker.fetch(await put(), w.env)).status).toBe(200)
    const res = await worker.fetch(await del(token("delete", await sha256(BODY))), w.env)
    expect(res.status).toBe(400)
    expect(bucket.store.size).toBe(1)
  })
})
