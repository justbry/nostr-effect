import { describe, expect, test } from "vite-plus/test"
import { makeWorld } from "../../../testing/do-relay.js"
import { INTERNAL_HEADER } from "./RelayAuthority.js"
import { UNMAPPED_HEADER } from "./Tenant.js"
import worker from "./worker.js"

const HOST = "school.test"
const OWNER = "a".repeat(64)

/** A gateway stand-in that records what the Worker sends it. */
const gateway = () => {
  const received: Request[] = []
  return {
    received,
    fetcher: {
      fetch: async (request: Request) => {
        received.push(request)
        return new Response("from the gateway", { status: 200, headers: { "x-gateway": "1" } })
      },
    },
  }
}

const get = (url: string, headers: Record<string, string> = {}, method = "GET") => new Request(url, { method, headers })

describe("/git/* of a tenant host goes to the gateway", () => {
  test("forwards with the original URL, method, Host and body, and answers what the gateway answers", async () => {
    const g = gateway()
    const w = makeWorld({ ALLOWED_HOSTS: HOST, GIT: g.fetcher })
    const url = `https://${HOST}/git/${OWNER}/course.git/git-receive-pack?x=1`
    const res = await worker.fetch(
      new Request(url, { method: "POST", headers: { host: HOST, authorization: "Nostr abc", "content-type": "application/x-git-receive-pack-request" }, body: "0000" }),
      w.env
    )
    expect(res.status).toBe(200)
    expect(await res.text()).toBe("from the gateway")
    expect(res.headers.get("x-gateway")).toBe("1")
    expect(g.received).toHaveLength(1)
    const sent = g.received[0] as Request
    expect(sent.url).toBe(url)
    expect(sent.method).toBe("POST")
    expect(sent.headers.get("host")).toBe(HOST)
    expect(sent.headers.get("authorization")).toBe("Nostr abc")
    expect(sent.headers.get("content-type")).toBe("application/x-git-receive-pack-request")
    expect(await sent.text()).toBe("0000")
    expect(w.seen).toEqual([]) // the relay's object was not asked
  })

  test("with ALLOWED_HOSTS unset no host is a known tenant, so git is not forwarded", async () => {
    const g = gateway()
    const w = makeWorld({ GIT: g.fetcher })
    const res = await worker.fetch(get(`https://anything.test/git/${OWNER}/r.git/info/refs`), w.env)
    expect(g.received).toEqual([])
    expect(res.status).not.toBe(200)
  })

  test("a host that is not a tenant is not forwarded: 404, no gateway call, no object", async () => {
    const g = gateway()
    const w = makeWorld({ ALLOWED_HOSTS: HOST, GIT: g.fetcher })
    const res = await worker.fetch(get(`https://evil.test/git/${OWNER}/r.git/info/refs`), w.env)
    expect(res.status).toBe(404)
    expect(g.received).toEqual([])
    expect(w.seen).toEqual([])
  })

  test("GIT unbound: 503 git unavailable, on a tenant host only", async () => {
    const w = makeWorld({ ALLOWED_HOSTS: HOST })
    const res = await worker.fetch(get(`https://${HOST}/git/${OWNER}/r.git/info/refs`), w.env)
    expect(res.status).toBe(503)
    expect(await res.text()).toBe("git unavailable")
    expect((await worker.fetch(get(`https://evil.test/git/${OWNER}/r.git/info/refs`), w.env)).status).toBe(404)
    expect(w.seen).toEqual([])
  })

  test("a client's internal and unmapped markers never reach the gateway", async () => {
    const g = gateway()
    const w = makeWorld({ ALLOWED_HOSTS: HOST, GIT: g.fetcher })
    await worker.fetch(get(`https://${HOST}/git/${OWNER}/r.git/info/refs`, { [INTERNAL_HEADER]: "admission", [UNMAPPED_HEADER]: "1", "x-other": "kept" }), w.env)
    const sent = g.received[0] as Request
    expect(sent.headers.get(INTERNAL_HEADER)).toBeNull()
    expect(sent.headers.get(UNMAPPED_HEADER)).toBeNull()
    expect(sent.headers.get("x-other")).toBe("kept")
  })

  test("only paths under /git/ are the gateway's: /git, /gitx and /api/git/ stay with the relay", async () => {
    const g = gateway()
    const w = makeWorld({ ALLOWED_HOSTS: HOST, GIT: g.fetcher })
    for (const path of ["/git", "/gitx/a", "/api/git/a", "/"]) {
      await worker.fetch(get(`https://${HOST}${path}`), w.env)
    }
    expect(g.received).toEqual([])
    expect(w.seen).toHaveLength(4)
  })

  test("/__internal/* still answers 404, and the import door still answers before git", async () => {
    const g = gateway()
    const w = makeWorld({ ALLOWED_HOSTS: HOST, GIT: g.fetcher })
    expect((await worker.fetch(get(`https://${HOST}/__internal/git/list-bound-repos`, { [INTERNAL_HEADER]: "x" }, "POST"), w.env)).status).toBe(404)
    expect((await worker.fetch(get(`https://${HOST}/git/__internal/x`), w.env)).status).toBe(200)
    expect((await worker.fetch(get(`https://${HOST}/__import/status`), w.env)).status).toBe(404) // no token bound
    expect(g.received).toHaveLength(1)
  })
})

describe("the markers on a request to the relay's own object", () => {
  test("a client-sent internal marker is dropped whether or not it also sent the unmapped one", async () => {
    const w = makeWorld({ ALLOWED_HOSTS: HOST })
    await worker.fetch(get(`https://${HOST}/info`, { [INTERNAL_HEADER]: "admission" }), w.env)
    await worker.fetch(get(`https://${HOST}/info`, { [INTERNAL_HEADER]: "admission", [UNMAPPED_HEADER]: "1" }), w.env)
    expect(w.seen).toHaveLength(2)
    for (const { request } of w.seen) {
      expect(request.headers.get(INTERNAL_HEADER)).toBeNull()
      expect(request.headers.get(UNMAPPED_HEADER)).toBeNull()
    }
  })

  test("a non-tenant host's NIP-11 request gets the Worker's own unmapped marker and no internal one", async () => {
    const w = makeWorld({ ALLOWED_HOSTS: HOST })
    await worker.fetch(get("https://evil.test/", { accept: "application/nostr+json", [INTERNAL_HEADER]: "admission" }), w.env)
    const { tenant, request } = w.seen[0] as (typeof w.seen)[number]
    expect(tenant).toBe("!unmapped")
    expect(request.headers.get(UNMAPPED_HEADER)).toBe("1")
    expect(request.headers.get(INTERNAL_HEADER)).toBeNull()
  })
})
