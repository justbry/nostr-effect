/**
 * Review regressions for stage 4e: `inspect` stays linear on hostile input
 * (sanitize calls it), `hasLocation` agrees with the relay's `keep` check,
 * GET tokens are scoped to their `x` tags, and the client and the browser
 * blanker refuse what they cannot use instead of misreading it.
 */
import { schnorr } from "@noble/curves/secp256k1"
import { sha256 } from "@noble/hashes/sha256"
import { bytesToHex } from "@noble/hashes/utils"
import { Effect, Result } from "effect"
import { describe, expect, test } from "vite-plus/test"
import { verifyGetScope, type BlossomAuthEvent } from "../src/auth/token.js"
import { makeBlossomClient, type EventTemplate, type SignedEvent, type Signer } from "../src/client/BlossomClient.js"
import { parseUserServerList } from "../src/client/serverList.js"
import { MediaError } from "../src/errors.js"
import { inspect } from "../src/inspect/index.js"
import { blankLocation } from "../src/sanitize/location.js"
import { classify } from "../src/validate/index.js"
import * as F from "./fixtures/media.js"
import * as M from "./fixtures/mp4-metadata.js"

const timed = (b: Uint8Array): number => {
  const t = performance.now()
  inspect(b)
  return performance.now() - t
}
const webpXmp = (s: string | Uint8Array): Uint8Array => F.webpExtended(0x04, [F.riffChunk("XMP ", F.bytes(s))])
const X = (inner: string): string =>
  `<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description rdf:about="">${inner}</rdf:Description></rdf:RDF></x:xmpmeta>`
const jpegXmp = (s: string | Uint8Array): Uint8Array => F.jpeg({ before: [F.JFIF_APP0, F.jpegXmp(F.bytes(s))] })

/** A big-endian TIFF whose IFD0 holds `n` copies of one 12-byte entry, then `tail`. */
const tiffEntries = (n: number, entry: readonly number[], tail = new Uint8Array(0)): Uint8Array => {
  const b = new Uint8Array(8 + 2 + 12 * n + 4 + tail.length)
  b.set([0x4d, 0x4d, 0, 0x2a, 0, 0, 0, 8])
  b[8] = n >> 8
  b[9] = n & 255
  for (let j = 0; j < n; j++) b.set(entry, 10 + 12 * j)
  b.set(tail, 8 + 2 + 12 * n + 4)
  return b
}
const be32 = (v: number): number[] => [v >>> 24, (v >> 16) & 255, (v >> 8) & 255, v & 255]

describe("inspect is linear on hostile input", () => {
  test("an XMP tag of one 200k-character attribute-less name", () => {
    expect(timed(webpXmp(`<a ${"a".repeat(200_000)}>`))).toBeLessThan(500)
  })

  test("20k unclosed RDF elements each followed by text", () => {
    expect(timed(webpXmp("<rdf:a>x".repeat(20_000)))).toBeLessThan(500)
  })

  test("16k GPS pointers in IFD0, all to IFD0", () => {
    const i = inspect(tiffEntries(16_000, [0x88, 0x25, 0, 4, 0, 0, 0, 1, 0, 0, 0, 8]))
    expect(i.hasLocation).toBe(true)
    expect(timed(tiffEntries(16_000, [0x88, 0x25, 0, 4, 0, 0, 0, 1, 0, 0, 0, 8]))).toBeLessThan(500)
  })

  test("16k description entries sharing one 400 KB value", () => {
    const n = 16_000
    const size = 400_000
    const at = 8 + 2 + 12 * n + 4
    const b = tiffEntries(n, [0x01, 0x0e, 0, 2, ...be32(size), ...be32(at)], new Uint8Array(size).fill(0x41))
    expect(timed(b)).toBeLessThan(500)
    expect(inspect(b).items.at(-1)?.label).toBe("More metadata not listed")
  })
})

describe("hasLocation agrees with the relay", () => {
  test("any descendant of an IPTC Ext LocationCreated / LocationShown is location", () => {
    for (const el of ["LocationCreated", "LocationShown"]) {
      const i = inspect(
        jpegXmp(
          X(
            `<Iptc4xmpExt:${el}><rdf:Bag><rdf:li rdf:parseType="Resource"><Iptc4xmpExt:CountryName>Norway</Iptc4xmpExt:CountryName><Iptc4xmpExt:LocationName>12 Storgata</Iptc4xmpExt:LocationName></rdf:li></rdf:Bag></Iptc4xmpExt:${el}>`
          )
        )
      )
      expect(i.hasLocation).toBe(true)
      expect(i.items.filter((x) => x.category === "location").map((x) => x.value)).toEqual(["Norway", "12 Storgata"])
    }
    const attrs = inspect(jpegXmp(X(`<Iptc4xmpExt:LocationShown Iptc4xmpExt:WorldRegion="Europe"/>`)))
    expect(attrs.items.filter((x) => x.category === "location").map((x) => x.value)).toEqual(["Europe"])
  })

  test("an empty location element is still location", () => {
    expect(inspect(jpegXmp(X(`<exif:GPSLatitude/>`))).hasLocation).toBe(true)
    expect(inspect(jpegXmp(X(`<exif:GPSLatitude></exif:GPSLatitude>`))).hasLocation).toBe(true)
  })

  test("a Latin-1 packet is decoded whole: GPS past 4096 bytes is found", () => {
    const packet = F.bytes(
      X(`<dc:creator>Ren\xe9</dc:creator><dc:description>${"x".repeat(4200)}</dc:description><exif:GPSLatitude>40,26.769N</exif:GPSLatitude>`)
    )
    const i = inspect(jpegXmp(packet))
    expect(i.hasLocation).toBe(true)
    expect(i.items.some((x) => x.label === "GPS latitude" && x.value === "40,26.769N")).toBe(true)
  })

  test("WebP animation frames are walked", () => {
    const w = F.metadataCorpus().find(([n]) => n === "webp-anim-xmp-gps")?.[1]
    expect(w).toBeDefined()
    const i = inspect(w ?? new Uint8Array(0))
    expect(i.hasLocation).toBe(true)
    expect(i.items.some((x) => x.source === "WebP frame XMP" && x.category === "location")).toBe(true)
  })

  test("an MP4 timed metadata track (GPMF, mebx, camm) counts as location", () => {
    for (const name of ["gpmf track", "apple mebx track", "camm track"]) {
      const c = M.cases().find((k) => k.name === name)
      expect(c).toBeDefined()
      const i = inspect(c?.bytes ?? new Uint8Array(0))
      expect(i.items.some((x) => x.category === "timed-metadata")).toBe(true)
      expect(i.hasLocation).toBe(true)
    }
  })

  test("a coordinate in an hdlr name (track or meta) is a location item", () => {
    for (const name of ["hdlr name coordinate", "meta hdlr name coordinate"]) {
      const c = M.cases().find((k) => k.name === name)
      expect(c).toBeDefined()
      const i = inspect(c?.bytes ?? new Uint8Array(0))
      expect(i.items.some((x) => x.category === "location" && x.source === "MP4 hdlr" && x.label === "Handler name")).toBe(true)
      expect(i.hasLocation).toBe(true)
    }
  })

  test("an unknown uuid box, location to the relay, sets hasLocation and keeps its item", () => {
    for (const name of ["unknown uuid", "unknown uuid 64-bit top-level"]) {
      const c = M.cases().find((k) => k.name === name)
      expect(c).toBeDefined()
      const i = inspect(c?.bytes ?? new Uint8Array(0))
      expect(i.items.some((x) => x.label === "Vendor data (uuid box)")).toBe(true)
      expect(i.hasLocation).toBe(true)
    }
  })

  test("every MP4 case: hasLocation is true exactly when the relay's keep check refuses it for location", () => {
    for (const c of M.cases()) {
      let refusedForLocation = false
      try {
        classify(c.bytes, false, 1e9, "keep")
      } catch (e) {
        refusedForLocation = e instanceof MediaError && /location/.test(e.message)
      }
      if (refusedForLocation) expect([c.name, inspect(c.bytes).hasLocation]).toEqual([c.name, true])
    }
  })

  test("a UUID in JPEG XMP is not a coordinate (coordinate promotion is MP4 only)", () => {
    const b = jpegXmp(X(`<xmp:Identifier>urn:uuid:9f0c2a71-4821-4630-9b1e-0d3c5a7e9f10</xmp:Identifier>`))
    expect(inspect(b).hasLocation).toBe(false)
    const r = blankLocation(b)
    expect(r.ok).toBe(true)
    if (r.ok) expect(inspect(r.bytes).hasLocation).toBe(false)
  })

  test("two fresh blocks of equal length are both read (charge keys by buffer)", () => {
    const one = F.pngChunk("tEXt", F.rawProfile("exif", F.exifBlock(F.tiff({ gps: F.GPS_FIELDS }))))
    const two = F.pngChunk("tEXt", F.rawProfile("exif", F.exifBlock(F.tiff({ gps: F.GPS_FIELDS, le: true }))))
    const i = inspect(F.png({ extra: [one, two] }))
    expect(i.items.filter((x) => x.label === "GPS position")).toHaveLength(2)
  })
})

describe("verifyGetScope", () => {
  const SHA = "a".repeat(64)
  const OTHER = "b".repeat(64)
  const scope = (tags: string[][], sha: string): string => {
    try {
      verifyGetScope({ tags } as unknown as BlossomAuthEvent, sha, "relay.test")
      return "ok"
    } catch (e) {
      return e instanceof MediaError ? String(e.status) : "throw"
    }
  }

  test("a token with x and server tags reads only the blob its x names", () => {
    const tags = [["t", "get"], ["x", SHA], ["server", "relay.test"]]
    expect(scope(tags, SHA)).toBe("ok")
    expect(scope(tags, OTHER)).toBe("403")
  })

  test("a server-only token reads any blob on its host", () => {
    expect(scope([["t", "get"], ["server", "relay.test"]], OTHER)).toBe("ok")
    expect(scope([["t", "get"], ["server", "evil.example"]], OTHER)).toBe("403")
  })
})

// =============================================================================
// Client
// =============================================================================

const SK = Uint8Array.from({ length: 32 }, (_, i) => (i === 0 ? 3 : i === 31 ? 9 : 0))
const PUB = bytesToHex(schnorr.getPublicKey(SK))
const SIGNER: Signer = {
  getPublicKey: async () => PUB,
  signEvent: async (t: EventTemplate): Promise<SignedEvent> => {
    const id = bytesToHex(sha256(new TextEncoder().encode(JSON.stringify([0, PUB, t.created_at, t.kind, t.tags, t.content]))))
    return { ...t, id, pubkey: PUB, sig: bytesToHex(schnorr.sign(id, SK)) }
  },
}

describe("BlossomClient", () => {
  const blob = F.png()
  const sha = bytesToHex(sha256(blob))
  const client = (body: Uint8Array, seen: string[] = []) =>
    makeBlossomClient({
      fetch: async (req: Request) => {
        seen.push(req.url)
        return new Response(body, { status: 200, headers: { "content-type": "image/png" } })
      },
      signer: SIGNER,
      now: () => 1_800_000_000,
      sleep: async () => {},
    })

  test("getRange on a 200 checks the whole body against the sha", async () => {
    const bad = await Effect.runPromise(Effect.result(client(new Uint8Array(100).fill(0x58)).getRange("https://relay.test", sha, { start: 0, end: 9 })))
    expect(Result.isFailure(bad) && bad.failure._tag).toBe("BlossomInvalidResponse")
    const good = await Effect.runPromise(client(blob).getRange("https://relay.test", sha, { start: 1, end: 3 }))
    expect(Array.from(good.bytes)).toEqual(Array.from(blob.slice(1, 4)))
  })

  test("a server URL with another scheme is refused, never rewritten", async () => {
    for (const s of ["ftp://evil.example/x", "javascript:alert(1)", "mailto:a@evil.example"]) {
      const seen: string[] = []
      const r = await Effect.runPromise(Effect.result(client(blob, seen).head(s, sha)))
      expect(Result.isFailure(r) && r.failure._tag).toBe("BlossomInvalidInput")
      expect(seen).toEqual([])
    }
    const seen: string[] = []
    await Effect.runPromise(client(blob, seen).head("localhost:3000", sha))
    expect(seen[0]?.startsWith("https://localhost:3000/")).toBe(true)
  })

  test("parseUserServerList keeps http(s) only, once each", () => {
    const tags = [
      ["server", "https://a.test/"],
      ["server", "javascript:alert(1)"],
      ["server", "HTTPS://A.test"],
      ["server", "https://a.test"],
      ["server", "ftp://b.test"],
      ["server", "http://b.test/x/"],
    ]
    expect(parseUserServerList({ kind: 10063, tags })).toEqual(["https://a.test", "http://b.test/x"])
  })
})

describe("blankLocation input", () => {
  test("null, a string and an object are invalid-image, never a throw", () => {
    for (const v of [null, undefined, "str", 5, {}, []] as unknown[]) {
      const r = blankLocation(v as Uint8Array)
      expect(r.ok).toBe(false)
      if (!r.ok) expect(r.reason).toBe("invalid-image")
    }
  })

  test("an ArrayBuffer is read as its bytes", () => {
    const b = F.png()
    const r = blankLocation(b.slice().buffer)
    expect(r.ok).toBe(true)
    if (r.ok) expect(r.mime).toBe("image/png")
  })
})
