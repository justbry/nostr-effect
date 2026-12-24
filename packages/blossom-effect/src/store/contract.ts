/**
 * BlobStore contract: one vitest suite every BlobStore adapter must pass (the
 * in-memory store here, the R2 adapter in the DO lane). Exported as
 * `blossom-effect/testing`. This is the one src/ file allowed to import the
 * test runner (see test/boundary.test.ts).
 */
import { Effect, type Layer } from "effect"
import { describe, expect, test } from "vite-plus/test"
import { BlobStore, type StoreError } from "./BlobStore.js"

const bytesOf = (n: number, seed = 0): Uint8Array => Uint8Array.from({ length: n }, (_, i) => (i * 7 + seed) & 0xff)

const readAll = async (stream: ReadableStream): Promise<Uint8Array> => new Uint8Array(await new Response(stream).arrayBuffer())

/**
 * Register the contract suite for a BlobStore. `makeLayer` must return an
 * empty store each time it is called; each test gets a fresh one.
 */
export const describeBlobStoreContract = (name: string, makeLayer: () => Layer.Layer<BlobStore>): void => {
  const run = <A>(f: (store: BlobStore) => Effect.Effect<A, StoreError>): Promise<A> =>
    Effect.runPromise(
      Effect.provide(
        Effect.gen(function* () {
          return yield* f(yield* BlobStore)
        }),
        makeLayer()
      )
    )

  const SHA = "a".repeat(64)
  const DATA = bytesOf(1000)
  const META = { mime: "image/jpeg", ext: "jpg", size: "1000", uploaded: "1800000000", dim: "3x2" }

  describe(`BlobStore contract: ${name}`, () => {
    test("missing keys: head and get are undefined, list is empty", async () => {
      const out = await run((s) => Effect.all([s.head("nope"), s.get("nope"), s.get("nope", { offset: 0, length: 1 }), s.list("", 10)]))
      expect(out).toEqual([undefined, undefined, undefined, []])
    })

    test("put then head and get round-trip bytes, size and metadata", async () => {
      const out = await run((s) =>
        Effect.gen(function* () {
          yield* s.put(`${SHA}.jpg`, DATA, META)
          const head = yield* s.head(`${SHA}.jpg`)
          const got = yield* s.get(`${SHA}.jpg`)
          return { head, got }
        })
      )
      expect(out.head).toEqual({ key: `${SHA}.jpg`, size: 1000, meta: META })
      expect(out.got?.key).toBe(`${SHA}.jpg`)
      expect(out.got?.size).toBe(1000)
      expect(out.got?.meta).toEqual(META)
      expect(await readAll(out.got!.body)).toEqual(DATA)
    })

    test("put overwrites and keeps the newest metadata", async () => {
      const out = await run((s) =>
        Effect.gen(function* () {
          yield* s.put("k", bytesOf(10), { mime: "a/b" })
          yield* s.put("k", bytesOf(4, 1), { mime: "c/d", extra: "1" })
          return yield* s.get("k")
        })
      )
      expect(out?.size).toBe(4)
      expect(out?.meta).toEqual({ mime: "c/d", extra: "1" })
      expect(await readAll(out!.body)).toEqual(bytesOf(4, 1))
    })

    test("the stored bytes do not alias the caller's buffer", async () => {
      const input = bytesOf(8)
      const out = await run((s) =>
        Effect.gen(function* () {
          yield* s.put("k", input, { mime: "a/b" })
          input.fill(0)
          return yield* s.get("k")
        })
      )
      expect(await readAll(out!.body)).toEqual(bytesOf(8))
    })

    test.each([
      ["start", 0, 10],
      ["middle", 400, 123],
      ["end", 990, 10],
      ["one byte", 999, 1],
      ["whole", 0, 1000],
    ])("ranged get (%s) returns exactly those bytes and the full size", async (_label, offset, length) => {
      const got = await run((s) => Effect.andThen(s.put("k", DATA, META), s.get("k", { offset, length })))
      expect(got?.size).toBe(1000)
      expect(got?.meta).toEqual(META)
      expect(await readAll(got!.body)).toEqual(DATA.subarray(offset, offset + length))
    })

    test("list filters by prefix, honours limit and returns keys in lexicographic order", async () => {
      const keys = [`${SHA}.png`, `${SHA}.jpg`, `${"b".repeat(64)}.jpg`, `${SHA}x`, `${"0".repeat(64)}.gif`, `${SHA}.gif`]
      const out = await run((s) =>
        Effect.gen(function* () {
          for (const k of keys) yield* s.put(k, bytesOf(1), { mime: "a/b" })
          return {
            prefixed: yield* s.list(`${SHA}.`, 10),
            limited: yield* s.list(`${SHA}.`, 1),
            all: yield* s.list("", 100),
            none: yield* s.list("zzz", 10),
          }
        })
      )
      expect(out.prefixed).toEqual([`${SHA}.gif`, `${SHA}.jpg`, `${SHA}.png`])
      expect(out.limited).toEqual([`${SHA}.gif`])
      expect(out.all).toEqual([...keys].sort())
      expect(out.none).toEqual([])
    })

    test("delete removes the object and its listing; a missing key deletes fine", async () => {
      const out = await run((s) =>
        Effect.gen(function* () {
          yield* s.put("k1", DATA, META)
          yield* s.put("k2", DATA, META)
          yield* s.delete("k1")
          yield* s.delete("never-there")
          return { head: yield* s.head("k1"), got: yield* s.get("k1"), listed: yield* s.list("k", 10) }
        })
      )
      expect(out).toEqual({ head: undefined, got: undefined, listed: ["k2"] })
    })

    test("an empty object round-trips", async () => {
      const got = await run((s) => Effect.andThen(s.put("empty", new Uint8Array(0), { mime: "a/b" }), s.get("empty")))
      expect(got?.size).toBe(0)
      expect(await readAll(got!.body)).toEqual(new Uint8Array(0))
    })
  })
}
