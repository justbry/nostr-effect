/**
 * Upload/delete races with no lock (server/delete.ts): each test runs one side
 * and injects the other right after a chosen store operation, so the
 * interleaving is exact. An upload racing a delete always wins.
 */
import { Effect, Layer } from "effect"
import { describe, expect, test } from "vite-plus/test"
import { deleteBlob, storeWithMarker } from "../src/server/delete.js"
import { BlobStore } from "../src/store/BlobStore.js"
import { makeMemoryStore } from "../src/store/memory.js"

const SHA = "a".repeat(64)
const KEY = `${SHA}.png`
const META = { mime: "image/png", ext: "png", size: "3", uploaded: "1" }
const BYTES = new Uint8Array([1, 2, 3])
const U1 = "1".repeat(64)
const U2 = "2".repeat(64)
const ADMIN = "3".repeat(64)
const marker = (pubkey: string) => `_uploads/${SHA}/t/${pubkey}`

type Injected = Effect.Effect<unknown, unknown, BlobStore>

/** A memory store that runs the injected effect once, right after the first op `when` matches. */
const racing = (when: (op: string, arg: string) => boolean) => {
  const mem = makeMemoryStore()
  let inject: Injected | undefined
  const layer = Layer.effect(
    BlobStore,
    Effect.gen(function* () {
      const inner = yield* BlobStore
      const after = <A, E>(op: string, arg: string, effect: Effect.Effect<A, E>): Effect.Effect<A, E> =>
        Effect.tap(effect, () => {
          if (inject === undefined || !when(op, arg)) return Effect.void
          const run = inject
          inject = undefined
          return Effect.orDie(Effect.provide(run, mem.layer))
        })
      const store: BlobStore = {
        ...inner,
        head: (key) => after("head", key, inner.head(key)),
        get: (key, range) => after("get", key, inner.get(key, range)),
        put: (key, bytes, meta) => after("put", key, inner.put(key, bytes, meta)),
        delete: (key) => after("delete", key, inner.delete(key)),
        list: (prefix, limit) => after("list", `${prefix}#${limit}`, inner.list(prefix, limit)),
      }
      return store
    })
  ).pipe(Layer.provide(mem.layer))
  return {
    mem,
    layer,
    inject: (effect: Injected) => {
      inject = effect
    },
  }
}

const run = <A, E>(effect: Effect.Effect<A, E, BlobStore>, layer: Layer.Layer<BlobStore>) =>
  Effect.runPromise(Effect.provide(effect, layer))

const keys = (mem: ReturnType<typeof makeMemoryStore>) => [...mem.entries.keys()].sort()

const upload = (pubkey: string) => storeWithMarker({ sha256: SHA, tenant: "t", pubkey, nowSec: 2 }, KEY, BYTES, META)

describe("upload racing a delete", () => {
  test("a purge whose marker check ran before a dedup upload's marker puts the bytes back", async () => {
    // The purge lists the markers once (none: the admin removed U1's), then a
    // dedup upload writes its marker and sees the bytes, answering 200.
    const r = racing((op, arg) => op === "list" && arg === `_uploads/${SHA}/#1`)
    await run(upload(U1), r.mem.layer)
    let answered: { readonly existing?: Record<string, string> } | undefined
    r.inject(Effect.tap(upload(U2), (result) => Effect.sync(() => (answered = result))))
    const result = await run(
      deleteBlob({ sha256: SHA, tenant: "t", pubkey: ADMIN, role: "admin", purge: true, nowSec: 2 }),
      r.layer
    )
    expect(answered?.existing).toBeDefined()
    expect(result).toEqual({ mode: "purge", markers: 1, bytes: "restored" })
    expect(keys(r.mem)).toEqual([KEY, marker(U2)].sort())
    expect(r.mem.entries.get(KEY)?.bytes).toEqual(BYTES)
  })

  test("a purge with no racing upload still drops the bytes and the trashed copy", async () => {
    const mem = makeMemoryStore()
    await run(upload(U1), mem.layer)
    mem.seed(`_trash/${KEY}`, BYTES, META)
    const result = await run(
      deleteBlob({ sha256: SHA, tenant: "t", pubkey: ADMIN, role: "admin", purge: true, nowSec: 2 }),
      mem.layer
    )
    expect(result).toEqual({ mode: "purge", markers: 1, bytes: "purged" })
    expect(keys(mem)).toEqual([])
  })

  test("a takedown between a first upload's marker and its put leaves the uploader owning the blob", async () => {
    // The takedown runs right after the upload's first head (marker written,
    // bytes not yet put): it removes the marker, finds no bytes, answers absent.
    const r = racing((op, arg) => op === "head" && arg === KEY)
    let takedown: unknown
    r.inject(
      Effect.tap(
        deleteBlob({ sha256: SHA, tenant: "t", pubkey: ADMIN, role: "admin", purge: false, nowSec: 2 }),
        (result) => Effect.sync(() => (takedown = result))
      )
    )
    expect(await run(upload(U1), r.layer)).toEqual({})
    expect(takedown).toEqual({ mode: "takedown", markers: 1, bytes: "absent" })
    expect(keys(r.mem)).toEqual([KEY, marker(U1)].sort())

    // The uploader can still delete their own blob.
    const own = await run(
      deleteBlob({ sha256: SHA, tenant: "t", pubkey: U1, role: "member", purge: false, nowSec: 3 }),
      r.mem.layer
    )
    expect(own).toEqual({ mode: "uploader", markers: 1, bytes: "trashed" })
  })

  test("a takedown that removes a dedup upload's marker and trashes the bytes loses to the upload", async () => {
    // The upload saw the bytes (dedup); the takedown then runs in full before
    // the upload heads its own marker.
    const r = racing((op, arg) => op === "head" && arg === KEY)
    await run(upload(U1), r.mem.layer)
    r.inject(deleteBlob({ sha256: SHA, tenant: "t", pubkey: ADMIN, role: "admin", purge: false, nowSec: 2 }))
    const result = await run(upload(U2), r.layer)
    expect(result.existing?.mime).toBe("image/png")
    expect(keys(r.mem)).toContain(KEY)
    expect(keys(r.mem)).toContain(marker(U2))
    expect(r.mem.entries.get(KEY)?.meta.mime).toBe("image/png")
  })
})
