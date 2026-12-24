import { Effect, Layer } from "effect"
import { describe, expect, test } from "vite-plus/test"
import { BlobIndex, BlobIndexFromStore } from "../src/store/BlobIndex.js"
import { BlobStore, StoreError } from "../src/store/BlobStore.js"
import { describeBlobStoreContract } from "../src/store/contract.js"
import { makeMemoryStore } from "../src/store/memory.js"

describeBlobStoreContract("memory", () => makeMemoryStore().layer)

const SHA = "a".repeat(64)

describe("BlobIndexFromStore", () => {
  const lookup = (setup: (seed: ReturnType<typeof makeMemoryStore>["seed"]) => void, sha = SHA, wrap?: (s: BlobStore) => BlobStore) => {
    const mem = makeMemoryStore()
    setup(mem.seed)
    const calls: string[] = []
    const store = Layer.effect(
      BlobStore,
      Effect.gen(function* () {
        const inner = yield* BlobStore
        const traced: BlobStore = {
          ...inner,
          list: (prefix, limit) => Effect.andThen(Effect.sync(() => calls.push(`list ${prefix} ${limit}`)), inner.list(prefix, limit)),
          head: (key) => Effect.andThen(Effect.sync(() => calls.push(`head ${key}`)), inner.head(key)),
        }
        return wrap === undefined ? traced : wrap(traced)
      })
    ).pipe(Layer.provide(mem.layer))
    const program = Effect.gen(function* () {
      return yield* (yield* BlobIndex).lookup(sha)
    })
    return Effect.runPromise(
      Effect.result(Effect.provide(program, BlobIndexFromStore.pipe(Layer.provide(store))))
    ).then((result) => ({ result, calls }))
  }

  test("lists the `<sha>.` prefix with limit 1, then heads that key", async () => {
    const { result, calls } = await lookup((seed) => {
      seed(`${SHA}.png`, new Uint8Array(3), { mime: "image/png", ext: "png" })
      seed(`${SHA}.jpg`, new Uint8Array(5), { mime: "image/jpeg", ext: "jpg" })
    })
    expect(calls).toEqual([`list ${SHA}. 1`, `head ${SHA}.jpg`])
    expect(result).toMatchObject({ _tag: "Success", success: { key: `${SHA}.jpg`, size: 5, meta: { mime: "image/jpeg", ext: "jpg" } } })
  })

  test("nothing listed: undefined, and no head", async () => {
    const { result, calls } = await lookup((seed) => seed(`${"b".repeat(64)}.jpg`, new Uint8Array(1), { mime: "image/jpeg" }))
    expect(calls).toEqual([`list ${SHA}. 1`])
    expect(result).toMatchObject({ _tag: "Success", success: undefined })
  })

  test("metadata without mime counts as missing", async () => {
    const { result } = await lookup((seed) => seed(`${SHA}.jpg`, new Uint8Array(1), { ext: "jpg" }))
    expect(result).toMatchObject({ _tag: "Success", success: undefined })
  })

  test("a store failure surfaces as StoreError", async () => {
    const { result } = await lookup(
      () => undefined,
      SHA,
      (s) => ({ ...s, list: () => Effect.fail(new StoreError({ cause: "boom" })) })
    )
    expect(result._tag).toBe("Failure")
    if (result._tag === "Failure") expect(result.failure).toBeInstanceOf(StoreError)
  })
})

describe("makeMemoryStore handle", () => {
  test("snapshot is sorted and detached; seed is visible through the layer", async () => {
    const mem = makeMemoryStore()
    mem.seed("b", Uint8Array.of(2), { mime: "x/y" })
    mem.seed("a", Uint8Array.of(1), { mime: "x/z" })
    const snap = mem.snapshot()
    expect(snap.map((e) => e.key)).toEqual(["a", "b"])
    snap[0]!.bytes[0] = 9
    expect(mem.entries.get("a")?.bytes[0]).toBe(1)
    const head = await Effect.runPromise(
      Effect.provide(
        Effect.gen(function* () {
          return yield* (yield* BlobStore).head("b")
        }),
        mem.layer
      )
    )
    expect(head).toEqual({ key: "b", size: 1, meta: { mime: "x/y" } })
  })
})
