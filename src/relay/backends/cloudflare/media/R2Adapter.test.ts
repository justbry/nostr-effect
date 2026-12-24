import { Effect } from "effect"
import { describe, expect, test } from "vite-plus/test"
import { describeBlobStoreContract } from "blossom-effect/testing"
import { StoreError } from "blossom-effect/store"
import type { MediaBucket } from "../DoMedia.js"
import { fakeBucket } from "./FakeMediaBucket.js"
import { R2BlobStoreLive, makeR2BlobStore } from "./R2Adapter.js"

describeBlobStoreContract("R2 adapter over the fake bucket", () => R2BlobStoreLive(fakeBucket()))

describe("R2 adapter", () => {
  test("makes the same R2 calls as the stage 1 handler, one per store call", async () => {
    const bucket = fakeBucket()
    const store = makeR2BlobStore(bucket)
    const bytes = new Uint8Array([1, 2, 3, 4, 5])
    await Effect.runPromise(store.put("k.jpg", bytes, { mime: "image/jpeg", ext: "jpg" }))
    expect(bucket.store.get("k.jpg")?.meta).toEqual({ mime: "image/jpeg", ext: "jpg" })
    expect(await Effect.runPromise(store.head("k.jpg"))).toEqual({ key: "k.jpg", size: 5, meta: { mime: "image/jpeg", ext: "jpg" } })
    const part = await Effect.runPromise(store.get("k.jpg", { offset: 1, length: 2 }))
    expect(new Uint8Array(await new Response(part?.body).arrayBuffer())).toEqual(new Uint8Array([2, 3]))
    expect(await Effect.runPromise(store.list("k.", 1))).toEqual(["k.jpg"])
    expect(bucket.calls).toEqual(["put", "head", "get", "list"])
  })

  test("every R2 rejection is a StoreError", async () => {
    const boom = new Error("r2 down")
    const fail = async (): Promise<never> => {
      throw boom
    }
    const bucket: MediaBucket = { head: fail, get: fail, put: fail, delete: fail, list: fail }
    const store = makeR2BlobStore(bucket)
    for (const effect of [
      store.head("k"),
      store.get("k"),
      store.get("k", { offset: 0, length: 1 }),
      store.put("k", new Uint8Array(1), {}),
      store.delete("k"),
      store.list("k", 1),
    ] as const) {
      const error = await Effect.runPromise(Effect.flip(effect as Effect.Effect<unknown, StoreError>))
      expect(error).toBeInstanceOf(StoreError)
      expect(error.cause).toBe(boom)
    }
  })
})
