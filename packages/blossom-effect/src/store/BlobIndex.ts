/**
 * BlobIndex: which stored object holds a blob. A read names only the sha256
 * (and maybe an extension); the index resolves it to the object's key, size
 * and metadata.
 *
 * `BlobIndexFromStore` is the stage 1 resolution, call for call: list the
 * `<sha256>.` prefix with limit 1, then head that key. A blob whose metadata
 * has no `mime` counts as missing. Stage 3 adds uploader markers here.
 */
import { Context, Effect, Layer } from "effect"
import { BlobStore, type StoreError } from "./BlobStore.js"

export interface IndexedBlob {
  readonly key: string
  readonly size: number
  /** Always carries `mime`. */
  readonly meta: Record<string, string> & { readonly mime: string }
}

export interface BlobIndex {
  readonly lookup: (sha256: string) => Effect.Effect<IndexedBlob | undefined, StoreError>
}

export const BlobIndex = Context.Service<BlobIndex>("blossom-effect/BlobIndex")

export const BlobIndexFromStore: Layer.Layer<BlobIndex, never, BlobStore> = Layer.effect(
  BlobIndex,
  Effect.gen(function* () {
    const store = yield* BlobStore
    return {
      lookup: (sha256) =>
        Effect.gen(function* () {
          const [key] = yield* store.list(`${sha256}.`, 1)
          if (key === undefined) return undefined
          const head = yield* store.head(key)
          const meta = head?.meta
          if (head === undefined || meta?.mime === undefined) return undefined
          return { key, size: head.size, meta: meta as IndexedBlob["meta"] }
        }),
    }
  })
)
