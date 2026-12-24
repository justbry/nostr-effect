/**
 * `BlobStore` over the R2 media bucket, for the Worker's media path.
 *
 * One R2 call per store call, the same calls the object's stage 1 handler made
 * (DoMedia.ts): `head`, `get` (with `range` for a Range request), `put` with the
 * metadata as `customMetadata`, `delete`, and `list({ prefix, limit })`. Every rejection
 * becomes a `StoreError`.
 */
import { Effect, Layer } from "effect"
import { BlobStore, StoreError, type ByteRange, type StoredHead } from "blossom-effect/store"
import type { MediaBucket, MediaObjectHead } from "../DoMedia.js"

const headOf = (object: MediaObjectHead): StoredHead => ({
  key: object.key,
  size: object.size,
  meta: object.customMetadata,
})

const call = <A>(run: () => Promise<A>): Effect.Effect<A, StoreError> =>
  Effect.tryPromise({ try: run, catch: (cause) => new StoreError({ cause }) })

/** The `BlobStore` service over `bucket`. */
export const makeR2BlobStore = (bucket: MediaBucket): BlobStore => ({
  head: (key) => call(() => bucket.head(key)).pipe(Effect.map((o) => (o === null ? undefined : headOf(o)))),
  get: (key, range?: ByteRange) =>
    call(() => (range === undefined ? bucket.get(key) : bucket.get(key, { range }))).pipe(
      Effect.map((o) => (o === null ? undefined : { ...headOf(o), body: o.body }))
    ),
  put: (key, bytes, meta) => call(() => bucket.put(key, bytes, { customMetadata: meta })).pipe(Effect.asVoid),
  delete: (key) => call(() => bucket.delete(key)),
  list: (prefix, limit) =>
    call(() => bucket.list({ prefix, limit })).pipe(Effect.map((listed) => listed.objects.map((o) => o.key))),
})

/** Layer providing {@link makeR2BlobStore}. */
export const R2BlobStoreLive = (bucket: MediaBucket): Layer.Layer<BlobStore> =>
  Layer.succeed(BlobStore, makeR2BlobStore(bucket))
