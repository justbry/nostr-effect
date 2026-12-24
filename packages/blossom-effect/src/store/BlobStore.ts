/**
 * BlobStore: the bytes. One object per blob, keyed `<sha256>.<ext>`, with the
 * blob's metadata stored next to it (R2 `customMetadata` in the DO lane), so
 * blob and metadata are written atomically.
 *
 * Methods mirror what the stage 1 handler called on the R2 bucket, one for one,
 * so the Worker path makes the same storage calls the object made. `delete`
 * came with BUD-12 delete (stage 3).
 */
import { Context, Data, type Effect } from "effect"

export class StoreError extends Data.TaggedError("StoreError")<{ readonly cause: unknown }> {}

export interface StoredHead {
  readonly key: string
  readonly size: number
  readonly meta?: Record<string, string> | undefined
}

export interface StoredBody extends StoredHead {
  readonly body: ReadableStream
}

export interface ByteRange {
  readonly offset: number
  readonly length: number
}

export interface BlobStore {
  readonly head: (key: string) => Effect.Effect<StoredHead | undefined, StoreError>
  readonly get: (key: string, range?: ByteRange) => Effect.Effect<StoredBody | undefined, StoreError>
  readonly put: (key: string, bytes: Uint8Array, meta: Record<string, string>) => Effect.Effect<void, StoreError>
  /** Remove `key`; removing a missing key succeeds. */
  readonly delete: (key: string) => Effect.Effect<void, StoreError>
  /** Keys starting with `prefix`, at most `limit`, in key order. */
  readonly list: (prefix: string, limit: number) => Effect.Effect<ReadonlyArray<string>, StoreError>
}

export const BlobStore = Context.Service<BlobStore>("blossom-effect/BlobStore")
