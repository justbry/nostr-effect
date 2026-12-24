/**
 * In-memory BlobStore, for tests and local hosts. Behaves like the R2 calls the
 * DO lane makes: a ranged get returns `length` bytes from `offset` (fewer at the
 * end of the object) and reports the whole object's size; list returns keys in
 * lexicographic order (UTF-16 code units, which matches R2's UTF-8 byte order for the ASCII keys used here). Bytes and metadata are copied in and out.
 */
import { Effect, Layer } from "effect"
import { BlobStore } from "./BlobStore.js"

export interface MemoryEntry {
  readonly bytes: Uint8Array
  readonly meta: Record<string, string>
}

export interface MemoryStore {
  readonly layer: Layer.Layer<BlobStore>
  /** Live contents, by key. Mutating it changes what the store serves. */
  readonly entries: Map<string, MemoryEntry>
  /** Store an object directly, bypassing the service (test setup). */
  readonly seed: (key: string, bytes: Uint8Array, meta: Record<string, string>) => void
  /** Contents sorted by key, as plain data: for comparing two stores. */
  readonly snapshot: () => ReadonlyArray<{ key: string; bytes: Uint8Array; meta: Record<string, string> }>
}

const byKey = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

export const makeMemoryStore = (): MemoryStore => {
  const entries = new Map<string, MemoryEntry>()
  const seed = (key: string, bytes: Uint8Array, meta: Record<string, string>): void => {
    entries.set(key, { bytes: bytes.slice(), meta: { ...meta } })
  }
  const service: BlobStore = {
    head: (key) =>
      Effect.sync(() => {
        const o = entries.get(key)
        return o === undefined ? undefined : { key, size: o.bytes.byteLength, meta: { ...o.meta } }
      }),
    get: (key, range) =>
      Effect.sync(() => {
        const o = entries.get(key)
        if (o === undefined) return undefined
        const data = range === undefined ? o.bytes : o.bytes.subarray(range.offset, range.offset + range.length)
        return { key, size: o.bytes.byteLength, meta: { ...o.meta }, body: new Blob([data.slice()]).stream() }
      }),
    put: (key, bytes, meta) => Effect.sync(() => seed(key, bytes, meta)),
    delete: (key) =>
      Effect.sync(() => {
        entries.delete(key)
      }),
    list: (prefix, limit) =>
      Effect.sync(() =>
        [...entries.keys()]
          .filter((k) => k.startsWith(prefix))
          .sort(byKey)
          .slice(0, limit)
      ),
  }
  return {
    layer: Layer.succeed(BlobStore, service),
    entries,
    seed,
    snapshot: () =>
      [...entries.entries()]
        .sort(([a], [b]) => byKey(a, b))
        .map(([key, o]) => ({ key, bytes: o.bytes.slice(), meta: { ...o.meta } })),
  }
}
