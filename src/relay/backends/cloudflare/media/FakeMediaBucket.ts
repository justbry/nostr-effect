/**
 * In-memory stand-in for the R2 media bucket, for tests (DoMedia.test.ts,
 * R2Adapter.test.ts, the Worker media suites). `calls` records every R2 call
 * by method name, so a test can assert which calls were made.
 */
import type { MediaBucket } from "../DoMedia.js"

export interface FakeMediaBucket extends MediaBucket {
  readonly store: Map<string, { data: Uint8Array; meta: Record<string, string> }>
  readonly calls: string[]
}

export const fakeBucket = (): FakeMediaBucket => {
  const store = new Map<string, { data: Uint8Array; meta: Record<string, string> }>()
  const calls: string[] = []
  return {
    store,
    calls,
    head: async (key) => {
      calls.push("head")
      const o = store.get(key)
      return o ? { key, size: o.data.byteLength, customMetadata: o.meta } : null
    },
    get: async (key, options) => {
      calls.push("get")
      const o = store.get(key)
      if (!o) return null
      const data = options?.range ? o.data.subarray(options.range.offset, options.range.offset + options.range.length) : o.data
      return { key, size: o.data.byteLength, customMetadata: o.meta, body: new Blob([data.slice()]).stream() }
    },
    put: async (key, value, options) => {
      calls.push("put")
      const data = value instanceof ArrayBuffer ? new Uint8Array(value) : new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
      store.set(key, { data: data.slice(), meta: { ...options?.customMetadata } })
    },
    delete: async (key) => {
      calls.push("delete")
      store.delete(key)
    },
    list: async (options) => {
      calls.push("list")
      return {
        objects: [...store.keys()]
          .filter((k) => k.startsWith(options?.prefix ?? ""))
          .sort()
          .slice(0, options?.limit)
          .map((key) => ({ key })),
      }
    },
  }
}
