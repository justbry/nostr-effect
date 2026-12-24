import { describe, expect, test } from "vite-plus/test"
import { MAX_RANGE_CHUNK, parseByteRange } from "../src/range.js"

describe("parseByteRange", () => {
  test("parses closed, open and suffix ranges", () => {
    expect(parseByteRange("bytes=0-99", 1000)).toEqual([0, 99])
    expect(parseByteRange("bytes=-100", 1000)).toEqual([900, 999])
    expect(parseByteRange("bytes=10-", 1000)?.[0]).toBe(10)
    expect(parseByteRange("bytes=9-3", 1000)).toBeUndefined()
  })

  test("open range ends at MAX_SAFE_INTEGER; the caller clamps", () => {
    expect(parseByteRange("bytes=10-", 1000)).toEqual([10, Number.MAX_SAFE_INTEGER])
  })

  test("suffix longer than the blob starts at 0; empty or zero suffix is unsatisfiable", () => {
    expect(parseByteRange("bytes=-5000", 1000)).toEqual([0, 999])
    expect(parseByteRange("bytes=-0", 1000)).toBeUndefined()
    expect(parseByteRange("bytes=-", 1000)).toBeUndefined()
  })

  test("a zero-length blob refuses a suffix but passes a start through", () => {
    expect(parseByteRange("bytes=-1", 0)).toBeUndefined()
    expect(parseByteRange("bytes=0-0", 0)).toEqual([0, 0])
  })

  test("beyond-end ranges are returned as is (the caller answers 416)", () => {
    expect(parseByteRange("bytes=2000-3000", 1000)).toEqual([2000, 3000])
    expect(parseByteRange("bytes=5-5", 1000)).toEqual([5, 5])
  })

  test("multi-range and garbage are unsatisfiable", () => {
    for (const bad of ["bytes=0-1,5-6", "bytes=0-1, 5-6", "items=0-1", "bytes 0-1", "bytes=a-b", "bytes=1-2-3", " bytes=0-1", "bytes=0-1 ", "", "bytes=+1-2", "bytes=1.5-2"]) {
      expect(parseByteRange(bad, 1000), bad).toBeUndefined()
    }
  })

  test("MAX_RANGE_CHUNK is 16 MiB", () => {
    expect(MAX_RANGE_CHUNK).toBe(16 * 1024 * 1024)
  })
})
