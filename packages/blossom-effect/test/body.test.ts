import { describe, expect, test } from "vite-plus/test"
import { readBounded, sha256Hex } from "../src/body.js"
import { MediaError } from "../src/errors.js"

const streamOf = (chunks: Uint8Array[]): ReadableStream<Uint8Array> =>
  new ReadableStream<Uint8Array>({
    start(c) {
      for (const chunk of chunks) c.enqueue(chunk)
      c.close()
    },
  })

describe("readBounded", () => {
  test("caps the body while reading, with no Content-Length to trust", async () => {
    const big = new Uint8Array(2048).fill(7)
    const error = await readBounded(streamOf([big.subarray(0, 1024), big.subarray(1024)]), 1500).catch((e: unknown) => e)
    expect(error).toBeInstanceOf(MediaError)
    expect((error as MediaError).status).toBe(413)
    expect((error as MediaError).message).toBe("file too large")
  })

  test("cancels an open stream when it gives up", async () => {
    let cancelled = false
    let pulls = 0
    const endless = new ReadableStream<Uint8Array>({
      pull(c) {
        pulls++
        c.enqueue(new Uint8Array(10))
      },
      cancel() {
        cancelled = true
      },
    })
    await expect(readBounded(endless, 15)).rejects.toBeInstanceOf(MediaError)
    expect(cancelled).toBe(true)
    expect(pulls).toBeLessThan(5)
  })

  test("a body exactly at the cap is accepted and joined in order", async () => {
    const out = await readBounded(streamOf([Uint8Array.of(1, 2), Uint8Array.of(3), Uint8Array.of(4, 5)]), 5)
    expect(Array.from(out)).toEqual([1, 2, 3, 4, 5])
  })

  test("one byte over the cap is refused", async () => {
    await expect(readBounded(streamOf([new Uint8Array(6)]), 5)).rejects.toMatchObject({ status: 413 })
  })

  test("null and empty bodies give zero bytes", async () => {
    expect((await readBounded(null, 0)).byteLength).toBe(0)
    expect((await readBounded(streamOf([]), 0)).byteLength).toBe(0)
  })
})

describe("sha256Hex", () => {
  test("known digests", async () => {
    expect(await sha256Hex(new Uint8Array(0))).toBe("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    expect(await sha256Hex(new TextEncoder().encode("abc"))).toBe(
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )
  })
})
