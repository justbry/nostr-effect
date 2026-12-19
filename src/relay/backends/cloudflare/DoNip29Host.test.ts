import { describe, test, expect } from "vite-plus/test"
import { resolveThread, summarizeThread } from "./DoNip29Host.js"

const ROOT = "a".repeat(64)
const R1 = "b".repeat(64)
const R2 = "c".repeat(64)

const ev = (id: string, pubkey: string, created_at: number, tags: string[][], kind = 9) => ({
  id,
  pubkey,
  created_at,
  kind,
  tags,
})

describe("resolveThread", () => {
  test("reply marker alone is a direct reply to the root", () => {
    expect(resolveThread([["e", ROOT, "", "reply"]])).toEqual({ root: ROOT, parent: ROOT })
  })
  test("root + reply markers are nested", () => {
    expect(resolveThread([["e", ROOT, "", "root"], ["e", R1, "", "reply"]])).toEqual({ root: ROOT, parent: R1 })
  })
  test("unmarked, root-only and non-hex tags are not replies", () => {
    expect(resolveThread([["e", ROOT]])).toBeUndefined()
    expect(resolveThread([["e", ROOT, "", "root"]])).toBeUndefined()
    expect(resolveThread([["e", "nothex", "", "reply"]])).toBeUndefined()
  })
})

describe("summarizeThread", () => {
  test("empty thread", () => {
    expect(summarizeThread(ROOT, [])).toEqual({
      reply_count: 0,
      descendant_count: 0,
      last_reply_at: null,
      participants: [],
    })
  })

  test("counts direct vs descendant, most recent participants first", () => {
    const events = [
      ev(R1, "alice", 100, [["e", ROOT, "", "reply"]]),
      ev(R2, "bob", 200, [["e", ROOT, "", "root"], ["e", R1, "", "reply"]]),
      ev("d".repeat(64), "alice", 150, [["e", ROOT, "", "reply"]]),
    ]
    expect(summarizeThread(ROOT, events)).toEqual({
      reply_count: 2,
      descendant_count: 3,
      last_reply_at: 200,
      participants: ["bob", "alice"],
    })
  })

  test("ignores deletions, relay overlays and other threads; caps participants at 10", () => {
    const other = "e".repeat(64)
    const many = Array.from({ length: 12 }, (_, i) =>
      ev(String(i).padStart(64, "0"), `p${i}`, 10 + i, [["e", ROOT, "", "reply"]])
    )
    const events = [
      ...many,
      ev("f".repeat(64), "x", 999, [["e", ROOT, "", "reply"]], 5),
      ev("1".repeat(64), "relay", 999, [["e", ROOT, "", "reply"]], 39005),
      ev("2".repeat(64), "y", 999, [["e", other, "", "reply"]]),
    ]
    const s = summarizeThread(ROOT, events)
    expect(s.reply_count).toBe(12)
    expect(s.participants).toHaveLength(10)
    expect(s.participants[0]).toBe("p11")
    expect(s.last_reply_at).toBe(21)
  })
})
