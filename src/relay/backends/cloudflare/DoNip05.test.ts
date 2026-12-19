import { describe, test, expect } from "vite-plus/test"
import { claimsNip05, escapeLike, isValidNip05Name, nip05HandleOf } from "./DoNip05.js"

const content = (nip05?: unknown) => JSON.stringify(nip05 === undefined ? { display_name: "x" } : { nip05 })

describe("claimsNip05", () => {
  test("matches name@host case-insensitively", () => {
    expect(claimsNip05(content("Bob@Example.com"), "bob", "example.com")).toBe(true)
  })
  test("rejects another domain, another name and a missing handle", () => {
    expect(claimsNip05(content("bob@evil.com"), "bob", "example.com")).toBe(false)
    expect(claimsNip05(content("alice@example.com"), "bob", "example.com")).toBe(false)
    expect(claimsNip05(content(), "bob", "example.com")).toBe(false)
  })
  test("does not match a longer host or name", () => {
    expect(claimsNip05(content("bob@example.com.evil.com"), "bob", "example.com")).toBe(false)
    expect(claimsNip05(content("xbob@example.com"), "bob", "example.com")).toBe(false)
  })
  test("ignores malformed or non-object content and non-string handles", () => {
    expect(nip05HandleOf("nope")).toBeUndefined()
    expect(nip05HandleOf("null")).toBeUndefined()
    expect(nip05HandleOf(content(42))).toBeUndefined()
  })
})

describe("isValidNip05Name", () => {
  test("accepts the NIP-05 alphabet up to 64 chars", () => {
    expect(isValidNip05Name("kind0test1a2b3c4d")).toBe(true)
    expect(isValidNip05Name("a_b-c.d")).toBe(true)
    expect(isValidNip05Name("a".repeat(64))).toBe(true)
  })
  test("rejects empty, long, spaced, and markup names", () => {
    expect(isValidNip05Name("")).toBe(false)
    expect(isValidNip05Name("a".repeat(65))).toBe(false)
    expect(isValidNip05Name("a b")).toBe(false)
    expect(isValidNip05Name("<x>")).toBe(false)
  })
})

describe("escapeLike", () => {
  test("escapes %, _ and backslash", () => {
    expect(escapeLike("a_b%c\\d")).toBe("a\\_b\\%c\\\\d")
    expect(escapeLike("plain.name-1")).toBe("plain.name-1")
  })
})
