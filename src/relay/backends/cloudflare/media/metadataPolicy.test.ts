import { describe, expect, test } from "vite-plus/test"
import { metadataPolicyOf } from "./metadataPolicy.js"

describe("MEDIA_METADATA", () => {
  test("unset or empty: strip for every tenant (Buzz's rule)", () => {
    for (const value of [undefined, "", " , "]) expect(metadataPolicyOf(value)("relay.b4uni.com")).toBe("strip")
  })

  test("one value applies to every tenant", () => {
    expect(metadataPolicyOf("keep")("a.test")).toBe("keep")
    expect(metadataPolicyOf("keep-gps")("b.test")).toBe("keep-gps")
  })

  test("per tenant, with * for the rest; keys are case-insensitive", () => {
    const policy = metadataPolicyOf("relay.b4uni.com=keep-gps, *=keep, kids.test=strip")
    expect(policy("Relay.B4Uni.com")).toBe("keep-gps")
    expect(policy("kids.test")).toBe("strip")
    expect(policy("other.test")).toBe("keep")
  })

  test("fails closed: unknown modes and malformed entries are ignored", () => {
    const policy = metadataPolicyOf("a.test=everything,=keep,b.test=keep,KEEP")
    expect(policy("a.test")).toBe("strip")
    expect(policy("b.test")).toBe("keep")
    expect(policy("c.test")).toBe("strip")
  })
})
