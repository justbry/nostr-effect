import { describe, test, expect } from "vite-plus/test"
import { TIMESTAMP_TOO_FAR as TOO_FAR, bridgeAnswer, timestampTooFar } from "./DoBuzzWire.js"

describe("timestampTooFar", () => {
  const now = 1_800_000_000
  test("refuses 16 minutes old and 16 minutes ahead", () => {
    expect(timestampTooFar(9, now - 960, now)).toBe(true)
    expect(timestampTooFar(9, now + 960, now)).toBe(true)
  })
  test("accepts the edge and current events", () => {
    expect(timestampTooFar(9, now - 900, now)).toBe(false)
    expect(timestampTooFar(9, now, now)).toBe(false)
  })
  test("exempts NIP-59 gift wraps", () => {
    expect(timestampTooFar(1059, now - 100_000, now)).toBe(false)
  })
})

describe("bridgeAnswer", () => {
  test("write by non-member says not a channel member", () => {
    expect(bridgeAnswer(9, false, "restricted: membership required to write").message).toBe(
      "restricted: not a channel member"
    )
  })
  test("accepted stays 200", () => {
    expect(bridgeAnswer(9, true, "")).toEqual({ message: "", status: 200 })
  })
  test("duplicate and signature failures stay 200", () => {
    expect(bridgeAnswer(9007, false, "duplicate: group already exists").status).toBe(200)
    expect(bridgeAnswer(9, false, "invalid: bad signature").status).toBe(200)
  })
  test("refusals are 400", () => {
    expect(bridgeAnswer(9, false, "restricted: membership required to write").status).toBe(400)
    expect(bridgeAnswer(9, false, TOO_FAR).status).toBe(400)
  })
  test("Buzz wording for 9002, 9005 and elevated roles", () => {
    expect(bridgeAnswer(9002, false, "restricted: missing permission edit-metadata").message).toContain(
      "not authorized for name/about"
    )
    expect(
      bridgeAnswer(9005, false, "restricted: only the event author or channel owner/admin can delete an event")
        .message
    ).toContain("event author or channel owner/admin")
    expect(
      bridgeAnswer(9000, false, "restricted: not authorized; elevated roles require owner or admin").message
    ).toContain("only owners/admins may grant elevated roles")
  })
  test("unrelated reasons pass through", () => {
    expect(bridgeAnswer(9000, false, "restricted: not a channel member; private channel requires an invite").message)
      .toContain("not a channel member")
  })
})
