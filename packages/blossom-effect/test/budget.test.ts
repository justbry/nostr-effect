import { describe, expect, test } from "vite-plus/test"
import { RateLimitedError } from "../src/errors.js"
import { DEFAULT_UPLOAD_BUDGET_BYTES, UploadBudget, budgetRefusal, uploadCost } from "../src/server/budget.js"

describe("UploadBudget", () => {
  test("takes up to the limit, refuses past it, and releases once", () => {
    const budget = new UploadBudget(100)
    const a = budget.tryTake(60)
    expect(a).toBeTypeOf("function")
    expect(budget.inFlight).toBe(60)
    expect(budget.tryTake(41)).toBeUndefined()
    expect(budget.inFlight).toBe(60)
    const b = budget.tryTake(40)
    expect(budget.inFlight).toBe(100)
    a!()
    a!()
    expect(budget.inFlight).toBe(40)
    b!()
    expect(budget.inFlight).toBe(0)
  })

  test("the default limit is 96 MiB", () => {
    expect(DEFAULT_UPLOAD_BUDGET_BYTES).toBe(96 * 1024 * 1024)
  })

  test("the refusal is a 429 with Retry-After 2", () => {
    const e = budgetRefusal()
    expect(e).toBeInstanceOf(RateLimitedError)
    expect(e.status).toBe(429)
    expect(e.retryAfterSecs).toBe(2)
    expect(e.message).toBe("Server busy: too many uploads in progress. Try again in a few seconds.")
  })
})

describe("uploadCost (maxBytes 64)", () => {
  test.each([
    ["declared", "10", 20],
    ["zero", "0", 0],
    ["absent", null, 128],
    ["empty", "", 128],
    ["not a number", "abc", 128],
    ["negative", "-5", 128],
    ["infinite", "Infinity", 128],
    ["larger than maxBytes is capped (it is refused 413 unread)", "999999", 128],
  ])("%s", (_name, header, cost) => {
    expect(uploadCost(header, 64)).toBe(cost)
  })
})
