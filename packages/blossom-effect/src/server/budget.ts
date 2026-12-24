/**
 * Per-isolate budget of in-flight upload bytes. It replaces stage 1's per-key
 * "2 uploads in flight" cap: the front Worker serves many keys in one isolate,
 * and what it must protect is that isolate's memory, not a key's fair share.
 *
 * An upload is charged `2 * size` because buffering, hashing and sniffing peak
 * at about twice the body. `size` is the declared Content-Length when it is a
 * finite number >= 0, capped at `maxBytes` (a larger declared body is refused
 * 413 before anything is read), else `maxBytes`.
 */
import { RateLimitedError } from "../errors.js"

/**
 * 96 MiB of a 128 MiB isolate. Each upload is charged twice its size (reading
 * peaks at about 2x), so this admits one full 32 MiB upload, or several small
 * ones, at a time per isolate; the rest get 429 and retry.
 */
export const DEFAULT_UPLOAD_BUDGET_BYTES = 96 * 1024 * 1024

export const BUDGET_RETRY_AFTER_SECS = 2

/** The 429 answered when the budget is spent. */
export const budgetRefusal = (): RateLimitedError =>
  new RateLimitedError("Server busy: too many uploads in progress. Try again in a few seconds.", BUDGET_RETRY_AFTER_SECS)

/** Bytes an upload is charged: twice its expected buffered size. */
export const uploadCost = (contentLength: string | null, maxBytes: number): number => {
  const declared = contentLength === null || contentLength.trim() === "" ? Number.NaN : Number(contentLength)
  const size = Number.isFinite(declared) && declared >= 0 ? Math.min(declared, maxBytes) : maxBytes
  return 2 * size
}

export class UploadBudget {
  private used = 0

  constructor(readonly limitBytes: number) {}

  /**
   * Take `bytes` from the budget. Returns the release function (idempotent),
   * or undefined when taking them would exceed the limit.
   */
  tryTake(bytes: number): (() => void) | undefined {
    if (this.used + bytes > this.limitBytes) return undefined
    this.used += bytes
    let released = false
    return () => {
      if (released) return
      released = true
      this.used -= bytes
    }
  }

  get inFlight(): number {
    return this.used
  }
}
