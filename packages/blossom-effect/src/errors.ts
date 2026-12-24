/**
 * Errors for the media routes. `status` is the HTTP status Buzz answers with
 * (`buzz-relay/src/api/media.rs`). Validators throw these synchronously; the
 * Effect services of stage 2 wrap them with `Effect.try`, and `_tag` lets
 * `Effect.catchTag` match them.
 */

/** A refused media request. */
export class MediaError extends Error {
  readonly _tag: string = "MediaError"
  constructor(
    readonly status: number,
    message: string
  ) {
    super(message)
  }
}

/** A 429 that tells the client how long to wait (`Retry-After` and `retry_after_secs`). */
export class RateLimitedError extends MediaError {
  override readonly _tag: string = "RateLimitedError"
  constructor(
    message: string,
    readonly retryAfterSecs: number
  ) {
    super(429, message)
  }
}

export const unauthorized = (): MediaError => new MediaError(401, "authentication failed")
export const invalidImage = (): MediaError => new MediaError(422, "invalid image")
export const metadataForbidden = (): MediaError => new MediaError(422, "metadata forbidden")
/** Under `keep`: the file still carries location (GPS, place names). */
export const locationForbidden = (): MediaError => new MediaError(422, "location metadata forbidden")
/** A token whose `metadata` tag is repeated or names no known mode. */
export const invalidMetadataTag = (): MediaError => new MediaError(400, "invalid metadata tag")
export const invalidVideo = (): MediaError => new MediaError(422, "invalid video")
export const disallowed = (mime: string): MediaError => new MediaError(415, `disallowed content type: ${mime}`)
export const tooLarge = (): MediaError => new MediaError(413, "file too large")
