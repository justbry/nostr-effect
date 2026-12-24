/**
 * Browser helper for `needs-reencode` (stage 4): decode the image with its EXIF
 * orientation applied, draw it upright onto a canvas and encode it again. The
 * new file has no EXIF at all; the caller then runs `sanitize` on it again.
 *
 * The package typechecks without DOM types, so the browser APIs are injected:
 * in a page, `{ createImageBitmap, makeCanvas: (w, h) => new OffscreenCanvas(w, h) }`.
 */
import { Effect } from "effect"
import { invalidImage, type MediaError } from "../errors.js"

export interface DecodedImage {
  readonly width: number
  readonly height: number
  close?(): void
}

export interface CanvasEnv {
  readonly createImageBitmap: (blob: Blob, opts: { imageOrientation: "from-image" }) => Promise<DecodedImage>
  readonly makeCanvas: (
    width: number,
    height: number
  ) => {
    getContext(type: "2d"): { drawImage(img: unknown, x: number, y: number): void } | null
    convertToBlob(opts: { type: string; quality?: number }): Promise<Blob>
  }
}

/** JPEG and WebP re-encode at this quality; canvases cannot encode GIF, so GIF becomes PNG. */
export const REENCODE_QUALITY = 0.92

/** The type a re-encode of `mime` produces. */
export const reencodeMime = (mime: string): string => (mime === "image/jpeg" || mime === "image/webp" ? mime : "image/png")

/** Re-encode `bytes` with its orientation applied to the pixels. Any decode or encode failure is `invalid image`. */
export const reencodeUpright = (bytes: Uint8Array, mime: string, env: CanvasEnv): Effect.Effect<Uint8Array, MediaError> =>
  Effect.tryPromise({
    try: async () => {
      const image = await env.createImageBitmap(new Blob([bytes.slice()], { type: mime }), { imageOrientation: "from-image" })
      try {
        if (!(image.width > 0 && image.height > 0)) throw invalidImage()
        const canvas = env.makeCanvas(image.width, image.height)
        const context = canvas.getContext("2d")
        if (context === null) throw invalidImage()
        context.drawImage(image, 0, 0)
        const type = reencodeMime(mime)
        const blob = await canvas.convertToBlob(type === "image/png" ? { type } : { type, quality: REENCODE_QUALITY })
        return new Uint8Array(await blob.arrayBuffer())
      } finally {
        image.close?.()
      }
    },
    catch: () => invalidImage(),
  })
