/**
 * The media handler as a fetch handler: `(request) => Promise<Response>`, for
 * a Worker, Node or a test. The layer is built once, on first use, and shared
 * by every request. An aborted request (its `signal`) interrupts the handler,
 * which releases its upload budget.
 */
import { ManagedRuntime, type Layer } from "effect"
import type { BlobIndex } from "../store/BlobIndex.js"
import type { BlobStore } from "../store/BlobStore.js"
import { makeHandler, type HandlerOptions } from "./handler.js"
import type { Hooks } from "./Hooks.js"

export const toFetchHandler = (
  opts: HandlerOptions,
  layer: Layer.Layer<BlobStore | BlobIndex | Hooks>
): ((request: Request) => Promise<Response>) => {
  const handle = makeHandler(opts)
  const runtime = ManagedRuntime.make(layer)
  return (request) =>
    runtime.runPromise(handle(request), { signal: request.signal }).catch(
      () =>
        new Response(JSON.stringify({ error: "internal error" }), {
          status: 500,
          headers: { "Content-Type": "application/json", ...opts.extraHeaders },
        })
    )
}
