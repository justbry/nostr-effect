/**
 * Buzz NIP-10 thread validation on ingest (`resolve_nip10_thread_meta` in
 * `buzz-relay` `handlers/ingest.rs`): a reply must name a parent that exists
 * in the same channel, and its `root` marker must be the parent's own root.
 */
import { resolveThread } from "./DoNip29Host.js"

/** Kinds Buzz scopes to a channel by `h` tag and so validates thread ancestry for. */
const THREAD_VALIDATED_KINDS: ReadonlySet<number> = new Set([
  9, 40002, 40003, 40004, 40005, 40006, 40007, 40008, 40100, 45001, 45002, 45003,
  9000, 9001, 9002, 9005, 9008, 9022,
  48100, 48101, 48102, 48103, 48106,
])

/** Buzz refuses a reply nested deeper than this. */
export const MAX_THREAD_DEPTH = 100

export interface AncestryEvent {
  readonly id: string
  readonly kind: number
  readonly tags: readonly (readonly string[])[]
}

const channelOf = (event: AncestryEvent): string | undefined =>
  event.tags.find((t) => t[0] === "h" && t[1])?.[1]

/**
 * Why `event`'s NIP-10 markers are refused, in Buzz's wording, or undefined.
 * `lookup` finds a stored event by id.
 */
export const threadAncestryInvalid = (
  event: AncestryEvent,
  lookup: (id: string) => AncestryEvent | undefined
): string | undefined => {
  if (!THREAD_VALIDATED_KINDS.has(event.kind)) return undefined
  const channel = channelOf(event)
  if (channel === undefined) return undefined
  const thread = resolveThread(event.tags)
  if (thread === undefined) return undefined

  const parent = lookup(thread.parent)
  if (parent === undefined) return "invalid: reply parent not found"
  const parentChannel = channelOf(parent)
  if (parentChannel === undefined) return "invalid: parent event has no channel association"
  if (parentChannel !== channel) return "invalid: parent event belongs to a different channel"

  // The parent's own root: what its markers name, or itself when top-level.
  const parentRoot = resolveThread(parent.tags)?.root ?? parent.id
  if (thread.root.toLowerCase() !== parentRoot.toLowerCase()) {
    return "invalid: root tag does not match thread ancestry"
  }

  // Depth of the new reply: one past the parent's chain up to the root.
  let depth = 1
  let cursor: AncestryEvent | undefined = parent
  while (cursor !== undefined && depth <= MAX_THREAD_DEPTH) {
    const up = resolveThread(cursor.tags)
    if (up === undefined) break
    depth++
    cursor = lookup(up.parent)
  }
  if (depth > MAX_THREAD_DEPTH) return "invalid: thread depth limit exceeded"
  return undefined
}
