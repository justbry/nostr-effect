/**
 * BUD-12 delete over a BlobStore (stage 3), and the uploader marker every
 * upload writes. No lock: uploads and deletes race through R2 alone, and the
 * upload always wins, because the uploader has the bytes in hand.
 *
 * - Upload: write the marker first, put the bytes if absent, then head again
 *   and put them again if they vanished. Last, head its own marker: a takedown
 *   that removed it meanwhile has it written again, and the bytes put again if
 *   they went ({@link storeWithMarker}).
 * - Delete: remove markers, list what remains under any tenant, and move the
 *   bytes to `_trash/` (or, for a purge, drop them) only if none remain. Then
 *   list again and put the bytes back if a marker has appeared ({@link deleteBlob}).
 *
 * Who may delete (server policy, BUD-12):
 *
 * - the uploader (a marker under this tenant), without `purge`: removes
 *   their own marker;
 * - otherwise the owner or an admin: a takedown, which removes every marker
 *   of this tenant;
 * - `purge` (owner or admin only): a takedown that skips `_trash/` and also
 *   removes any trashed copy. The owner's purge is global (every tenant's
 *   markers), because `RELAY_OWNER_PUBKEY` is deployment-wide; an admin's stays
 *   in this tenant.
 *
 * The bytes are shared by every tenant, so they go only when no marker is
 * left anywhere. A blob uploaded before markers existed has none, so only a
 * takedown removes it.
 */
import { Effect } from "effect"
import { readBounded } from "../body.js"
import { MediaError } from "../errors.js"
import { BlobStore, type StoreError } from "../store/BlobStore.js"
import { blobMarkersPrefix, tenantMarkersPrefix, trashKey, TRASH_PREFIX, uploaderMarkerKey } from "../store/keys.js"
import { budgetRefusal, type UploadBudget } from "./budget.js"
import type { Authorized } from "./Hooks.js"

/** R2's largest list page. */
const LIST_PAGE = 1000

/** Delete every key under `prefix`, a page at a time; returns how many went. */
const deleteAll = (store: BlobStore, prefix: string): Effect.Effect<number, StoreError> =>
  Effect.gen(function* () {
    let removed = 0
    for (;;) {
      const page = yield* store.list(prefix, LIST_PAGE)
      for (const key of page) yield* store.delete(key)
      removed += page.length
      if (page.length < LIST_PAGE) return removed
    }
  })

const anyMarker = (store: BlobStore, sha256: string): Effect.Effect<boolean, StoreError> =>
  Effect.map(store.list(blobMarkersPrefix(sha256), 1), (keys) => keys.length > 0)

// =============================================================================
// Upload side
// =============================================================================

export interface MarkerInput {
  readonly sha256: string
  readonly tenant: string
  readonly pubkey: string
  readonly nowSec: number
}

/** Record `pubkey` as an uploader of the blob for `tenant`. */
export const writeMarker = (input: MarkerInput): Effect.Effect<void, StoreError, BlobStore> =>
  Effect.gen(function* () {
    const store = yield* BlobStore
    yield* store.put(uploaderMarkerKey(input.sha256, input.tenant, input.pubkey), new Uint8Array(0), {
      uploaded: String(input.nowSec),
    })
  })

/**
 * Put the blob if absent, after its marker was written, then head again and
 * put it again if a racing delete moved it away in between. Then head the
 * marker: a takedown that ran between the marker write and the put saw no
 * bytes, removed the marker and answered "absent", and the put that followed
 * would leave an ownerless blob its uploader cannot delete. So a missing marker
 * is written again, and the bytes put again if that takedown moved them.
 * Returns the stored metadata of an existing blob (the dedup short-circuit),
 * else undefined.
 */
export const storeWithMarker = (
  marker: MarkerInput,
  key: string,
  bytes: Uint8Array,
  meta: Record<string, string>
): Effect.Effect<{ readonly existing?: Record<string, string> }, StoreError, BlobStore> =>
  Effect.gen(function* () {
    const store = yield* BlobStore
    const markerKey = uploaderMarkerKey(marker.sha256, marker.tenant, marker.pubkey)
    yield* writeMarker(marker)
    const existing = yield* store.head(key)
    const found = existing?.meta?.mime !== undefined
    if (!found) {
      yield* store.put(key, bytes, meta)
      if ((yield* store.head(key)) === undefined) yield* store.put(key, bytes, meta)
    }
    if ((yield* store.head(markerKey)) === undefined) {
      yield* writeMarker(marker)
      if ((yield* store.head(key)) === undefined) yield* store.put(key, bytes, found ? { ...existing!.meta } : meta)
    }
    return found ? { existing: { ...existing!.meta, size: String(existing!.size) } } : {}
  })

// =============================================================================
// Delete side
// =============================================================================

export interface DeleteInput {
  readonly sha256: string
  /** Extension named in the URL, if any: it must be the stored one. */
  readonly ext?: string
  readonly tenant: string
  readonly pubkey: string
  readonly role: Authorized["role"]
  /** The token asked for a hard purge (signed `["purge", "true"]` tag). */
  readonly purge: boolean
  readonly nowSec: number
  /** Per-isolate budget: a delete holds the blob's bytes in memory while it removes them. */
  readonly budget?: UploadBudget
}

export type DeleteMode = "uploader" | "takedown" | "purge" | "purge-global"

export interface DeleteResult {
  readonly mode: DeleteMode
  /** Markers removed. */
  readonly markers: number
  /** What happened to the bytes. */
  readonly bytes: "kept" | "trashed" | "purged" | "restored" | "absent"
}

const forbidden = (): MediaError => new MediaError(403, "not allowed by server policy")
const notFound = (): MediaError => new MediaError(404, "not found")

const privileged = (role: Authorized["role"]): boolean => role === "owner" || role === "admin"

/** Which delete this is, or the refusal. */
export const deleteMode = (input: { purge: boolean; role: Authorized["role"]; mine: boolean }): DeleteMode | MediaError => {
  if (input.purge) {
    if (!privileged(input.role)) return forbidden()
    return input.role === "owner" ? "purge-global" : "purge"
  }
  if (input.mine) return "uploader"
  return privileged(input.role) ? "takedown" : forbidden()
}

interface Held {
  readonly key: string
  readonly bytes: Uint8Array
  readonly meta: Record<string, string>
}

/** Read a blob into memory (it is at most the upload cap). */
const hold = (store: BlobStore, key: string): Effect.Effect<Held | undefined, StoreError> =>
  Effect.gen(function* () {
    const object = yield* store.get(key)
    if (object === undefined) return undefined
    const bytes = yield* Effect.promise(() => readBounded(object.body, object.size))
    return { key, bytes, meta: { ...object.meta } }
  })

/** Run `effect` holding `cost` bytes of the budget (429 when it is spent). */
const reserving = <A, E, R>(
  budget: UploadBudget | undefined,
  cost: number,
  effect: Effect.Effect<A, E, R>
): Effect.Effect<A, E | MediaError, R> =>
  budget === undefined || cost === 0
    ? effect
    : Effect.acquireUseRelease(
        Effect.suspend(() => {
          const release = budget.tryTake(cost)
          return release === undefined ? Effect.fail(budgetRefusal()) : Effect.succeed(release)
        }),
        () => effect,
        (release) => Effect.sync(release)
      )

/**
 * Delete a blob for `input.pubkey`. Fails 404 when neither the bytes nor any
 * of this tenant's markers exist (or the URL's extension is not the stored
 * one), 403 when the policy refuses. Every refusal comes before the first write.
 */
export const deleteBlob = (input: DeleteInput): Effect.Effect<DeleteResult, MediaError | StoreError, BlobStore> =>
  Effect.gen(function* () {
    const store = yield* BlobStore
    const blobKeys = yield* store.list(`${input.sha256}.`, 10)
    if (input.ext !== undefined && blobKeys.length > 0 && !blobKeys.includes(`${input.sha256}.${input.ext}`)) {
      return yield* Effect.fail(notFound())
    }
    const tenantPrefix = tenantMarkersPrefix(input.sha256, input.tenant)
    const held = (yield* store.list(tenantPrefix, 1)).length > 0
    if (blobKeys.length === 0 && !held) return yield* Effect.fail(notFound())

    const own = uploaderMarkerKey(input.sha256, input.tenant, input.pubkey)
    const mine = held && (yield* store.head(own)) !== undefined
    const mode = deleteMode({ purge: input.purge, role: input.role, mine })
    if (mode instanceof MediaError) return yield* Effect.fail(mode)

    // Every delete may remove the bytes and then have to put them back, so it
    // holds their size of the budget before it writes anything: a 429 then
    // leaves the blob untouched.
    let cost = 0
    for (const key of blobKeys) cost += (yield* store.head(key))?.size ?? 0

    return yield* reserving(
      input.budget,
      cost,
      Effect.gen(function* () {
        let markers = 1
        if (mode === "uploader") yield* store.delete(own)
        else markers = yield* deleteAll(store, mode === "purge-global" ? blobMarkersPrefix(input.sha256) : tenantPrefix)
        const base = { mode, markers }

        if (yield* anyMarker(store, input.sha256)) return { ...base, bytes: "kept" as const }

        const purge = mode === "purge" || mode === "purge-global"

        // Hold the bytes in memory before removing them. A soft delete copies
        // them to _trash/ first, so a failure in between never loses them; a
        // purge drops them and any earlier trashed copy.
        const moved: Held[] = []
        for (const key of blobKeys) {
          const blob = yield* hold(store, key)
          if (blob === undefined) continue
          if (!purge) yield* store.put(trashKey(key), blob.bytes, { ...blob.meta, trashed: String(input.nowSec) })
          yield* store.delete(key)
          moved.push(blob)
        }
        if (purge) {
          for (const key of yield* store.list(`${TRASH_PREFIX}${input.sha256}.`, 10)) yield* store.delete(key)
        }
        if (moved.length === 0) return { ...base, bytes: "absent" as const }

        // An upload that wrote its marker after our first look wins (a dedup
        // upload already answered 200 on the bytes we just removed): put the
        // bytes back.
        if (yield* anyMarker(store, input.sha256)) {
          for (const blob of moved) {
            yield* store.put(blob.key, blob.bytes, blob.meta)
            if (!purge) yield* store.delete(trashKey(blob.key))
          }
          return { ...base, bytes: "restored" as const }
        }
        return { ...base, bytes: purge ? ("purged" as const) : ("trashed" as const) }
      })
    )
  })
