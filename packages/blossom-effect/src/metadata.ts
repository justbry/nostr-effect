/**
 * Metadata policy (owner decision 2026-12-24; stage 4). Three modes, ordered
 * from least to most kept:
 *
 * - `strip`: no metadata at all. The relay's default, Buzz's rule: an image or
 *   video carrying any is refused 422 `metadata forbidden`.
 * - `keep`: metadata kept (camera, time, colour profile, ...) except location.
 *   The app's default. The relay refuses a file that still carries location.
 * - `keep-gps`: everything kept, location too. Opt-in only.
 *
 * An upload asks for a mode with a signed tag in its kind 24242 token,
 * `["metadata", "keep"]` or `["metadata", "keep-gps"]`. The host names the
 * most each tenant allows. The mode used is the one asked for when the tenant
 * allows it, else `strip`, so a refusal is today's 422, never a silent strip.
 */
export type MetadataMode = "strip" | "keep" | "keep-gps"

export const METADATA_MODES: ReadonlyArray<MetadataMode> = ["strip", "keep", "keep-gps"]

const RANK: Record<MetadataMode, number> = { strip: 0, keep: 1, "keep-gps": 2 }

export const isMetadataMode = (value: unknown): value is MetadataMode =>
  value === "strip" || value === "keep" || value === "keep-gps"

/** Whether `mode` keeps at least what `than` keeps. */
export const atLeast = (mode: MetadataMode, than: MetadataMode): boolean => RANK[mode] >= RANK[than]

/** The tag an upload token carries to ask for `mode`; none for `strip`. */
export const metadataTag = (mode: MetadataMode): string[] | undefined =>
  mode === "strip" ? undefined : ["metadata", mode]

/**
 * The mode a token asks for: no `metadata` tag asks for `strip`. A token with
 * more than one `metadata` tag, or one whose value is not a known mode, is
 * refused (undefined): never read as `strip`, never ignored.
 */
export const requestedMode = (tags: ReadonlyArray<ReadonlyArray<string>>): MetadataMode | undefined => {
  const found = tags.filter((t) => t[0] === "metadata")
  if (found.length === 0) return "strip"
  const value = found[0]?.[1]
  return found.length === 1 && found[0]?.length === 2 && isMetadataMode(value) ? value : undefined
}

/** The mode an upload gets: what it asked for when the tenant allows that much, else `strip`. */
export const effectiveMode = (requested: MetadataMode, allowed: MetadataMode): MetadataMode =>
  atLeast(allowed, requested) ? requested : "strip"
