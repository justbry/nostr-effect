/** Pure helpers for NIP-05 resolution (`GET /.well-known/nostr.json`). */

/** `name` is echoed back and put in a LIKE pattern, so keep to the NIP-05 alphabet. */
const NAME = /^[a-z0-9._-]{1,64}$/

export const isValidNip05Name = (name: string): boolean => NAME.test(name)

/** Escape LIKE wildcards; use with `ESCAPE '\'`. `_` is legal in a name. */
export const escapeLike = (text: string): string => text.replace(/[\\%_]/g, (c) => `\\${c}`)

/** Lowercased `nip05` handle of a kind:0 content string, if it has one. */
export const nip05HandleOf = (content: string): string | undefined => {
  try {
    const parsed: unknown = JSON.parse(content)
    if (typeof parsed !== "object" || parsed === null) return undefined
    const handle = (parsed as { nip05?: unknown }).nip05
    return typeof handle === "string" ? handle.trim().toLowerCase() : undefined
  } catch {
    return undefined
  }
}

/** True when the kind:0 content claims exactly `name@host`. */
export const claimsNip05 = (content: string, name: string, host: string): boolean =>
  nip05HandleOf(content) === `${name}@${host}`.toLowerCase()
