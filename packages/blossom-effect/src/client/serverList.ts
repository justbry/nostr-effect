/**
 * BUD-03 User Server List (kind 10063): a replaceable list of the servers a
 * user uploads to, most preferred first. Ported from nostr-effect's
 * `src/client/BlossomService.ts` helpers; the template's clock is injectable.
 */
import type { EventTemplate } from "./BlossomClient.js"

/** User Server List kind (BUD-03). */
export const BLOSSOM_USER_SERVER_LIST_KIND = 10063

const normalize = (url: string): string => url.trim().replace(/\/+$/, "")

/** `["server", url]` tags, in order, trailing slashes removed, blanks and duplicates dropped. */
export const buildUserServerListTags = (servers: readonly string[]): string[][] => {
  const seen = new Set<string>()
  const tags: string[][] = []
  for (const server of servers) {
    const url = normalize(server)
    if (url === "" || seen.has(url)) continue
    seen.add(url)
    tags.push(["server", url])
  }
  return tags
}

/** The server URLs of a kind 10063 event, in order; `[]` for any other kind. */
export const parseUserServerList = (event: {
  readonly kind: number
  readonly tags: readonly (readonly string[])[]
}): readonly string[] => {
  if (Number(event.kind) !== BLOSSOM_USER_SERVER_LIST_KIND) return []
  return event.tags
    .filter((t) => t[0] === "server" && typeof t[1] === "string" && t[1].trim().length > 0)
    .map((t) => normalize(t[1] as string))
}

/** An unsigned kind 10063 event for `servers` (the caller signs and publishes it). */
export const createUserServerListTemplate = (
  servers: readonly string[],
  nowSec: number = Math.floor(Date.now() / 1000)
): EventTemplate => ({
  kind: BLOSSOM_USER_SERVER_LIST_KIND,
  created_at: nowSec,
  content: "",
  tags: buildUserServerListTags(servers),
})
