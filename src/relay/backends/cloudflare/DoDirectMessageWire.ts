/**
 * HTTP bridge answers for Buzz DM commands: `POST /events` of a kind:41010
 * answers `response:{"channel_id","created"}` and a kind:41012 answers `{}`,
 * where every other accepted event answers an empty message.
 */
import {
  DM_HIDE_KIND,
  DM_HIDE_RESPONSE,
  dmChannelIdOf,
  dmOpenResponse,
} from "./DoDirectMessages.js"
import { DM_OPEN_KIND } from "./DoNip29Host.js"


interface BridgeEvent {
  readonly kind?: unknown
  readonly pubkey?: unknown
  readonly tags?: unknown
}

const asDmEvent = (body: unknown): { kind: number; pubkey: string; tags: string[][] } | undefined => {
  const e = body as BridgeEvent
  if (typeof e !== "object" || e === null || typeof e.pubkey !== "string" || !Array.isArray(e.tags)) return undefined
  const tags = e.tags.filter((t): t is string[] => Array.isArray(t) && t.every((v) => typeof v === "string"))
  return typeof e.kind === "number" ? { kind: e.kind, pubkey: e.pubkey, tags } : undefined
}

/** For a kind:41010 body: whether its DM already existed before it was submitted. */
export const bridgeDmExisted = (
  body: unknown,
  host: { readonly hasGroup: (groupId: string) => boolean }
): boolean | undefined => {
  const event = asDmEvent(body)
  return event?.kind === DM_OPEN_KIND ? host.hasGroup(dmChannelIdOf(event)) : undefined
}

/** The OK message to answer an accepted bridge event with. */
export const bridgeOkMessage = (body: unknown, accepted: boolean, message: string, dmExisted: boolean | undefined): string => {
  if (!accepted || message !== "") return message
  const event = asDmEvent(body)
  if (event === undefined) return message
  if (event.kind === DM_OPEN_KIND && dmExisted !== undefined) {
    return dmOpenResponse(dmChannelIdOf(event), !dmExisted)
  }
  if (event.kind === DM_HIDE_KIND) return DM_HIDE_RESPONSE
  return message
}
