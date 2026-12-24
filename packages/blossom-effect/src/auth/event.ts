/**
 * NIP-01 event signature verification for Blossom auth proofs, without
 * nostr-effect (the package may import only `effect` and `@noble/*`).
 *
 * Field checks mirror nostr-effect's `validateEvent` (`src/wrappers/pure.ts`)
 * exactly; the id is recomputed as sha256 of the NIP-01 serialization and the
 * signature is checked with BIP-340 Schnorr.
 *
 * Intended deviation: nostr-effect's `verifyEvent` throws on a malformed event
 * (its `serializeEvent` throws), which made the old media handler answer
 * 500 "internal error". `verifyEventSignature` never throws and returns false,
 * so a malformed proof now gets 401 "authentication failed".
 */
import { schnorr } from "@noble/curves/secp256k1"
import { sha256 } from "@noble/hashes/sha256"
import { bytesToHex } from "@noble/hashes/utils"

/** The kind:24242 event decoded from an `Authorization: Nostr` header. */
export interface BlossomAuthEvent {
  id: string
  pubkey: string
  created_at: number
  kind: number
  tags: string[][]
  content: string
  sig: string
}

const isRecord = (obj: unknown): obj is Record<string, unknown> => obj instanceof Object

/** Same acceptance as nostr-effect's `validateEvent`, plus string `id` and `sig`. */
const isWellFormed = (event: unknown): event is BlossomAuthEvent => {
  if (!isRecord(event)) return false
  if (typeof event.kind !== "number") return false
  if (typeof event.content !== "string") return false
  if (typeof event.created_at !== "number") return false
  if (typeof event.pubkey !== "string") return false
  if (!event.pubkey.match(/^[a-f0-9]{64}$/)) return false

  if (!Array.isArray(event.tags)) return false
  for (let i = 0; i < event.tags.length; i++) {
    const tag: unknown = event.tags[i]
    if (!Array.isArray(tag)) return false
    for (let j = 0; j < tag.length; j++) {
      if (typeof tag[j] !== "string") return false
    }
  }

  if (typeof event.id !== "string") return false
  if (typeof event.sig !== "string") return false
  return true
}

/** BIP-340 Schnorr verification over hex inputs; false on any error. */
export const verifySchnorr = (sigHex: string, messageHex: string, pubkeyHex: string): boolean => {
  try {
    return schnorr.verify(sigHex, messageHex, pubkeyHex)
  } catch {
    return false
  }
}

/** True when `event` is a well-formed, correctly hashed and signed event. Never throws. */
export const verifyEventSignature = (event: unknown): event is BlossomAuthEvent => {
  if (!isWellFormed(event)) return false
  const serialized = JSON.stringify([0, event.pubkey, event.created_at, event.kind, event.tags, event.content])
  const hash = bytesToHex(sha256(new TextEncoder().encode(serialized)))
  if (hash !== event.id) return false
  return verifySchnorr(event.sig, hash, event.pubkey)
}
