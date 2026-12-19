/**
 * NIP-OA owner attestation for the Cloudflare DO relay, in the shape Buzz uses
 * on its HTTP and WebSocket seams.
 *
 * An agent key presents `["auth", owner, conditions, sig]`. Buzz carries it in a
 * NIP-42 AUTH event's tags, or on HTTP as one `X-Auth-Tag` header holding that
 * array as JSON, judged against the `created_at` of the signed NIP-98 (or
 * Blossom) event of the same request. The check itself is
 * {@link verifyAuthTagForAuthEvent}; this module adds the Schnorr verifier and
 * the carriers, so the git gateway and the relay's own routes call one function.
 */
import { schnorr } from "@noble/curves/secp256k1"
import { sha256 } from "@noble/hashes/sha256"
import { verifyAuthTagForAuthEvent, type SchnorrVerify } from "./DoGuards.js"

export { verifyAuthTagForAuthEvent, verifyOwnerAttestation, type SchnorrVerify } from "./DoGuards.js"

/** The BIP-340 check the tag signature needs: SHA-256 of the preimage, signed by the owner. */
export const schnorrVerify: SchnorrVerify = (sigHex, messageUtf8, ownerHex) => {
  try {
    return schnorr.verify(sigHex, sha256(new TextEncoder().encode(messageUtf8)), ownerHex)
  } catch {
    return false
  }
}

/** A NIP-OA credential as a request carries it. */
export interface Attestation {
  /** The `["auth", owner, conditions, sig]` tag. */
  readonly tag: readonly string[]
  /** `created_at` of the signed NIP-42, NIP-98 or Blossom event the tag arrived with. */
  readonly createdAt: number
}

/**
 * Parse a tag from its JSON array form (Buzz's `X-Auth-Tag` header). Anything
 * that is not a JSON array of exactly four strings starting with "auth" is no
 * credential.
 */
export const parseAuthTagJson = (json: string | null | undefined): readonly string[] | undefined => {
  if (json === null || json === undefined || json === "") return undefined
  let parsed: unknown
  try {
    parsed = JSON.parse(json)
  } catch {
    return undefined
  }
  if (!Array.isArray(parsed) || parsed.length !== 4) return undefined
  if (!parsed.every((v) => typeof v === "string") || parsed[0] !== "auth") return undefined
  return parsed as string[]
}

/**
 * The single `auth` tag of an event's tag list. More than one is ambiguous and
 * counts as none, as in NIP-OA and Buzz.
 */
export const singleAuthTag = (tags: readonly (readonly string[])[]): readonly string[] | undefined => {
  const found = tags.filter((t) => t[0] === "auth")
  return found.length === 1 ? found[0] : undefined
}

/**
 * Who `agentPubkey` acts for: the owner the attestation proves, or undefined
 * when there is no attestation or it is invalid. `tag` may be the array or its
 * JSON text. The owner is only a claim by that owner's own signature; whether
 * the owner is a member or banned is for the caller to judge.
 */
export const attestedOwner = (
  agentPubkey: string,
  attestation: { readonly tag: readonly string[] | string | null | undefined; readonly createdAt: number | undefined } | undefined
): string | undefined => {
  if (attestation === undefined || attestation.createdAt === undefined) return undefined
  const tag = typeof attestation.tag === "string" ? parseAuthTagJson(attestation.tag) : (attestation.tag ?? undefined)
  if (tag === undefined) return undefined
  return verifyAuthTagForAuthEvent(tag, agentPubkey, attestation.createdAt, schnorrVerify)
}
