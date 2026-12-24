/**
 * `MEDIA_METADATA`: the most metadata each tenant's uploads may keep
 * (blossom-effect/metadata, stage 4). Unset means `strip` for every tenant,
 * Buzz's rule (422 `metadata forbidden`).
 *
 *   MEDIA_METADATA=keep                              every tenant
 *   MEDIA_METADATA=relay.b4uni.com=keep-gps,*=keep   per tenant key, `*` for the rest
 *
 * Fails closed: an entry that does not parse is ignored, and a tenant no entry
 * names gets `strip`.
 */
import { isMetadataMode, type MetadataMode } from "blossom-effect/metadata"

export const metadataPolicyOf = (value: string | undefined): ((tenant: string) => MetadataMode) => {
  const entries = new Map<string, MetadataMode>()
  for (const raw of (value ?? "").split(",")) {
    const part = raw.trim()
    if (part === "") continue
    const at = part.lastIndexOf("=")
    const [key, mode] = at === -1 ? ["*", part] : [part.slice(0, at).trim().toLowerCase(), part.slice(at + 1).trim()]
    if (key !== "" && isMetadataMode(mode)) entries.set(key, mode)
  }
  return (tenant) => entries.get(tenant.toLowerCase()) ?? entries.get("*") ?? "strip"
}
