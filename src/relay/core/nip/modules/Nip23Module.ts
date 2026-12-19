import { createModule, type NipModule } from "../NipModule.js"

/**
 * NIP-23: Long-form content (kinds 30023/30024)
 *
 * Both kinds are addressable (Nip16Module keeps the newest per author and `d` tag). Advertisement only.
 */
export const Nip23Module: NipModule = createModule({
  id: "nip-23",
  nips: [23],
  description: "Long-form content (kinds 30023/30024)",
  kinds: [30023, 30024],
})
