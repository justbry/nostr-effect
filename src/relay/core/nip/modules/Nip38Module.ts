import { createModule, type NipModule } from "../NipModule.js"

/**
 * NIP-38: User statuses (kind 30315)
 *
 * Kind 30315 is addressable (Nip16Module keeps the newest per author and `d` tag). Advertisement only.
 */
export const Nip38Module: NipModule = createModule({
  id: "nip-38",
  nips: [38],
  description: "User statuses (kind 30315)",
  kinds: [30315],
})
