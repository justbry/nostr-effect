import { createModule, type NipModule } from "../NipModule.js"

/**
 * NIP-25: Reactions (kind 7)
 *
 * Kind 7 is a regular event stored verbatim and queryable by `#e`/`#p`. Advertisement only.
 */
export const Nip25Module: NipModule = createModule({
  id: "nip-25",
  nips: [25],
  description: "Reactions (kind 7)",
  kinds: [7],
})
