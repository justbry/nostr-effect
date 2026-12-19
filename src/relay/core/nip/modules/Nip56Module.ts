import { createModule, type NipModule } from "../NipModule.js"

/**
 * NIP-56: Reporting (kind 1984)
 *
 * Kind 1984 is a regular event stored verbatim and queryable by `#p`/`#e`. Advertisement only.
 */
export const Nip56Module: NipModule = createModule({
  id: "nip-56",
  nips: [56],
  description: "Reporting (kind 1984)",
  kinds: [1984],
})
