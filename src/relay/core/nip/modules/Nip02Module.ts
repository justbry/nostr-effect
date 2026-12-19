import { createModule, type NipModule } from "../NipModule.js"

/**
 * NIP-2: Follow list (kind 3)
 *
 * Kind 3 is replaceable (Nip16Module keeps the newest per author); `#p` filters query it. Advertisement only.
 */
export const Nip02Module: NipModule = createModule({
  id: "nip-02",
  nips: [2],
  description: "Follow list (kind 3)",
  kinds: [3],
})
