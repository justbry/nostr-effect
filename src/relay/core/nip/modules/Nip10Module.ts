import { createModule, type NipModule } from "../NipModule.js"

/**
 * NIP-10: Reply threading (e/p tags)
 *
 * Threading lives in `e`/`p` tags the relay stores verbatim; `#e` and `#p` filters walk a thread. Advertisement only.
 */
export const Nip10Module: NipModule = createModule({
  id: "nip-10",
  nips: [10],
  description: "Reply threading (e/p tags)",
  kinds: [],
})
