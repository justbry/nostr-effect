import { createModule, type NipModule } from "../NipModule.js"

/**
 * NIP-17: Private direct messages.
 *
 * Kind 1059 gift wraps carry the DMs and kind 10050 is the replaceable DM
 * relay list. Advertise this only on a host that serves gift wraps to their
 * recipient alone (the Cloudflare DO host p-gates kind 1059 reads), so it is
 * opt-in and not part of `DefaultModules`.
 */
export const Nip17Module: NipModule = createModule({
  id: "nip-17",
  nips: [17],
  description: "Private direct messages: gift wraps (1059) readable only by the p-tagged recipient",
  kinds: [1059, 10050],
})
