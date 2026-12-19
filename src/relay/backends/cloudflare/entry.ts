/**
 * Worker module the deploy bundles: the public Worker, the Durable Object and
 * the named `RelayAuthority` entrypoint.
 *
 * `RelayAuthority` is for service bindings only (the git gateway binds it with
 * `entrypoint: "RelayAuthority"`); the default export never routes to it. It
 * lives here, not in `worker.ts`, because `cloudflare:workers` exists only in
 * workerd and the unit tests import `worker.ts` under Node.
 */
import { WorkerEntrypoint } from "cloudflare:workers"
import type { Admission, Env } from "./NostrRelayDO.js"
import { requestAdmission, type AdmissionArgs } from "./RelayAuthority.js"

export { default } from "./worker.js"
export { NostrRelayDO } from "./NostrRelayDO.js"

export class RelayAuthority extends WorkerEntrypoint<Env> {
  /**
   * Relay membership, then community ban, for `pubkey` on `tenant`, with the
   * NIP-OA `authTag` judged at the NIP-98 event's `authCreatedAt`.
   * Resolves `{ ok: true, via }` or `{ ok: false, reason, message }`; rejects on error.
   */
  admission(args: AdmissionArgs): Promise<Admission> {
    return requestAdmission(this.env, args)
  }
}
