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
import type { RepoAccess } from "./DoGitAccess.js"
import type { BackfillResult } from "./DoGitRepos.js"
import {
  requestAdmission,
  requestAppendRefLog,
  requestBackfillBindings,
  requestListBoundRepos,
  requestPublishRefState,
  requestRepoAccess,
  requestRepoCreated,
  type AdmissionArgs,
  type AppendRefLogArgs,
  type BoundRepo,
  type GitRepoArgs,
  type PublishRefStateArgs,
  type RepoAccessArgs,
} from "./RelayAuthority.js"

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

  /**
   * The git read gate (Buzz `authorize_git_read`): admission first, then the
   * live kind:30617 for `(owner, repo)`, its single `buzz-channel` tag and the
   * caller's role there, then a binding row naming that same channel. `null` is a
   * denial (including no binding row, or a 30617 naming another channel than the
   * row); a rejection is an error (answer 503,
   * cache nothing). No owner bypass.
   */
  repoAccess(args: RepoAccessArgs): Promise<RepoAccess | null> {
    return requestRepoAccess(this.env, args)
  }

  /**
   * Sign and store the kind 30618 for a bound repo with the tenant's relay key.
   * Resolves the event id, or `null` when no live 30617 matches the binding row;
   * throws for a repo with no binding row. It trusts `args.actor` for the `p` tag.
   */
  publishRefState(args: PublishRefStateArgs): Promise<string | null> {
    return requestPublishRefState(this.env, args)
  }

  /**
   * Append one `git_ref_log` row per accepted ref update. It trusts `args.actor`,
   * so it exists only here, never on the create-only entrypoint.
   */
  appendRefLog(args: AppendRefLogArgs): Promise<void> {
    return requestAppendRefLog(this.env, args)
  }

  /**
   * One-off: write the binding row of every kind 30617 the relay already holds,
   * with the ingest's checks (author role, name registry, rebind refusal).
   * Resolves `{ bound, alreadyBound, skipped }`; a skipped announcement is listed
   * with its reason and never bound. Idempotent.
   */
  backfillBindings(args: { readonly tenant: string }): Promise<BackfillResult> {
    return requestBackfillBindings(this.env, args)
  }

  /** Every bound repo of the tenant with what was last published and last logged. */
  listBoundRepos(args: { readonly tenant: string }): Promise<BoundRepo[]> {
    return requestListBoundRepos(this.env, args)
  }
}

/**
 * Create-only entrypoint for the relay Worker's 30617 handling: it can bind a
 * repo and claim its name, nothing else, and takes no actor. Bound only to the
 * `b4u-git` gateway, like `RelayAuthority`.
 */
export class RepoCreation extends WorkerEntrypoint<Env> {
  /** Write the binding row and the name registry entry. Idempotent; rejects on a rebind or a taken name. */
  repoCreated(args: GitRepoArgs): Promise<void> {
    return requestRepoCreated(this.env, args)
  }
}
