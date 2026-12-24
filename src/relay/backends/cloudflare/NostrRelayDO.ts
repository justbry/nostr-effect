/**
 * NostrRelayDO - Durable Object for Nostr Relay
 *
 * Implements a NIP-01 compliant relay using Cloudflare Durable Objects.
 * Uses WebSocket Hibernation API for efficient idle connection handling.
 *
 * Besides the WebSocket relay protocol it serves the HTTP surface Buzz clients
 * expect: `GET /info` (NIP-11), `POST /events`, `POST /query`, `POST /count`
 * (NIP-98 or opt-in `X-Pubkey` dev auth), and a proactive NIP-42 AUTH
 * challenge on every WebSocket connect.
 */
/// <reference types="@cloudflare/workers-types" />

import { Effect, Layer, ManagedRuntime } from "effect"
import { DoSqliteStoreLive, initDoSchema, makeDoSqliteStore, type SqlStorage } from "./DoSqliteStore.js"
import type { EventStore } from "../../storage/EventStore.js"
import { withSharedOverlay } from "./DoSharedProjections.js"
import { createDoNip29Host, pGatedFilterDenied, type DoNip29Host, type ThreadRef } from "./DoNip29Host.js"
import { BuzzTimestampModule, bridgeAnswer } from "./DoBuzzWire.js"
import { bridgeDmExisted, bridgeOkMessage } from "./DoDirectMessageWire.js"
import { FUTURE_SKEW_SECS, PROOF_WINDOW_SECS } from "blossom-effect/auth"
import {
  handleMediaRequest,
  UploadLimiter,
  isMediaRoute,
  mediaBasesFromRelayUrls,
  createMediaImetaModule,
  mediaMaxBytesOf,
  RateLimitedError,
  type MediaBucket,
} from "./DoMedia.js"
import { RELAY_CORS_HEADERS } from "./Cors.js"
import {
  createMembership,
  evaluateAdminEvent,
  type MemberRole,
  type Membership,
  type MembershipAction,
} from "./DoMembership.js"
import {
  BAN_MESSAGE,
  createBans,
  evaluateBanEvent,
  KIND_BAN,
  KIND_UNBAN,
  type Bans,
} from "./DoBans.js"
import {
  ADMISSION_PATH,
  APPEND_REF_LOG_PATH,
  BACKFILL_BINDINGS_PATH,
  GIT_CALL_PATHS,
  INTERNAL_HEADER,
  LIST_BOUND_REPOS_PATH,
  MEDIA_AUTHORIZE_PATH,
  MEDIA_GATE_HEADER,
  PUBLISH_REF_STATE_PATH,
  REPO_ACCESS_PATH,
  REPO_CREATED_PATH,
} from "./RelayAuthority.js"
import { authorizeGitRead, KIND_REPO_ANNOUNCEMENT, KIND_REPO_STATE, resolveRepoBinding, type RepoAccess } from "./DoGitAccess.js"
import {
  createGitRepos,
  GitArgError,
  GitConflictError,
  type BackfillEntry,
  type BackfillResult,
  type BackfillSkip,
  type GitConflict,
  isActor,
  parseHeadArg,
  parseRefsArg,
  isValidRepoName,
  parseUpdatesArg,
  publishableRefs,
  type GitRepos,
} from "./DoGitRepos.js"
import { attestedOwner, parseAuthTagJson, singleAuthTag } from "./DoOwnerAttestation.js"
import { createImportDoor, importAuthorized, importInProgress, MIN_IMPORT_TOKEN_LENGTH, type ImportDoor } from "./DoImportDoor.js"
import { RETRY_DELAY_MS, SLICE_DELAY_MS, clearBackupRun, nextBackupTime, runBackupSlice, type BackupBucket } from "./DoBackup.js"
import { claimsNip05, isValidNip05Name } from "./DoNip05.js"
import { MessageHandler, MessageHandlerWithAuth } from "../../core/MessageHandler.js"
import { SubscriptionManager, SubscriptionManagerLive } from "../../core/SubscriptionManager.js"
import { PolicyPipelineFromRegistry } from "../../core/policy/PolicyPipeline.js"
import { NipRegistryLive, NipRegistry } from "../../core/nip/NipRegistry.js"
import { DefaultModules, Nip17Module, createNip01Module, createNip11Module } from "../../core/nip/modules/index.js"
import { ConnectionManager, ConnectionManagerLive } from "../../core/ConnectionManager.js"
import { AuthService, makeAuthServiceLayer } from "../../core/AuthService.js"
import { EventServiceLive } from "../../../services/EventService.js"
import { CryptoServiceLive } from "../../../services/CryptoService.js"
import { handleInviteRoutes, initInviteSchema, type InviteRoutesDeps } from "./DoInvites.js"
import { unpackEventFromToken, validateEventFull } from "../../../core/Nip98.js"
import type { NostrEvent, RelayMessage } from "../../../core/Schema.js"
import type { BroadcastMessage, HandleResult } from "../../core/MessageHandler.js"
import type { RelayInfo } from "../../core/RelayInfo.js"
import {
  MAX_TENANT_AUTHORITIES,
  allowedRelayUrls,
  UNMAPPED_HEADER,
  authorityOf,
  tenantKey,
  tenantKeyFromUrl,
} from "./Tenant.js"

// =============================================================================
// Types
// =============================================================================

export interface Env {
  NOSTR_RELAY: DurableObjectNamespace
  /**
   * "us" puts every tenant object in the US jurisdiction; unset or "none" means
   * none. Part of each object's id, so it is set before the first write and never
   * changed (see Namespace.ts). Any other value throws.
   */
  DO_JURISDICTION?: string
  /** Bearer token of the import door (`/__import/*`). Unset or under 32 characters: the door answers 404. */
  RELAY_IMPORT_TOKEN?: string
  /** A tenant name: lets that tenant's closed import be reopened. Unset: a closed import stays closed. */
  RELAY_IMPORT_REOPEN?: string
  /** R2 bucket for the nightly backup. Without it no alarm is set and nothing is written. */
  BACKUP?: R2Bucket
  /** The git gateway: the Worker forwards `/git/*` of a tenant host to it. Without it those paths answer 503. */
  GIT?: Fetcher
  // Optional relay configuration via environment variables
  RELAY_NAME?: string
  RELAY_DESCRIPTION?: string
  RELAY_PUBKEY?: string
  RELAY_CONTACT?: string
  /** Comma-separated relay URLs a NIP-42 AUTH event's `relay` tag may name. */
  /** 64-char hex signing key for relay-signed NIP-29 state. Default: generated and kept in the DO. */
  RELAY_PRIVATE_KEY?: string
  RELAY_URLS?: string
  /** Comma-separated hosts that are tenants. Unset: every host is one. Others get 404. */
  ALLOWED_HOSTS?: string
  /** "false" lets unauthenticated clients write to NIP-29 groups. Default: required. */
  AUTH_REQUIRED?: string
  /** Version string advertised in NIP-11. Default "0.1.0". */
  RELAY_VERSION?: string
  /** "true" accepts an unsigned `X-Pubkey` header on the HTTP routes. Dev only. */
  DEV_PUBKEY_HEADER?: string
  /** "true" enables `POST /dev/seed` (relay members for tests). Set only by the Alchemy dev stage. */
  DEV_SEED?: string
  /** Terms version claims must acknowledge with a `policy_receipt`. Unset: no terms. */
  JOIN_POLICY_VERSION?: string
  /** R2 bucket for Buzz-compatible Blossom media. Without it the media routes answer 501. */
  MEDIA?: R2Bucket
  /** Largest media upload buffered, in bytes. Default 32 MiB. */
  MEDIA_MAX_BYTES?: string
  /**
   * Rollback switch: "true" serves media inside the relay object again (stage 1).
   * Default: the Worker serves media and asks the object one authorize question
   * per request (media/hooks.ts, MEDIA_AUTHORIZE_PATH).
   */
  MEDIA_VIA_OBJECT?: string
  /**
   * Most metadata a tenant's uploads may keep: "strip" (default; Buzz's 422),
   * "keep" (all but location) or "keep-gps"; one value, or "host=mode,*=mode".
   * Read by the Worker's media path (media/metadataPolicy.ts). The object's
   * rollback path ignores it and always strips.
   */
  MEDIA_METADATA?: string
  /** Bytes of upload bodies one Worker isolate buffers at once. Default: blossom-effect's DEFAULT_UPLOAD_BUDGET_BYTES. */
  MEDIA_UPLOAD_BUDGET_BYTES?: string
  /** "true" limits the relay to its members (RELAY_OWNER_PUBKEY plus those it adds). Default off. */
  REQUIRE_RELAY_MEMBERSHIP?: string
  /** 64-hex owner of the relay; required when REQUIRE_RELAY_MEMBERSHIP is "true". */
  RELAY_OWNER_PUBKEY?: string
  /**
   * "true" admits a non-member agent whose NIP-OA owner is a member (Buzz's
   * BUZZ_ALLOW_NIP_OA_AUTH). Default off. A ban on the owner binds the agent
   * whatever this says.
   */
  ALLOW_NIP_OA_AUTH?: string
}

/** A NIP-OA credential as a request presents it: the tag and the `created_at` of the signed event it rode on. */
export interface AttestationInput {
  readonly tag: readonly string[] | string | null | undefined
  readonly createdAt: number | undefined
}

/** Who may use the relay, as `admission` decides it. */
export type Admission =
  | { readonly ok: true; readonly via: "open" | "member" | "owner"; readonly owner?: string }
  | { readonly ok: false; readonly reason: "relay_membership_required" | "banned"; readonly message: string }

const MEMBERSHIP_REQUIRED_MESSAGE = "You must be a relay member to access this relay"

type Runtime = ManagedRuntime.ManagedRuntime<
  MessageHandler | SubscriptionManager | ConnectionManager | AuthService,
  never
>

/** Largest WebSocket frame accepted, in bytes. Advertised as `max_message_length`. */
const MAX_MESSAGE_BYTES = 512 * 1024
/** Largest event `content`, in bytes. Always fits inside one frame. */
const MAX_CONTENT_BYTES = 256 * 1024
/** Client messages that require an authenticated connection (NIP-42). */
const AUTH_GATED_MESSAGES = new Set(["REQ", "EVENT", "COUNT"])

const REMOVED_REASON = "restricted: you were removed from this relay"

/** Largest accepted HTTP request body. */
const MAX_HTTP_BODY_BYTES = 1_048_576
/** Largest number of events one `POST /query` returns. */
const MAX_QUERY_EVENTS = 5_000

/**
 * How long past the proof window a used delete token's id is kept: the Worker
 * reads its own clock when it accepts a token (up to `created_at + 3600`), and
 * this object reads its clock later, so without a margin a token accepted at
 * the window's edge would already be pruned here and replay.
 */
export const DELETE_TOKEN_MARGIN_SECS = 120

/** NIP-98 validity window in seconds (see core/Nip98.ts). */
const NIP98_WINDOW_SECONDS = 60

/** Open REQ subscriptions allowed per connection (Buzz NIP-11 max_subscriptions). */
const MAX_SUBSCRIPTIONS_PER_CONNECTION = 1024

const DEFAULT_RELAY_URLS = [
  "ws://127.0.0.1:8787",
  "ws://localhost:8787",
  "http://127.0.0.1:8787",
  "http://localhost:8787",
]

class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string
  ) {
    super(message)
  }
}

// =============================================================================
// Durable Object Class
// =============================================================================

export class NostrRelayDO implements DurableObject {
  private readonly sql: SqlStorage
  private relayInfo: RelayInfo | null = null
  /** RELAY_PUBKEY: an operator-chosen key advertised on every host. */
  private readonly operatorPubkey: string | undefined
  private nipRegistryLayer: Layer.Layer<NipRegistry>
  private layers: Layer.Layer<
    MessageHandler | SubscriptionManager | ConnectionManager | AuthService
  >
  private runtime: Runtime | null = null
  private readonly devPubkeyHeader: boolean
  private readonly invites: InviteRoutesDeps
  private readonly uploadLimiter = new UploadLimiter()
  /** Replaced by {@link rebuildGroupState} when events were written around the engine. */
  private nip29: DoNip29Host
  private readonly media: MediaBucket | undefined
  private readonly mediaMaxBytes: number
  /** MEDIA_VIA_OBJECT: this object serves the media routes itself (rollback). */
  private readonly mediaViaObject: boolean
  /** Configured RELAY_URLS; only those naming this DO's tenant are honoured. */
  private readonly configuredRelayUrls: readonly string[]
  /** Tenant (request host) this DO serves; fixed by the first host-bound request. */
  private tenant: string | undefined
  /** Host authorities clients reached this tenant on; source of the NIP-42 URLs. */
  private readonly authorities = new Set<string>()
  /** Live NIP-42 `relay` URLs for this tenant. AuthService reads it on every AUTH. */
  private readonly authRelayUrls: string[] = []
  private readonly store: EventStore
  private readonly membership: Membership
  private readonly bans: Bans
  private readonly gitRepos: GitRepos
  private readonly allowNipOa: boolean
  /** The import door's routes (`/__import/*`), reached only through the Worker's authenticated door. */
  private readonly importDoor: ImportDoor
  /** R2 bucket of the nightly backup; without it there is no alarm. */
  private readonly backupBucket: BackupBucket | undefined
  /** Whether this instance has already made sure the daily backup alarm is set. */
  private alarmEnsured = false
  /** RELAY_IMPORT_TOKEN when it is long enough to open the import door; the door answers 404 without it. */
  private readonly importToken: string | undefined
  /** The environment the pipeline is built from (again, by {@link rebuildGroupState}). */
  private readonly env: Env

  // Connection counter for generating unique IDs
  private connectionCounter = 0

  constructor(
    private readonly state: DurableObjectState,
    env: Env
  ) {
    // Get SQL storage from DO state
    this.sql = state.storage.sql as SqlStorage

    // Initialize schema on first construction
    initDoSchema(this.sql)

    // Throws when enforcement is on without a valid owner: refuse to serve.
    this.membership = createMembership(this.sql, {
      ownerPubkey: env.RELAY_OWNER_PUBKEY,
      enforced: env.REQUIRE_RELAY_MEMBERSHIP === "true",
    })

    this.bans = createBans(this.sql)
    this.backupBucket = env.BACKUP as unknown as BackupBucket | undefined
    this.gitRepos = createGitRepos(this.sql)
    this.allowNipOa = env.ALLOW_NIP_OA_AUTH === "true"

    this.devPubkeyHeader = env.DEV_PUBKEY_HEADER === "true"
    initInviteSchema(this.sql)
    this.invites = {
      sql: this.sql,
      members: this.membership,
      tenant: () => this.tenant,
      devSeed: env.DEV_SEED === "true",
      policyVersion: env.JOIN_POLICY_VERSION || undefined,
      authenticate: async (request, url, bodyText) => {
        const { pubkey, attestation } = await this.authenticateHttp(request, url, bodyText)
        // A banned key (or one whose attested owner is banned) can neither mint nor redeem an invite.
        const owner = attestation === undefined ? undefined : attestedOwner(pubkey, attestation)
        if (this.bannedPrincipal(pubkey, owner)) throw new HttpError(403, BAN_MESSAGE)
        return pubkey
      },
      corsHeaders: () => this.corsHeaders(),
    }
    this.operatorPubkey = env.RELAY_PUBKEY || undefined
    this.media = env.MEDIA as unknown as MediaBucket | undefined
    this.mediaMaxBytes = mediaMaxBytesOf(env.MEDIA_MAX_BYTES)
    this.mediaViaObject = env.MEDIA_VIA_OBJECT === "true"

    // Connection auth and subscriptions live in memory, which a hibernation
    // wake discards; keep them in SQLite and rebuild them for the sockets
    // that survived, before any request is handled.
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS ws_auth (conn_id TEXT PRIMARY KEY, pubkey TEXT NOT NULL)"
    )
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS ws_subs (conn_id TEXT NOT NULL, sub_id TEXT NOT NULL, filters TEXT NOT NULL, PRIMARY KEY (conn_id, sub_id))"
    )
    this.sql.exec("CREATE TABLE IF NOT EXISTS tenant_meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)")
    this.sql.exec("CREATE TABLE IF NOT EXISTS nip98_seen (id TEXT PRIMARY KEY, seen_at INTEGER NOT NULL)")
    this.sql.exec("CREATE TABLE IF NOT EXISTS media_delete_tokens (id TEXT PRIMARY KEY, keep_until INTEGER NOT NULL)")
    const storedTenant = this.sql
      .exec<{ v: string }>("SELECT v FROM tenant_meta WHERE k = 'tenant'")
      .toArray()[0]?.v
    if (storedTenant !== undefined) this.tenant = storedTenant
    for (const row of this.sql
      .exec<{ v: string }>("SELECT v FROM tenant_meta WHERE k LIKE 'authority:%'")
      .toArray()) {
      this.authorities.add(row.v)
    }
    this.configuredRelayUrls = env.RELAY_URLS
      ? env.RELAY_URLS.split(",").map((u) => u.trim()).filter(Boolean)
      : DEFAULT_RELAY_URLS
    this.refreshAuthRelayUrls()

    // Durable NIP-29 groups, signed by the relay's own key
    this.store = makeDoSqliteStore(this.sql)
    this.env = env
    this.importToken =
      env.RELAY_IMPORT_TOKEN !== undefined && env.RELAY_IMPORT_TOKEN.length >= MIN_IMPORT_TOKEN_LENGTH
        ? env.RELAY_IMPORT_TOKEN
        : undefined
    // An import still open is compared as loaded: the replay writes no projections yet.
    const pipeline = this.buildPipeline(!importInProgress(this.sql))
    this.nip29 = pipeline.nip29
    this.nipRegistryLayer = pipeline.nipRegistryLayer
    this.layers = pipeline.layers

    this.importDoor = createImportDoor({
      sql: this.sql,
      tenant: () => this.tenant as string,
      relayPubkey: () => this.nip29.relayPubkey,
      rebuild: (persistProjections) => this.rebuildGroupState(persistProjections),
      replaySkipped: () => this.nip29.replaySkipped,
      replaySeeded: () => this.nip29.replaySeeded,
      ownerPubkey: this.membership.ownerPubkey,
      reopenTenant: env.RELAY_IMPORT_REOPEN === undefined ? undefined : tenantKey(env.RELAY_IMPORT_REOPEN),
      backfillGit: () => this.importBackfill(),
      onWipe: () => clearBackupRun(this.sql),
    })

    // Last, so the runtime it uses sees the finished layer stack.
    state.blockConcurrencyWhile(() => this.restoreConnections())
    // A known tenant with a backup bucket gets its daily alarm back after a restart.
    if (this.backupBucket !== undefined && this.tenant !== undefined) {
      state.blockConcurrencyWhile(() => this.ensureBackupAlarm())
    }
  }

  /**
   * The NIP-29 engine, the module registry and the Effect layer stack. The engine
   * replays the stored events when it is made, so building it again is how group
   * state is brought back in step with rows written around it (the import door).
   */
  private buildPipeline(persistProjections: boolean): {
    nip29: DoNip29Host
    nipRegistryLayer: Layer.Layer<NipRegistry>
    layers: Layer.Layer<MessageHandler | SubscriptionManager | ConnectionManager | AuthService>
  } {
    const env = this.env
    const nip29 = createDoNip29Host(this.sql, this.store, env.RELAY_PRIVATE_KEY, { persistProjections })

    // Create custom NIP-11 module with environment config
    const nip11Config: {
      name: string
      description: string
      version: string
      pubkey?: string
      contact?: string
    } = {
      name: env.RELAY_NAME ?? "nostr-effect relay (Cloudflare)",
      description: env.RELAY_DESCRIPTION ?? "A Nostr relay running on Cloudflare Durable Objects",
      version: env.RELAY_VERSION ?? "0.1.0",
    }
    if (env.RELAY_CONTACT) nip11Config.contact = env.RELAY_CONTACT
    const customNip11 = createNip11Module(nip11Config)

    // Build modules list - replace default Nip11 with custom one
    const modules = DefaultModules.filter(
      (m) => m.id !== "nip-01" && m.id !== "nip-11" && m.id !== "nip-29"
    ).concat([createNip01Module({ maxContentLength: MAX_CONTENT_BYTES }), customNip11, nip29.module, BuzzTimestampModule, Nip17Module])

    // Events that reference media must name blobs this relay stores. Only when R2
    // is bound: without it nothing can have been uploaded, so the check would
    // reject every imeta event.
    if (this.media !== undefined) {
      modules.push(createMediaImetaModule(this.media, mediaBasesFromRelayUrls(this.configuredRelayUrls)))
    }

    // Keep NipRegistry layer reference for relay info lookup
    const nipRegistryLayer = NipRegistryLive(modules)

    const authRelayUrls = this.authRelayUrls
    const authLive = makeAuthServiceLayer({
      // Read per AUTH, so URLs learned from later requests apply immediately.
      get relayUrls() {
        return authRelayUrls
      },
      authRequired: env.AUTH_REQUIRED !== "false",
    }).pipe(
      Layer.provide(ConnectionManagerLive),
      Layer.provide(EventServiceLive),
      Layer.provide(CryptoServiceLive)
    )

    // Build Effect layer stack with NIP module system
    const layers = MessageHandlerWithAuth.pipe(
      Layer.provideMerge(SubscriptionManagerLive),
      Layer.provide(PolicyPipelineFromRegistry),
      Layer.provide(nipRegistryLayer),
      Layer.provide(DoSqliteStoreLive(this.sql)),
      Layer.provideMerge(Layer.merge(authLive, ConnectionManagerLive)),
      Layer.provide(EventServiceLive),
      Layer.provide(CryptoServiceLive)
    )
    return { nip29, nipRegistryLayer, layers }
  }

  /**
   * Brings every in-memory view of the stored events back in step with the rows:
   * the NIP-29 engine is replayed from SQL, the Effect runtime and its connection
   * and subscription state are dropped, and the sockets go with them (a client
   * reconnects and authenticates against the rebuilt state). The import door calls
   * this after it wrote rows around the engine. `persistProjections` is false while the
   * import is open (the rows are compared as loaded) and true once it is closed.
   */
  private async rebuildGroupState(persistProjections: boolean): Promise<void> {
    // Build first: anything that asks for the runtime while the old one is disposed
    // gets one made from the new layers.
    const pipeline = this.buildPipeline(persistProjections)
    this.nip29 = pipeline.nip29
    this.nipRegistryLayer = pipeline.nipRegistryLayer
    this.layers = pipeline.layers
    const old = this.runtime
    this.runtime = null
    this.relayInfo = null
    for (const ws of this.state.getWebSockets()) {
      const id = this.state.getTags(ws)[0]
      try {
        ws.close(1012, "relay state rebuilt")
      } catch {
        // already closed
      }
      if (id !== undefined) this.forgetConnection(id)
    }
    if (old !== null) {
      try {
        await old.dispose()
      } catch (error) {
        console.error(`import: disposing the previous runtime failed: ${(error as Error).message}`)
      }
    }
  }

  private importInProgressResponse(): Response {
    return new Response(JSON.stringify({ error: "import in progress" }), {
      status: 503,
      headers: { "Content-Type": "application/json", "Retry-After": "60", ...this.corsHeaders() },
    })
  }

  /**
   * The import door loaded rows and was not closed: the stored events are not yet a
   * settled whole, so nothing is served. Read from the phase row alone, so a tenant whose
   * token was unbound mid-import stays shut (re-binding the token is how it is closed);
   * a tenant the door never wrote to has no row and is served as usual.
   */
  private importActive(): boolean {
    return importInProgress(this.sql)
  }

  /**
   * Bind this DO to the host of a request and learn its authority for NIP-42.
   * A DO serves exactly one tenant: the Worker routes by host, so a request for
   * another tenant reaching here is refused (defence in depth).
   */
  private bindTenantKey(key: string): boolean {
    if (this.tenant === undefined) {
      this.tenant = key
      this.sql.exec("INSERT OR REPLACE INTO tenant_meta (k, v) VALUES ('tenant', ?)", key)
    } else if (this.tenant !== key) {
      return false
    }
    return true
  }

  private bindTenant(request: Request): boolean {
    if (!this.bindTenantKey(tenantKeyFromUrl(request.url))) return false
    const authority = authorityOf(request.url)
    if (!this.authorities.has(authority) && this.authorities.size < MAX_TENANT_AUTHORITIES) {
      this.authorities.add(authority)
      this.sql.exec("INSERT OR REPLACE INTO tenant_meta (k, v) VALUES (?, ?)", `authority:${authority}`, authority)
      this.refreshAuthRelayUrls()
    }
    return true
  }

  private refreshAuthRelayUrls(): void {
    this.authRelayUrls.length = 0
    if (this.tenant === undefined) return
    this.authRelayUrls.push(...allowedRelayUrls(this.tenant, this.authorities, this.configuredRelayUrls))
  }

  /** Rebuild auth and subscriptions for the WebSockets that outlived hibernation. */
  private async restoreConnections(): Promise<void> {
    const live = new Set<string>()
    for (const ws of this.state.getWebSockets()) {
      const id = this.state.getTags(ws)[0]
      if (id !== undefined) live.add(id)
    }
    const authRows = this.sql
      .exec<{ conn_id: string; pubkey: string }>("SELECT conn_id, pubkey FROM ws_auth")
      .toArray()
    const subRows = this.sql
      .exec<{ conn_id: string; sub_id: string; filters: string }>(
        "SELECT conn_id, sub_id, filters FROM ws_subs"
      )
      .toArray()
    for (const row of [...authRows, ...subRows]) {
      if (!live.has(row.conn_id)) this.forgetConnection(row.conn_id)
    }
    // Membership or a ban may have changed while the DO slept: drop those sockets.
    for (const row of authRows) {
      if (!live.has(row.conn_id)) continue
      const reason = this.wakeRefusal(row.pubkey)
      if (reason === undefined) continue
      for (const ws of this.state.getWebSockets(row.conn_id)) ws.close(1008, reason)
      this.forgetConnection(row.conn_id)
      live.delete(row.conn_id)
    }
    if (live.size === 0) return
    await this.getRuntime().runPromise(
      Effect.gen(function* () {
        const connections = yield* ConnectionManager
        const subscriptions = yield* SubscriptionManager
        for (const id of live) {
          yield* connections.connect({ id })
          const auth = authRows.find((r) => r.conn_id === id)
          if (auth) yield* connections.setAuthPubkey(id, auth.pubkey as never)
          for (const sub of subRows.filter((r) => r.conn_id === id)) {
            yield* subscriptions.subscribe(id, sub.sub_id as never, JSON.parse(sub.filters))
          }
        }
      })
    )
  }

  /** Close every live socket of `pubkey` and delete its ws_auth / ws_subs rows. */
  private dropConnectionsOf(pubkey: string, reason: string): void {
    const rows = this.sql
      .exec<{ conn_id: string }>("SELECT conn_id FROM ws_auth WHERE pubkey = ?", pubkey)
      .toArray()
    for (const row of rows) {
      for (const ws of this.state.getWebSockets(row.conn_id)) ws.close(1008, reason)
      this.forgetConnection(row.conn_id)
    }
  }

  /**
   * A removed member loses its sockets, and so do the agents that were let in
   * through it (NIP-OA), unless they are members themselves.
   */
  private dropMemberConnections(pubkey: string): void {
    this.dropConnectionsOf(pubkey, REMOVED_REASON)
    if (!this.allowNipOa) return
    for (const agent of this.nip29.agentsOf(pubkey)) {
      if (!this.membership.isMember(agent)) this.dropConnectionsOf(agent, REMOVED_REASON)
    }
  }

  /** A banned key loses its sockets, and so do the agents that attested it as owner. */
  private dropBannedConnections(pubkey: string): void {
    this.dropConnectionsOf(pubkey, BAN_MESSAGE)
    for (const agent of this.nip29.agentsOf(pubkey)) this.dropConnectionsOf(agent, BAN_MESSAGE)
  }

  /**
   * Whether a socket restored after hibernation must be closed, and with what
   * reason. An agent has no credential to present on a wake, so the owner it
   * attested while connected stands in for it.
   */
  private wakeRefusal(pubkey: string): string | undefined {
    if (this.bannedPrincipal(pubkey, undefined)) return BAN_MESSAGE
    if (!this.membership.enforced || this.membership.isMember(pubkey)) return undefined
    const owner = this.allowNipOa ? this.nip29.ownerOf(pubkey) : undefined
    return owner !== undefined && this.membership.isMember(owner) ? undefined : REMOVED_REASON
  }

  /**
   * Whether `pubkey` is banned: by its own row, by the owner it attested on an
   * earlier AUTH (Buzz reads that link from the database), or by the owner it
   * attests on this request.
   */
  private bannedPrincipal(pubkey: string, presentedOwner: string | undefined): boolean {
    if (this.bans.isBanned(pubkey)) return true
    const stored = this.nip29.ownerOf(pubkey)
    if (stored !== undefined && this.bans.isBanned(stored)) return true
    return presentedOwner !== undefined && this.bans.isBanned(presentedOwner)
  }

  /**
   * Whether `pubkey` may use this relay: the relay-membership gate first
   * (non-members, with a NIP-OA owner who is a member standing in only when
   * ALLOW_NIP_OA_AUTH is "true"), then the community ban gate, which runs with
   * membership enforcement on or off. Every route and the git gateway call this.
   * `attestation` is the NIP-OA tag the request presented with the `created_at`
   * of its signed NIP-42, NIP-98 or Blossom event.
   */
  admission(pubkey: string, attestation?: AttestationInput): Admission {
    const owner = attestedOwner(pubkey, attestation)
    let via: "open" | "member" | "owner" = "open"
    if (this.membership.enforced) {
      if (this.membership.isMember(pubkey)) via = "member"
      else if (this.allowNipOa && owner !== undefined && this.membership.isMember(owner)) via = "owner"
      else {
        return { ok: false, reason: "relay_membership_required", message: MEMBERSHIP_REQUIRED_MESSAGE }
      }
    }
    if (this.bannedPrincipal(pubkey, owner)) return { ok: false, reason: "banned", message: BAN_MESSAGE }
    return via === "owner" && owner !== undefined ? { ok: true, via, owner } : { ok: true, via }
  }

  /** Refusal for a 9040/9041 event; undefined when allowed or not a ban command. */
  private banRefusal(event: unknown): string | undefined {
    const e = this.asBanEvent(event)
    if (e === undefined) return undefined
    const verdict = evaluateBanEvent(e, this.banContext(e.pubkey), (pk) => this.bans.isBanned(pk))
    return verdict.ok ? undefined : verdict.reason
  }

  private banContext(signer: string) {
    return {
      roleOf: (pk: string) => this.membership.roleOf(pk),
      signerBanned: this.bannedPrincipal(signer, undefined),
      nowSec: Math.floor(Date.now() / 1000),
    }
  }

  /** Apply an accepted, stored 9040/9041 event to the ban store. */
  private applyBanEvent(event: unknown): void {
    const e = this.asBanEvent(event)
    if (e === undefined) return
    const verdict = evaluateBanEvent(e, this.banContext(e.pubkey), (pk) => this.bans.isBanned(pk))
    if (!verdict.ok) return
    const action = verdict.action
    if (action.type === "ban") {
      this.bans.ban(action.pubkey, e.pubkey, action.reason, action.expiresAt)
      this.dropBannedConnections(action.pubkey)
    } else if (action.type === "unban") {
      this.bans.unban(action.pubkey, e.pubkey)
    }
  }

  private asBanEvent(
    event: unknown
  ): { kind: number; pubkey: string; created_at: number; tags: string[][] } | undefined {
    if (typeof event !== "object" || event === null) return undefined
    const e = event as { kind?: unknown; pubkey?: unknown; created_at?: unknown; tags?: unknown }
    if (e.kind !== KIND_BAN && e.kind !== KIND_UNBAN) return undefined
    if (typeof e.pubkey !== "string" || typeof e.created_at !== "number" || !Array.isArray(e.tags)) return undefined
    if (!e.tags.every((t) => Array.isArray(t) && t.every((v) => typeof v === "string"))) return undefined
    return e as { kind: number; pubkey: string; created_at: number; tags: string[][] }
  }

  /**
   * Why a git binding for `(owner, repo)` on `channel` must be refused, or
   * undefined when it may be written. The one rule behind `repoCreated`, the
   * 30617 ingest and the backfill: the author holds owner, admin or bot in the
   * channel, the repo is not bound to another channel, no other owner holds the name.
   */
  private bindingRefusal(
    owner: string,
    repo: string,
    channel: string,
    host: DoNip29Host = this.nip29
  ): { code: "not_authorized" | GitConflict; message: string } | undefined {
    if (!isValidRepoName(repo)) return { code: "invalid_name", message: "repo name is not allowed" }
    const role = host.gitFacts.roleIn(channel, owner)
    if (role !== "owner" && role !== "admin" && role !== "bot") {
      return { code: "not_authorized", message: "the announcement author holds no owner, admin or bot role in the channel" }
    }
    try {
      this.gitRepos.check(owner, repo, channel)
    } catch (error) {
      if (error instanceof GitConflictError) return { code: error.code, message: error.message }
      throw error
    }
    return undefined
  }

  private asAnnouncement(event: unknown): { owner: string; repo: string; tags: readonly (readonly string[])[] } | undefined {
    if (typeof event !== "object" || event === null) return undefined
    const e = event as { kind?: unknown; pubkey?: unknown; tags?: unknown }
    if (e.kind !== KIND_REPO_ANNOUNCEMENT || typeof e.pubkey !== "string" || !Array.isArray(e.tags)) return undefined
    if (!e.tags.every((t) => Array.isArray(t) && t.every((v) => typeof v === "string"))) return undefined
    const tags = e.tags as readonly (readonly string[])[]
    const repo = tags.find((t) => t[0] === "d")?.[1]
    if (repo === undefined || repo === "") return undefined
    return { owner: e.pubkey.toLowerCase(), repo, tags }
  }

  /**
   * Refusal for a kind 30617 that names a channel (first `buzz-channel` tag): a
   * broken tag, an author without a role there, a rebind of a bound repo to
   * another channel, or a name another owner holds. Checked before the event is
   * stored, so a refused announcement never replaces the original. A 30617 with
   * no `buzz-channel` tag is plain NIP-34 and is not bound.
   */
  private announcementRefusal(event: unknown): string | undefined {
    const a = this.asAnnouncement(event)
    if (a === undefined) return undefined
    const binding = resolveRepoBinding(a.tags)
    if (binding.type === "not_bound") {
      return this.gitRepos.get(a.owner, a.repo) === undefined
        ? undefined
        : "blocked: channel_rebind: repo is bound to a channel; an announcement without its buzz-channel tag is refused"
    }
    if (binding.type === "broken") return "invalid: the first buzz-channel tag must carry a channel UUID"
    const refusal = this.bindingRefusal(a.owner, a.repo, binding.channelId)
    return refusal === undefined ? undefined : `blocked: ${refusal.code}: ${refusal.message}`
  }

  /**
   * After a 30617 was accepted and stored: write its binding row from the live
   * announcement, as `repoCreated` does. The pre-check already passed, so a
   * refusal here (a race, or an older event that did not become the live one)
   * writes nothing and is logged.
   */
  private bindAnnouncement(event: unknown): void {
    const a = this.asAnnouncement(event)
    if (a === undefined) return
    const channel = this.liveChannel(a.owner, a.repo)
    if (channel === undefined) return
    try {
      const refusal = this.bindingRefusal(a.owner, a.repo, channel)
      if (refusal !== undefined) {
        console.error(`git: 30617 for ${a.owner}/${a.repo} left unbound: ${refusal.code}`)
        this.countBindFailure(a.owner, a.repo, refusal.code)
        return
      }
      this.gitRepos.create(a.owner, a.repo, channel)
    } catch (error) {
      console.error(`git: binding ${a.owner}/${a.repo} failed: ${(error as Error).message}`)
      this.countBindFailure(a.owner, a.repo, "error")
    }
  }

  private countBindFailure(owner: string, repo: string, reason: string): void {
    try {
      this.gitRepos.recordBindFailure(owner, repo, reason)
    } catch (error) {
      console.error(`git: counting the bind failure for ${owner}/${repo} failed: ${(error as Error).message}`)
    }
  }

  /**
   * The import door's `backfill-git`. The door rebuilds the group state from the
   * stored events just before calling it, so the backfill reads current state.
   * (Replaying also re-signs a group projection that differs from the stored
   * one; the door's `status` shows it, and `close` refuses on a changed digest.)
   */
  private importBackfill(): BackfillResult {
    return this.backfillBindings()
  }

  /** Sets the daily backup alarm unless one is set. Once per instance; a no-op without BACKUP or a tenant. */
  private async ensureBackupAlarm(): Promise<void> {
    if (this.alarmEnsured || this.backupBucket === undefined || this.tenant === undefined) return
    if ((await this.state.storage.getAlarm()) === null) {
      await this.state.storage.setAlarm(nextBackupTime(Date.now()))
    }
    this.alarmEnsured = true
  }

  /**
   * The nightly backup, one slice per invocation (see DoBackup.ts). Never throws:
   * a failed slice is logged without event content and tried again in a few minutes,
   * and the next alarm is always set, so one bad night cannot end the schedule.
   */
  async alarm(): Promise<void> {
    if (this.backupBucket === undefined || this.tenant === undefined) return
    let next = nextBackupTime(Date.now())
    // A half-loaded tenant is not backed up: a finished run would hold today's date.
    if (this.importActive()) {
      await this.state.storage.setAlarm(Date.now() + RETRY_DELAY_MS)
      return
    }
    try {
      const { done } = await runBackupSlice({
        sql: this.sql,
        bucket: this.backupBucket,
        tenant: this.tenant,
        relayPubkey: this.nip29.relayPubkey,
        now: () => Date.now(),
      })
      if (!done) next = Date.now() + SLICE_DELAY_MS
    } catch (error) {
      console.error(`backup: slice failed for ${this.tenant}: ${(error as Error).message}`)
      next = Date.now() + RETRY_DELAY_MS
    }
    await this.state.storage.setAlarm(next)
  }

  /**
   * One-off: bind every kind 30617 the relay already holds, owner taken from the
   * event's pubkey, with the same checks as the ingest. Oldest first. A repo
   * name wanted by more than one unbound owner is bound for none of them
   * (`name_contested`): the order of `created_at` is the author's to choose, so
   * it never decides who gets a name. Idempotent: a bound repo is counted, not rewritten.
   */
  private backfillBindings(host: DoNip29Host = this.nip29): BackfillResult {
    const bound: BackfillEntry[] = []
    const alreadyBound: BackfillEntry[] = []
    const skipped: BackfillSkip[] = []
    const candidates = new Map<string, Set<string>>()
    const rows = host.announcements()
    const pending: { owner: string; repo: string; channel: string; eventId: string }[] = []
    for (const a of rows) {
      const owner = a.pubkey.toLowerCase()
      const skip = (reason: BackfillSkip["reason"], message: string): void => {
        skipped.push({ owner, repo: a.d, eventId: a.id, reason, message })
      }
      if (!/^[0-9a-f]{64}$/.test(owner)) {
        skip("invalid_pubkey", "the announcement pubkey is not 64 hex")
        continue
      }
      if (a.d === "") {
        skip("no_d_tag", "the announcement has no d tag")
        continue
      }
      const binding = resolveRepoBinding(a.tags)
      if (binding.type === "not_bound") {
        skip("no_channel_tag", "the announcement has no buzz-channel tag")
        continue
      }
      if (binding.type === "broken") {
        skip("broken_channel_tag", "the first buzz-channel tag does not carry a channel UUID")
        continue
      }
      if (!isValidRepoName(a.d)) {
        skip("invalid_name", "the repo name is not allowed")
        continue
      }
      const role = host.gitFacts.roleIn(binding.channelId, owner)
      if (role !== "owner" && role !== "admin" && role !== "bot") {
        skip("no_role", "the announcement author holds no owner, admin or bot role in the channel")
        continue
      }
      if (this.gitRepos.get(owner, a.d) === undefined) {
        const key = a.d.toLowerCase()
        const owners = candidates.get(key) ?? new Set<string>()
        owners.add(owner)
        candidates.set(key, owners)
      }
      pending.push({ owner, repo: a.d, channel: binding.channelId, eventId: a.id })
    }
    for (const p of pending) {
      const skip = (reason: BackfillSkip["reason"], message: string): void => {
        skipped.push({ owner: p.owner, repo: p.repo, eventId: p.eventId, reason, message })
      }
      const row = this.gitRepos.get(p.owner, p.repo)
      if (row !== undefined && row.channel === p.channel) {
        alreadyBound.push({ owner: p.owner, repo: p.repo, channel: p.channel })
        continue
      }
      const refusal = this.bindingRefusal(p.owner, p.repo, p.channel, host)
      if (refusal !== undefined) {
        skip(refusal.code === "not_authorized" ? "no_role" : refusal.code, refusal.message)
        continue
      }
      if (row === undefined && (candidates.get(p.repo.toLowerCase())?.size ?? 0) > 1) {
        skip("name_contested", "more than one owner announced this name and none is bound yet")
        continue
      }
      try {
        this.gitRepos.create(p.owner, p.repo, p.channel)
      } catch (error) {
        this.countBindFailure(p.owner, p.repo, "error")
        skip("bind_failed", (error as Error).message)
        continue
      }
      bound.push({ owner: p.owner, repo: p.repo, channel: p.channel })
    }
    return { bound, alreadyBound, skipped }
  }

  /** Refusal for a 9030/9031 event under enforcement; undefined when allowed or enforcement is off. */
  private membershipRefusal(event: unknown): string | undefined {
    if (!this.membership.enforced) return undefined
    const e = this.asAdminEvent(event)
    if (e === undefined) return undefined
    const verdict = evaluateAdminEvent(e, (pk) => this.membership.roleOf(pk))
    return verdict.ok ? undefined : verdict.reason
  }

  /** Apply an accepted, stored 9030/9031 event to the roster. Idempotent. */
  private applyMembershipEvent(event: unknown): void {
    if (!this.membership.enforced) return
    const e = this.asAdminEvent(event)
    if (e === undefined) return
    const verdict = evaluateAdminEvent(e, (pk) => this.membership.roleOf(pk))
    if (!verdict.ok) return
    const action: MembershipAction = verdict.action
    if (action.type === "add") this.membership.add(action.pubkey, action.role)
    else if (action.type === "remove") {
      this.membership.remove(action.pubkey)
      this.dropMemberConnections(action.pubkey)
    }
  }

  private asAdminEvent(
    event: unknown
  ): { kind: number; pubkey: string; tags: string[][] } | undefined {
    if (typeof event !== "object" || event === null) return undefined
    const e = event as { kind?: unknown; pubkey?: unknown; tags?: unknown }
    if (e.kind !== 9030 && e.kind !== 9031) return undefined
    if (typeof e.pubkey !== "string" || !Array.isArray(e.tags)) return undefined
    if (!e.tags.every((t) => Array.isArray(t) && t.every((v) => typeof v === "string"))) return undefined
    return e as { kind: number; pubkey: string; tags: string[][] }
  }

  private forgetConnection(connectionId: string): void {
    this.sql.exec("DELETE FROM ws_auth WHERE conn_id = ?", connectionId)
    this.sql.exec("DELETE FROM ws_subs WHERE conn_id = ?", connectionId)
  }

  /** Mirror a handled AUTH, REQ or CLOSE into SQLite so a wake can restore it. */
  private async persistConnectionState(
    connectionId: string,
    raw: string,
    responses: readonly RelayMessage[]
  ): Promise<void> {
    let parsed: unknown
    try {
      parsed = JSON.parse(raw)
    } catch {
      return
    }
    if (!Array.isArray(parsed)) return
    if (parsed[0] === "CLOSE" && typeof parsed[1] === "string") {
      this.sql.exec("DELETE FROM ws_subs WHERE conn_id = ? AND sub_id = ?", connectionId, parsed[1])
    } else if (parsed[0] === "REQ" && typeof parsed[1] === "string") {
      const refused = responses.some((r) => r[0] === "CLOSED" && r[1] === parsed[1])
      if (!refused) {
        this.sql.exec(
          "INSERT OR REPLACE INTO ws_subs (conn_id, sub_id, filters) VALUES (?, ?, ?)",
          connectionId,
          parsed[1],
          JSON.stringify(parsed.slice(2))
        )
      }
    } else if (parsed[0] === "AUTH") {
      const pubkey = await this.getRuntime().runPromise(
        Effect.gen(function* () {
          const connections = yield* ConnectionManager
          return (yield* connections.get(connectionId))?.authPubkey as string | undefined
        })
      )
      if (pubkey !== undefined) {
        this.sql.exec("INSERT OR REPLACE INTO ws_auth (conn_id, pubkey) VALUES (?, ?)", connectionId, pubkey)
      }
    }
  }

  /**
   * Get or create the Effect runtime
   */
  private getRuntime(): Runtime {
    if (!this.runtime) {
      this.runtime = ManagedRuntime.make(this.layers)
    }
    return this.runtime
  }

  /**
   * Get relay info from NipRegistry (cached). NIP-42 is advertised because the
   * AUTH challenge is always on.
   */
  private getRelayInfo(mapped: boolean): RelayInfo {
    if (!this.relayInfo) {
      const info = Effect.runSync(
        Effect.gen(function* () {
          const registry = yield* NipRegistry
          return registry.getRelayInfo() as RelayInfo
        }).pipe(Effect.provide(this.nipRegistryLayer))
      )
      const nips = new Set<number>([...(info.supported_nips ?? []), 42])
      this.relayInfo = {
        ...info,
        supported_nips: [...nips].sort((a, b) => a - b),
        // Every REQ, EVENT and COUNT needs an authenticated connection, and
        // writes to groups need membership.
        limitation: {
          ...info.limitation,
          auth_required: true,
          restricted_writes: true,
          max_message_length: MAX_MESSAGE_BYTES,
          max_subscriptions: MAX_SUBSCRIPTIONS_PER_CONNECTION,
        },
      }
    }
    // `self` is the relay's own key (Buzz serves it per community). A tenant
    // advertises its own key; the shared document for unmapped hosts carries
    // only an operator-set RELAY_PUBKEY, so it cannot reveal a tenant's key.
    const key = this.operatorPubkey ?? (mapped ? this.nip29.relayPubkey : undefined)
    const { pubkey: _configured, ...rest } = this.relayInfo
    return key === undefined ? rest : { ...rest, pubkey: key, self: key }
  }

  /**
   * Generate unique connection ID
   */
  private generateConnectionId(): string {
    this.connectionCounter++
    return `conn_${Date.now()}_${this.connectionCounter}`
  }

  /**
   * Get connection ID from WebSocket tags
   */
  private getConnectionId(ws: WebSocket): string | undefined {
    const tags = this.state.getTags(ws)
    return tags[0] // Connection ID is stored as the first tag
  }

  /**
   * Get WebSocket by connection ID
   */
  private getWebSocketByConnectionId(connectionId: string): WebSocket | undefined {
    const sockets = this.state.getWebSockets(connectionId)
    return sockets[0]
  }

  /**
   * Register a connection with the ConnectionManager and send it a NIP-42
   * AUTH challenge. Called on accept, and again after a hibernation wake
   * dropped the in-memory connection state (the client must re-authenticate).
   */
  private async openConnection(connectionId: string, ws: WebSocket): Promise<void> {
    const message = await this.getRuntime().runPromise(
      Effect.gen(function* () {
        const connections = yield* ConnectionManager
        const auth = yield* AuthService
        yield* connections.connect({ id: connectionId })
        const challenge = yield* auth.createChallenge(connectionId)
        return auth.buildAuthMessage(challenge)
      })
    )
    ws.send(JSON.stringify(message))
  }

  /**
   * Handle incoming HTTP requests
   * - WebSocket upgrade for relay protocol
   * - GET / and GET /info for NIP-11 relay info
   * - POST /events, /query, /count (Buzz HTTP bridge)
   */
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url)

    // The RelayAuthority entrypoint's admission question. Only the Worker sends the
    // marker (it deletes it from every public request), and it never binds a tenant.
    if (
      request.method === "POST" &&
      (url.pathname === ADMISSION_PATH || url.pathname === REPO_ACCESS_PATH) &&
      request.headers.has(INTERNAL_HEADER)
    ) {
      // Admission reads relay_members, bans and group state: half-loaded while an import is open.
      if (this.importActive()) return this.importInProgressResponse()
      return this.handleAdmissionCall(request, url.pathname === REPO_ACCESS_PATH)
    }
    if (request.method === "POST" && url.pathname === MEDIA_AUTHORIZE_PATH && request.headers.has(INTERNAL_HEADER)) {
      return this.handleMediaAuthorize(request)
    }
    if (request.method === "POST" && GIT_CALL_PATHS.has(url.pathname) && request.headers.has(INTERNAL_HEADER)) {
      // A git call can sign a kind 30618 event, which would change the digest the import closes on.
      if (this.importActive()) return this.importInProgressResponse()
      return this.handleGitCall(request, url.pathname)
    }
    // The import door. The Worker's door checks the token and sets the marker, and
    // forwards the bearer so this object checks both again: a request carrying only
    // the marker (a mapped route, a bug upstream) is a 404 here.
    if (url.pathname.startsWith("/__import/")) {
      if (
        !importAuthorized(request, this.importToken, request.headers.get(INTERNAL_HEADER) ?? "") ||
        !this.bindTenantKey(tenantKeyFromUrl(request.url))
      ) {
        return new Response("not found", { status: 404 })
      }
      await this.ensureBackupAlarm()
      return this.importDoor.handle(request, url)
    }

    // NIP-11 is host-agnostic static data: it never binds a tenant, so probing
    // an unmapped host cannot create or reveal one.
    const mapped = !request.headers.has(UNMAPPED_HEADER)
    const staticInfo =
      request.method === "GET" &&
      !request.headers.get("upgrade") &&
      (url.pathname === "/info" ||
        (url.pathname === "/" && (request.headers.get("accept") ?? "").includes("application/nostr+json")))
    // While the import is open the stored events are a half-loaded copy: group
    // state is not rebuilt until the door's close, so nothing but static NIP-11
    // and CORS preflights is served (reads, subscriptions and writes alike).
    if (!staticInfo && request.method !== "OPTIONS" && this.importActive()) {
      return this.importInProgressResponse()
    }
    if (!staticInfo && request.method !== "OPTIONS" && !this.bindTenant(request)) {
      return new Response("not found", { status: 404 })
    }
    if (!staticInfo && request.method !== "OPTIONS") await this.ensureBackupAlarm()

    // CORS preflight
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: this.corsHeaders(),
      })
    }

    // NIP-11: relay info document
    if (request.method === "GET" && url.pathname === "/info") {
      return new Response(JSON.stringify(this.getRelayInfo(mapped)), {
        headers: { "Content-Type": "application/json", ...this.corsHeaders() },
      })
    }
    if (
      request.method === "GET" &&
      url.pathname === "/" &&
      !request.headers.get("upgrade")
    ) {
      const accept = request.headers.get("accept") ?? ""
      const relayInfo = this.getRelayInfo(mapped)
      if (accept.includes("application/nostr+json")) {
        return new Response(JSON.stringify(relayInfo), {
          headers: {
            "Content-Type": "application/nostr+json",
            ...this.corsHeaders(),
          },
        })
      }
      // Return simple text for browsers
      return new Response(`${relayInfo.name ?? "nostr-effect relay"}\n\nConnect via WebSocket for Nostr relay`, {
        headers: { "Content-Type": "text/plain" },
      })
    }

    // Buzz-compatible Blossom media, stored in R2. The Worker serves it and asks
    // MEDIA_AUTHORIZE_PATH; this object serves it only under the rollback switch.
    if (isMediaRoute(request.method, url.pathname)) {
      if (!this.mediaViaObject) return new Response("not found", { status: 404 })
      return handleMediaRequest(request, url, this.media, {
        maxBytes: this.mediaMaxBytes,
        extraHeaders: this.corsHeaders(),
        limiter: this.uploadLimiter,
        isMember: (pubkey: string, attestation?: AttestationInput) => this.admission(pubkey, attestation).ok,
      })
    }

    // NIP-05: resolve `?name=` from the newest stored kind:0 of each author
    if (request.method === "GET" && url.pathname === "/.well-known/nostr.json") {
      return this.handleNip05(url)
    }

    // Buzz invites (mint, claim) and the dev-only member seed
    const invite = await handleInviteRoutes(this.invites, request, url)
    if (invite !== undefined) return invite

    // HTTP bridge
    if (
      request.method === "POST" &&
      (url.pathname === "/events" || url.pathname === "/query" || url.pathname === "/count")
    ) {
      return this.handleBridge(request, url)
    }

    // WebSocket upgrade
    if (request.headers.get("upgrade") === "websocket") {
      const pair = new WebSocketPair()
      const client = pair[0]
      const server = pair[1]

      const connectionId = this.generateConnectionId()

      // Accept the WebSocket with hibernation support
      // Use connection ID as a tag to retrieve it later
      this.state.acceptWebSocket(server, [connectionId])
      await this.openConnection(connectionId, server)

      return new Response(null, {
        status: 101,
        webSocket: client,
      })
    }

    return new Response("Expected WebSocket or application/nostr+json request", {
      status: 400,
    })
  }

  // ===========================================================================
  // HTTP bridge
  // ===========================================================================

  private jsonResponse(body: unknown, status = 200): Response {
    return new Response(JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json", ...this.corsHeaders() },
    })
  }

  /**
   * Authenticate an HTTP bridge request: NIP-98 `Authorization: Nostr <b64>`,
   * or the unsigned `X-Pubkey` header when DEV_PUBKEY_HEADER is on.
   * Returns the proven (NIP-98) or claimed (dev header) pubkey.
   */
  private async authenticateHttp(
    request: Request,
    url: URL,
    bodyText: string
  ): Promise<{ pubkey: string; attestation: AttestationInput | undefined }> {
    const authorization = request.headers.get("authorization")
    if (authorization?.startsWith("Nostr ")) {
      try {
        const event = await unpackEventFromToken(authorization)
        const hasPayloadTag = event.tags.some((t) => t[0] === "payload")
        await validateEventFull(
          event,
          `${url.origin}${url.pathname}`,
          request.method,
          hasPayloadTag ? bodyText : undefined
        )
        this.rejectReplayedToken(event.id)
        // NIP-OA as Buzz takes it: one X-Auth-Tag header (a JSON array), else the
        // NIP-98 event's own single auth tag; judged at the event's created_at.
        const tag = parseAuthTagJson(request.headers.get("x-auth-tag")) ?? singleAuthTag(event.tags)
        return { pubkey: event.pubkey, attestation: { tag, createdAt: event.created_at } }
      } catch (error) {
        throw new HttpError(401, `NIP-98: ${(error as Error).message}`)
      }
    }
    const claimed = request.headers.get("x-pubkey")
    if (this.devPubkeyHeader && claimed) {
      if (!/^[0-9a-f]{64}$/.test(claimed)) throw new HttpError(401, "invalid X-Pubkey hex")
      return { pubkey: claimed, attestation: undefined }
    }
    throw new HttpError(401, "missing Nostr auth")
  }

  /**
   * NIP-98 tokens are single use within this tenant: a token's event id is
   * remembered for twice the validity window, and a second use is a replay.
   * The set lives in this tenant's own store, so hosts never share slots.
   */
  private rejectReplayedToken(eventId: string): void {
    const now = Math.floor(Date.now() / 1000)
    this.sql.exec("DELETE FROM nip98_seen WHERE seen_at < ?", now - 2 * NIP98_WINDOW_SECONDS)
    const seen = this.sql.exec("SELECT 1 FROM nip98_seen WHERE id = ?", eventId).toArray()
    if (seen.length > 0) throw new Error("replay: NIP-98 token already used")
    this.sql.exec("INSERT INTO nip98_seen (id, seen_at) VALUES (?, ?)", eventId, now)
  }

  /**
   * GET /.well-known/nostr.json?name=: names resolve from each author's newest
   * kind:0 `nip05` handle, and only when the handle's domain is this host. A
   * newer kind:0 with another (or no) handle therefore clears the mapping.
   */
  private handleNip05(url: URL): Response {
    const name = (url.searchParams.get("name") ?? "").toLowerCase()
    const names: Record<string, string> = {}
    const relays: Record<string, string[]> = {}
    if (isValidNip05Name(name)) {
      const host = url.hostname.toLowerCase()
      // Prefilter on the full handle so profiles claiming the same name on
      // other domains cannot crowd the real one out of the LIMIT.
      const rows = this.sql
        .exec(
          `SELECT pubkey, content FROM events e
           WHERE kind = 0 AND instr(lower(content), ?) > 0
             AND created_at = (SELECT MAX(created_at) FROM events WHERE kind = 0 AND pubkey = e.pubkey)
           ORDER BY created_at ASC, pubkey ASC
           LIMIT 50`,
          `${name}@${host}`
        )
        .toArray() as Array<{ pubkey: string; content: string }>
      const claimant = rows.find((row) => claimsNip05(row.content, name, host))
      if (claimant !== undefined) {
        names[name] = claimant.pubkey
        // Advertise this host's own relay URL, never another tenant's.
        relays[claimant.pubkey] = [`${url.protocol === "https:" ? "wss" : "ws"}://${url.host}`]
      }
    }
    return this.jsonResponse({ names, relays })
  }

  /**
   * POST MEDIA_AUTHORIZE_PATH: the Worker's one question per media request,
   * `{verb: "get"|"upload", pubkey?, authTag?, authCreatedAt?}`, answered in the
   * order the public media route checks (see media/hooks.ts for the wire shapes):
   * the gate (import in progress → 503, tenant not bindable → 404, both marked
   * `X-Media-Gate: refused` and sent to the client as they are), the backup
   * alarm, then for a pubkey admission (403 "relay membership required", the
   * refusal media gives a non-member and a banned key alike) and, for an
   * upload, one slot of the per-key rate limit.
   */
  private async handleMediaAuthorize(request: Request): Promise<Response> {
    const refused = (response: Response): Response => {
      response.headers.set(MEDIA_GATE_HEADER, "refused")
      return response
    }
    if (this.importActive()) return refused(this.importInProgressResponse())
    // The internal request is addressed to https://<tenant>: bind the key only, so
    // no made-up authority joins the NIP-42 relay URLs.
    if (!this.bindTenantKey(tenantKeyFromUrl(request.url))) {
      return refused(new Response("not found", { status: 404 }))
    }
    await this.ensureBackupAlarm()
    let body: { verb?: unknown; pubkey?: unknown; authTag?: unknown; authCreatedAt?: unknown; tokenId?: unknown }
    try {
      body = (await request.json()) as typeof body
    } catch {
      return this.jsonResponse({ error: "invalid JSON" }, 400)
    }
    const { verb, pubkey, authTag, authCreatedAt, tokenId } = body
    if (verb !== "get" && verb !== "upload" && verb !== "delete") {
      return this.jsonResponse({ error: "verb must be get, upload or delete" }, 400)
    }
    if (pubkey === undefined) return this.jsonResponse({ ok: true, role: "open" })
    if (typeof pubkey !== "string" || !/^[0-9a-f]{64}$/.test(pubkey)) {
      return this.jsonResponse({ error: "pubkey must be 64 lowercase hex" }, 400)
    }
    if (verb === "delete" && (typeof tokenId !== "string" || !/^[0-9a-f]{64}$/.test(tokenId))) {
      return this.jsonResponse({ error: "tokenId must be 64 lowercase hex" }, 400)
    }
    if (verb === "delete" && typeof authCreatedAt !== "number") {
      return this.jsonResponse({ error: "authCreatedAt is required" }, 400)
    }
    const tag = typeof authTag === "string" ? authTag : null
    const createdAt = typeof authCreatedAt === "number" ? authCreatedAt : undefined
    const admitted = this.admission(pubkey, { tag, createdAt })
    if (!admitted.ok) {
      return this.jsonResponse({ ok: false, kind: "denied", status: 403, message: "relay membership required" })
    }
    if (verb === "delete") {
      // BUD-12 delete tokens are one-time. Only an admitted signer's token is
      // consumed, so a refused delete can be retried once the signer is let in.
      if (!this.consumeDeleteToken(tokenId as string, createdAt as number)) {
        return this.jsonResponse({ ok: false, kind: "denied", status: 401, message: "delete token already used" })
      }
      // Takedown depends on the role even on an open relay (owner, stored admins).
      const role = this.mediaRoleOf(pubkey) ?? (this.membership.enforced ? "member" : "open")
      return this.jsonResponse({ ok: true, role })
    }
    if (verb === "upload") {
      try {
        this.uploadLimiter.take(pubkey, Math.floor(Date.now() / 1000))
      } catch (error) {
        if (!(error instanceof RateLimitedError)) throw error
        return this.jsonResponse({ ok: false, kind: "rate", message: error.message, retryAfterSecs: error.retryAfterSecs })
      }
    }
    const role = this.membership.enforced ? (this.mediaRoleOf(pubkey) ?? "member") : "open"
    return this.jsonResponse({ ok: true, role })
  }

  /**
   * The role media answers. `owner` makes a purge global (every tenant's
   * markers), and `RELAY_OWNER_PUBKEY` is the only deployment-wide key, so only
   * it is `owner` here; a stored `owner` row (an invite, the dev seed) counts as
   * an admin of this tenant.
   */
  private mediaRoleOf(pubkey: string): MemberRole | undefined {
    const role = this.membership.roleOf(pubkey)
    return role === "owner" && pubkey !== this.membership.ownerPubkey ? "admin" : role
  }

  /**
   * Record a BUD-12 delete token's id; false if it was already used. A token
   * is accepted only until `created_at + 3600` (PROOF_WINDOW_SECS), so its id is
   * kept until then plus DELETE_TOKEN_MARGIN_SECS, whatever its `expiration`:
   * the Worker checks the window against its own clock, which may read earlier
   * than this object's. Expired ids are pruned on each call.
   */
  consumeDeleteToken(id: string, createdAt: number, nowSec = Math.floor(Date.now() / 1000)): boolean {
    this.sql.exec("DELETE FROM media_delete_tokens WHERE keep_until < ?", nowSec)
    if (this.sql.exec("SELECT 1 FROM media_delete_tokens WHERE id = ?", id).toArray().length > 0) return false
    const keepUntil = Math.min(createdAt, nowSec + FUTURE_SKEW_SECS) + PROOF_WINDOW_SECS + DELETE_TOKEN_MARGIN_SECS
    this.sql.exec("INSERT INTO media_delete_tokens (id, keep_until) VALUES (?, ?)", id, keepUntil)
    return true
  }

  /** POST /__internal/admission: `{pubkey, authTag?, authCreatedAt?}` answers an {@link Admission}. */
  private async handleAdmissionCall(request: Request, repoAccess: boolean): Promise<Response> {
    let body: { pubkey?: unknown; authTag?: unknown; authCreatedAt?: unknown; owner?: unknown; repo?: unknown }
    try {
      body = (await request.json()) as typeof body
    } catch {
      return this.jsonResponse({ error: "invalid JSON" }, 400)
    }
    const { pubkey, authTag, authCreatedAt } = body
    if (typeof pubkey !== "string" || !/^[0-9a-f]{64}$/.test(pubkey)) {
      return this.jsonResponse({ error: "pubkey must be 64 lowercase hex" }, 400)
    }
    const tag =
      Array.isArray(authTag) && authTag.every((v) => typeof v === "string")
        ? (authTag as string[])
        : typeof authTag === "string"
          ? authTag
          : undefined
    const createdAt = typeof authCreatedAt === "number" ? authCreatedAt : undefined
    if (!repoAccess) return this.jsonResponse(this.admission(pubkey, { tag, createdAt }))
    const { owner, repo } = body
    if (typeof owner !== "string" || typeof repo !== "string" || repo === "") {
      return this.jsonResponse({ error: "owner and repo are required" }, 400)
    }
    return this.jsonResponse(this.repoAccess(owner, repo, pubkey, { tag, createdAt }))
  }

  /**
   * Git read gate for `(owner, repo)` as `pubkey`: the relay-membership and ban
   * gates first ({@link admission}), then Buzz's `authorize_git_read` against the
   * live kind:30617. `null` for every denial; no owner bypass.
   */
  repoAccess(owner: string, repo: string, pubkey: string, attestation?: AttestationInput): RepoAccess | null {
    if (!this.admission(pubkey, attestation).ok) return null
    const access = authorizeGitRead(this.nip29.gitFacts, owner, repo, pubkey)
    if (access === null) return null
    const row = this.gitRepos.get(owner.toLowerCase(), repo)
    return row !== undefined && row.channel === access.channelId ? access : null
  }

  /**
   * The channel the live 30617 for `(owner, repo)` names, or undefined when it
   * is missing, deleted, unbound or broken.
   */
  private liveChannel(owner: string, repo: string): string | undefined {
    const tags = this.nip29.gitFacts.announcementTags(owner, repo)
    if (tags === undefined) return undefined
    const binding = resolveRepoBinding(tags)
    return binding.type === "bound" ? binding.channelId : undefined
  }

  /** POST /__internal/git/*: the git gateway's calls other than the read gate. */
  private async handleGitCall(request: Request, path: string): Promise<Response> {
    let body: Record<string, unknown>
    try {
      body = (await request.json()) as Record<string, unknown>
    } catch {
      return this.jsonResponse({ error: "invalid JSON" }, 400)
    }
    if (typeof body !== "object" || body === null) return this.jsonResponse({ error: "invalid JSON" }, 400)
    try {
      if (path === LIST_BOUND_REPOS_PATH) {
        const repos = this.gitRepos.list().map((row) => ({
          owner: row.owner,
          repo: row.repo,
          live: this.liveChannel(row.owner, row.repo) === row.channel,
          lastPublished: this.gitRepos.lastPublished(row.owner, row.repo),
          lastLogged: this.gitRepos.lastLogged(row.owner, row.repo),
        }))
        return this.jsonResponse({ repos })
      }
      if (path === BACKFILL_BINDINGS_PATH) return this.jsonResponse(this.backfillBindings())
      const owner = body["owner"]
      const repo = body["repo"]
      if (typeof owner !== "string" || !/^[0-9a-f]{64}$/.test(owner) || typeof repo !== "string" || repo === "") {
        return this.jsonResponse({ error: "owner (lowercase hex) and repo are required" }, 400)
      }
      if (path === REPO_CREATED_PATH) {
        const channel = this.liveChannel(owner, repo)
        if (channel === undefined) return this.jsonResponse({ error: "no live bound announcement" }, 409)
        const refusal = this.bindingRefusal(owner, repo, channel)
        if (refusal?.code === "not_authorized") return this.jsonResponse({ error: refusal.code, message: refusal.message }, 403)
        if (refusal?.code === "invalid_name") return this.jsonResponse({ error: refusal.code, message: refusal.message }, 400)
        if (refusal !== undefined) return this.jsonResponse({ error: refusal.code, message: refusal.message }, 409)
        return this.jsonResponse({ ok: true, result: this.gitRepos.create(owner, repo, channel) })
      }
      if (path === PUBLISH_REF_STATE_PATH) {
        const refs = parseRefsArg(body["refs"])
        const head = parseHeadArg(body["head"])
        const actor = body["actor"]
        if (actor !== undefined && !isActor(actor)) return this.jsonResponse({ error: "actor must be 64 lowercase hex" }, 400)
        const row = this.gitRepos.get(owner, repo)
        if (row === undefined) return this.jsonResponse({ error: "repo is not bound" }, 409)
        if (this.liveChannel(owner, repo) !== row.channel) return this.jsonResponse({ id: null })
        const published = publishableRefs(refs)
        const tags: string[][] = [["d", repo], ...Object.entries(published).map(([name, oid]) => [name, oid])]
        if (head !== undefined) tags.push(["HEAD", `ref: ${head}`])
        if (typeof actor === "string") tags.push(["p", actor])
        tags.push(["h", row.channel])
        const event = this.nip29.publishRelaySigned(KIND_REPO_STATE, repo, tags)
        this.gitRepos.recordPublished(owner, repo, event.id, published)
        await this.deliverNotifications()
        return this.jsonResponse({ id: event.id })
      }
      if (path === APPEND_REF_LOG_PATH) {
        const actor = body["actor"]
        if (!isActor(actor)) return this.jsonResponse({ error: "actor must be 64 lowercase hex" }, 400)
        const updates = parseUpdatesArg(body["updates"])
        if (this.gitRepos.get(owner, repo) === undefined) return this.jsonResponse({ error: "repo is not bound" }, 409)
        for (const alert of this.gitRepos.appendLog(owner, repo, actor, updates)) {
          console.error(`git: ref log alert ${alert.kind} ${alert.owner}/${alert.repo} ${alert.ref}: ${alert.detail}`)
        }
        return this.jsonResponse({ ok: true })
      }
      return this.jsonResponse({ error: "not found" }, 404)
    } catch (error) {
      if (error instanceof GitConflictError) return this.jsonResponse({ error: error.code, message: error.message }, 409)
      if (error instanceof GitArgError) return this.jsonResponse({ error: error.message }, 400)
      throw error
    }
  }

  private membershipRequired(): Response {
    return this.jsonResponse(
      {
        error: "relay_membership_required",
        message: MEMBERSHIP_REQUIRED_MESSAGE,
      },
      403
    )
  }

  private async handleBridge(request: Request, url: URL): Promise<Response> {
    try {
      const bodyText = await request.text()
      if (bodyText.length > MAX_HTTP_BODY_BYTES) throw new HttpError(413, "body too large")
      const { pubkey, attestation } = await this.authenticateHttp(request, url, bodyText)
      const admitted = this.admission(pubkey, attestation)
      if (!admitted.ok) {
        return admitted.reason === "banned"
          ? this.jsonResponse({ error: admitted.message }, 403)
          : this.membershipRequired()
      }
      let body: unknown
      try {
        body = JSON.parse(bodyText)
      } catch (error) {
        throw new HttpError(400, `invalid JSON: ${(error as Error).message}`)
      }

      switch (url.pathname) {
        case "/events":
          return await this.bridgeEvent(pubkey, body)
        case "/query":
          return await this.bridgeQuery(pubkey, body)
        default:
          return await this.bridgeCount(pubkey, body)
      }
    } catch (error) {
      if (error instanceof HttpError) {
        return this.jsonResponse({ error: error.message }, error.status)
      }
      return this.jsonResponse({ error: `internal error: ${(error as Error).message}` }, 500)
    }
  }

  /**
   * Run `fn` on a short-lived connection already authenticated as `pubkey`,
   * so the HTTP routes share the WebSocket pipeline and its policies.
   */
  private async withHttpConnection(
    pubkey: string,
    fn: (connectionId: string, handler: MessageHandler) => Effect.Effect<HandleResult, unknown>
  ): Promise<HandleResult> {
    const connectionId = `http_${this.generateConnectionId()}`
    return this.getRuntime().runPromise(
      Effect.gen(function* () {
        const connections = yield* ConnectionManager
        const subscriptions = yield* SubscriptionManager
        const handler = yield* MessageHandler
        yield* connections.connect({ id: connectionId })
        yield* connections.setAuthPubkey(connectionId, pubkey as never)
        return yield* fn(connectionId, handler).pipe(
          Effect.ensuring(
            Effect.all([connections.disconnect(connectionId), subscriptions.removeConnection(connectionId)])
          )
        )
      }) as Effect.Effect<HandleResult, never, MessageHandler | SubscriptionManager | ConnectionManager>
    )
  }

  /** POST /events: body is one signed event. Responds `{event_id, accepted, message}`. */
  private async bridgeEvent(pubkey: string, body: unknown): Promise<Response> {
    if (typeof body !== "object" || body === null || Array.isArray(body)) {
      throw new HttpError(400, "body must be a signed event object")
    }
    const refusal = this.membershipRefusal(body) ?? this.banRefusal(body) ?? this.announcementRefusal(body)
    if (refusal !== undefined) {
      const id = (body as { id?: unknown }).id
      return this.jsonResponse(
        { event_id: typeof id === "string" ? id : "", accepted: false, message: refusal, error: refusal },
        400
      )
    }
    const raw = JSON.stringify(["EVENT", body])
    const touched = this.threadsTouchedBy(body)
    const dmExisted = bridgeDmExisted(body, this.nip29)
    const result = await this.withHttpConnection(pubkey, (id, handler) => handler.handleRaw(id, raw))
    const ok = result.responses.find((r) => r[0] === "OK") as
      | readonly ["OK", string, boolean, string]
      | undefined
    if (!ok) throw new HttpError(400, "event was not processed")
    if (ok[2] && !ok[3].startsWith("duplicate:")) {
      this.applyMembershipEvent(body)
      this.applyBanEvent(body)
      this.bindAnnouncement(body)
      this.nip29.emitThreadSummaries(touched)
      this.nip29.runWorkflows(body as NostrEvent)
    }
    await this.broadcastEvents(result.broadcasts)
    await this.deliverNotifications()
    // Buzz answers 400 for refusals (a duplicate stays 200, accepted false).
    const answer = bridgeAnswer((body as { kind?: number }).kind ?? -1, ok[2], bridgeOkMessage(body, ok[2], ok[3], dmExisted))
    return this.jsonResponse(
      // A 400 carries `error` like every other HTTP error from this relay.
      {
        event_id: ok[1],
        accepted: ok[2],
        message: answer.message,
        ...(answer.status === 400 ? { error: answer.message } : {}),
      },
      answer.status
    )
  }

  private parseFilters(body: unknown): unknown[] {
    const filters = Array.isArray(body) ? body : [body]
    if (filters.length === 0 || filters.some((f) => typeof f !== "object" || f === null)) {
      throw new HttpError(400, "body must be a filter object or an array of filters")
    }
    return filters
  }

  /** POST /query: one filter or an array of filters. Responds with an event array. */
  private async bridgeQuery(pubkey: string, body: unknown): Promise<Response> {
    const filters = this.parseFilters(body)
    const denied = pGatedFilterDenied(filters, pubkey)
    if (denied !== undefined) throw new HttpError(403, denied)
    const subId = `http-query-${crypto.randomUUID()}`
    const raw = JSON.stringify(["REQ", subId, ...filters])
    const result = await this.withHttpConnection(pubkey, (id, handler) =>
      Effect.gen(function* () {
        const out = yield* handler.handleRaw(id, raw)
        yield* handler.handleRaw(id, JSON.stringify(["CLOSE", subId]))
        return out
      })
    )
    const notice = result.responses.find((r) => r[0] === "CLOSED" || r[0] === "NOTICE")
    if (notice && !result.responses.some((r) => r[0] === "EOSE")) {
      throw new HttpError(403, String(notice[notice.length - 1]))
    }
    const events = this.readableBy(this.withSharedOverlay(raw, this.withSummaryOverlay(raw, result.responses), pubkey), pubkey)
      .filter((r) => r[0] === "EVENT")
      .slice(0, MAX_QUERY_EVENTS)
      .map((r) => r[2])
    return this.jsonResponse(events)
  }

  /** POST /count: one filter or an array of filters. Responds `{count}`. */
  private async bridgeCount(pubkey: string, body: unknown): Promise<Response> {
    const filters = this.parseFilters(body)
    const denied = pGatedFilterDenied(filters, pubkey)
    if (denied !== undefined) throw new HttpError(403, denied)
    const self = this
    const subId = `http-count-${crypto.randomUUID()}`
    const raw = JSON.stringify(["COUNT", subId, ...filters])
    const result = await this.withHttpConnection(pubkey, (id, handler) =>
      Effect.gen(function* () {
        const out = yield* handler.handleRaw(id, raw)
        const responses = yield* self.readableCountResponses(id, handler, raw, out.responses, pubkey)
        return { ...out, responses }
      })
    )
    const counted = result.responses.find((r) => r[0] === "COUNT") as
      | readonly ["COUNT", string, { count: number }]
      | undefined
    if (!counted) throw new HttpError(403, "count not permitted")
    return this.jsonResponse({ count: counted[2].count })
  }

  // ===========================================================================
  // WebSocket handlers (Hibernation API)
  // ===========================================================================

  /**
   * WebSocket message handler (Hibernation API)
   */
  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    const connectionId = this.getConnectionId(ws)
    if (!connectionId) {
      ws.close(1011, "Unknown connection")
      return
    }

    if (this.importActive()) {
      ws.close(1013, "import in progress")
      this.forgetConnection(connectionId)
      return
    }

    const raw = typeof message === "string" ? message : new TextDecoder().decode(message)
    if (raw.length > MAX_MESSAGE_BYTES) {
      ws.send(JSON.stringify(["NOTICE", `invalid: message exceeds ${MAX_MESSAGE_BYTES} bytes`]))
      return
    }

    try {
      const runtime = this.getRuntime()

      // A hibernation wake loses the in-memory connection state: register the
      // connection again and challenge it before handling the message.
      const known = await runtime.runPromise(
        Effect.gen(function* () {
          const connections = yield* ConnectionManager
          return (yield* connections.get(connectionId)) !== undefined
        })
      )
      if (!known) await this.openConnection(connectionId, ws)

      const denied = await this.rejectUnauthenticated(connectionId, raw)
      if (denied) {
        ws.send(JSON.stringify(denied))
        return
      }

      const memberDenied = this.membershipDenied(raw, connectionId)
      if (memberDenied !== undefined) {
        ws.send(JSON.stringify(memberDenied))
        return
      }

      const refusal = await this.preflightReq(connectionId, raw)
      if (refusal !== undefined) {
        ws.send(JSON.stringify(refusal))
        return
      }

      const touched = this.threadsTouchedByFrame(raw)
      const countViewer = this.authenticatedPubkey(connectionId)
      const self = this
      const result = await runtime.runPromise(
        Effect.gen(function* () {
          const handler = yield* MessageHandler
          const out = yield* handler.handleRaw(connectionId, raw)
          const responses = yield* self.readableCountResponses(connectionId, handler, raw, out.responses, countViewer)
          return { ...out, responses }
        }).pipe(
          Effect.catch((error) =>
            Effect.succeed({
              responses: [["NOTICE", `error: ${error.message}`] as RelayMessage],
              broadcasts: [] as readonly BroadcastMessage[],
            })
          )
        )
      )

      await this.persistConnectionState(connectionId, raw, result.responses)
      this.recordOwnerAttestation(raw, result.responses)

      // Send responses to this connection
      const viewer = this.authenticatedPubkey(connectionId)
      for (const response of this.readableBy(this.withSharedOverlay(raw, this.withSummaryOverlay(raw, result.responses), viewer), viewer)) {
        ws.send(JSON.stringify(response))
      }

      // Broadcast to matching subscriptions
      await this.broadcastEvents(result.broadcasts)
      // A duplicate is OK=true too; re-running side effects on it would let a
      // replayed event make the relay post again.
      if (result.responses.some((r) => r[0] === "OK" && r[2] === true && !String(r[3]).startsWith("duplicate:"))) {
        this.nip29.emitThreadSummaries(touched)
        const event = this.acceptedEvent(raw)
        if (event !== undefined) {
          this.applyMembershipEvent(event)
          this.applyBanEvent(event)
          this.bindAnnouncement(event)
          this.nip29.runWorkflows(event)
        }
      }
      await this.deliverNotifications()
    } catch (error) {
      ws.send(JSON.stringify(["NOTICE", `internal error: ${(error as Error).message}`]))
    }
  }

  /**
   * Membership and ban gate on a WebSocket frame, before the handler sees it.
   * A NIP-42 AUTH from a non-member or a banned key, a refused 9030/9031 or
   * 9040/9041, and any EVENT, REQ or COUNT from a connection whose key has been
   * banned since it authenticated all answer without reaching the handler.
   */
  private membershipDenied(raw: string, connectionId: string): RelayMessage | undefined {
    let frame: unknown
    try {
      frame = JSON.parse(raw)
    } catch {
      return undefined
    }
    if (!Array.isArray(frame)) return undefined
    const event = frame[1] as
      | { id?: unknown; pubkey?: unknown; created_at?: unknown; tags?: unknown }
      | null
      | undefined
    const id = typeof event?.id === "string" ? event.id : ""
    if (frame[0] === "AUTH") {
      if (typeof event?.pubkey !== "string") return undefined
      const tags = Array.isArray(event.tags) ? (event.tags as readonly (readonly string[])[]) : []
      const createdAt = typeof event.created_at === "number" ? event.created_at : undefined
      const admitted = this.admission(event.pubkey, { tag: singleAuthTag(tags), createdAt })
      if (admitted.ok) return undefined
      const reason = admitted.reason === "banned" ? BAN_MESSAGE : "restricted: not a relay member"
      return ["OK", id, false, reason] as unknown as RelayMessage
    }
    if (frame[0] === "EVENT" || frame[0] === "REQ" || frame[0] === "COUNT") {
      const viewer = this.authenticatedPubkey(connectionId)
      if (viewer !== undefined && this.bannedPrincipal(viewer, undefined)) {
        if (frame[0] === "EVENT") return ["OK", id, false, BAN_MESSAGE] as unknown as RelayMessage
        return ["CLOSED", typeof frame[1] === "string" ? frame[1] : "", BAN_MESSAGE] as unknown as RelayMessage
      }
    }
    if (frame[0] === "EVENT") {
      const reason = this.membershipRefusal(event) ?? this.banRefusal(event) ?? this.announcementRefusal(event)
      if (reason !== undefined) return ["OK", id, false, reason] as unknown as RelayMessage
    }
    return undefined
  }

  /**
   * NIP-42: REQ, EVENT and COUNT need an authenticated connection. Returns the
   * rejection frame to send, or undefined when the message may proceed.
   * Malformed frames fall through so the handler reports the parse error.
   */
  private async rejectUnauthenticated(
    connectionId: string,
    raw: string
  ): Promise<RelayMessage | undefined> {
    let frame: unknown
    try {
      frame = JSON.parse(raw)
    } catch {
      return undefined
    }
    if (!Array.isArray(frame) || typeof frame[0] !== "string" || !AUTH_GATED_MESSAGES.has(frame[0])) {
      return undefined
    }
    const authenticated = await this.getRuntime().runPromise(
      Effect.gen(function* () {
        const auth = yield* AuthService
        return yield* auth.isAuthenticated(connectionId)
      })
    )
    if (authenticated) return undefined

    const reason = "auth-required: authenticate with NIP-42 before sending REQ, EVENT or COUNT"
    if (frame[0] === "EVENT") {
      const id = (frame[1] as { id?: unknown } | undefined)?.id
      return ["OK", typeof id === "string" ? id : "", false, reason] as unknown as RelayMessage
    }
    const subscriptionId = typeof frame[1] === "string" ? frame[1] : ""
    return ["CLOSED", subscriptionId, reason] as unknown as RelayMessage
  }

  /**
   * WebSocket close handler (Hibernation API)
   */
  async webSocketClose(
    ws: WebSocket,
    _code: number,
    _reason: string,
    _wasClean: boolean
  ): Promise<void> {
    const connectionId = this.getConnectionId(ws)
    if (!connectionId) return

    // Clean up subscriptions and connection state
    this.forgetConnection(connectionId)
    try {
      const runtime = this.getRuntime()
      await runtime.runPromise(
        Effect.gen(function* () {
          const subManager = yield* SubscriptionManager
          const connections = yield* ConnectionManager
          yield* subManager.removeConnection(connectionId)
          yield* connections.disconnect(connectionId)
        })
      )
    } catch {
      // Ignore cleanup errors
    }
  }

  /**
   * WebSocket error handler (Hibernation API)
   */
  async webSocketError(_ws: WebSocket, error: unknown): Promise<void> {
    console.error("WebSocket error:", error)
  }

  /**
   * Refuse a REQ or COUNT before it reaches the handler: p-gated kinds need `#p` equal
   * to the authenticated pubkey, and a connection holds a bounded number of
   * subscriptions. Returns the CLOSED message to send, or undefined to proceed.
   */
  private async preflightReq(connectionId: string, raw: string): Promise<RelayMessage | undefined> {
    let parsed: unknown
    try {
      parsed = JSON.parse(raw)
    } catch {
      return undefined
    }
    if (!Array.isArray(parsed) || (parsed[0] !== "REQ" && parsed[0] !== "COUNT") || typeof parsed[1] !== "string") {
      return undefined
    }
    const isCount = parsed[0] === "COUNT"
    const subId = parsed[1]
    const filters = parsed.slice(2)
    const { authPubkey, existing } = await this.getRuntime().runPromise(
      Effect.gen(function* () {
        const connections = yield* ConnectionManager
        const subscriptions = yield* SubscriptionManager
        const ctx = yield* connections.get(connectionId)
        const subs = yield* subscriptions.getSubscriptions(connectionId)
        return {
          authPubkey: ctx?.authPubkey as string | undefined,
          existing: subs.filter((s) => s.subscriptionId !== subId).length,
        }
      })
    )
    const denied = pGatedFilterDenied(filters, authPubkey)
    if (denied !== undefined) return ["CLOSED", subId, denied] as unknown as RelayMessage
    // A COUNT opens no subscription, so only the p-gate applies to it.
    if (!isCount && existing >= MAX_SUBSCRIPTIONS_PER_CONNECTION) {
      return [
        "CLOSED",
        subId,
        `error: too many subscriptions (max ${MAX_SUBSCRIPTIONS_PER_CONNECTION})`,
      ] as unknown as RelayMessage
    }
    return undefined
  }

  /** The pubkey a WebSocket connection authenticated as (persisted, so it survives hibernation). */
  private authenticatedPubkey(connectionId: string): string | undefined {
    const rows = this.sql
      .exec<{ pubkey: string }>("SELECT pubkey FROM ws_auth WHERE conn_id = ?", connectionId)
      .toArray()
    return rows[0]?.pubkey
  }

  /**
   * COUNT must not reveal events the viewer cannot read. The core counts every
   * stored match, so a COUNT frame is recounted from the readable events of the
   * same filters (same store caps as the core count) through a throwaway REQ.
   */
  private readableCountResponses(
    connectionId: string,
    handler: MessageHandler,
    raw: string,
    responses: readonly RelayMessage[],
    viewer: string | undefined
  ): Effect.Effect<readonly RelayMessage[], never> {
    const countIndex = responses.findIndex((r) => r[0] === "COUNT")
    if (countIndex < 0) return Effect.succeed(responses)
    let parsed: unknown
    try {
      parsed = JSON.parse(raw)
    } catch {
      return Effect.succeed(responses)
    }
    if (!Array.isArray(parsed) || parsed[0] !== "COUNT") return Effect.succeed(responses)
    const [, subId, ...filters] = parsed as [string, string, ...unknown[]]
    const probe = `count-${crypto.randomUUID()}`
    const canRead = (e: NostrEvent) => this.nip29.canRead(e, viewer)
    return Effect.gen(function* () {
      const out = yield* handler.handleRaw(connectionId, JSON.stringify(["REQ", probe, ...filters]))
      yield* handler.handleRaw(connectionId, JSON.stringify(["CLOSE", probe]))
      const count = out.responses.filter(
        (r) => r[0] === "EVENT" && canRead(r[2] as unknown as NostrEvent)
      ).length
      const next = [...responses]
      next[countIndex] = ["COUNT", subId, { count, approximate: false }] as unknown as RelayMessage
      return next as readonly RelayMessage[]
    }).pipe(
      // Fail closed: never fall back to the unfiltered core count.
      Effect.catch((error) => {
        console.error("count recount failed", String(error))
        const next = [...responses]
        next[countIndex] = ["COUNT", subId, { count: 0, approximate: false }] as unknown as RelayMessage
        return Effect.succeed(next as readonly RelayMessage[])
      })
    )
  }

  /** Drop EVENT frames the viewer may not read: private channels are members-only. */
  private readableBy(
    responses: readonly RelayMessage[],
    viewer: string | undefined
  ): readonly RelayMessage[] {
    return responses.filter(
      (r) => r[0] !== "EVENT" || this.nip29.canRead(r[2] as unknown as NostrEvent, viewer)
    )
  }

  /**
   * Add computed kind:39005 summaries to a REQ's responses, ahead of EOSE.
   * Other frames and filters that cannot match 39005 pass through unchanged.
   */
  private withSummaryOverlay(raw: string, responses: readonly RelayMessage[]): readonly RelayMessage[] {
    let frame: unknown
    try {
      frame = JSON.parse(raw)
    } catch {
      return responses
    }
    if (!Array.isArray(frame) || frame[0] !== "REQ" || typeof frame[1] !== "string") return responses
    const subId = frame[1]
    const eose = responses.findIndex((r) => r[0] === "EOSE" && r[1] === subId)
    if (eose < 0) return responses
    const seen = new Set<string>()
    const overlay: RelayMessage[] = []
    try {
      for (const filter of frame.slice(2)) {
        for (const event of this.nip29.threadSummariesForFilter(filter)) {
          if (seen.has(event.id)) continue
          seen.add(event.id)
          overlay.push(["EVENT", subId, event] as unknown as RelayMessage)
        }
      }
    } catch {
      return responses
    }
    return overlay.length === 0
      ? responses
      : [...responses.slice(0, eose), ...overlay, ...responses.slice(eose)]
  }

  /** Add shared-gated events the core's LIMIT starved behind hidden ones; see DoSharedProjections. */
  private withSharedOverlay(
    raw: string,
    responses: readonly RelayMessage[],
    viewer: string | undefined
  ): readonly RelayMessage[] {
    return withSharedOverlay(raw, responses, viewer, this.store)
  }

  /** Threads whose summary a raw `["EVENT", ...]` frame may change; read before it is handled. */
  private threadsTouchedByFrame(raw: string): readonly ThreadRef[] {
    try {
      const frame: unknown = JSON.parse(raw)
      return Array.isArray(frame) && frame[0] === "EVENT" ? this.threadsTouchedBy(frame[1]) : []
    } catch {
      return []
    }
  }

  /** NIP-OA: remember the owner a successful NIP-42 AUTH attested for its agent. */
  private recordOwnerAttestation(raw: string, responses: readonly RelayMessage[]): void {
    try {
      const frame: unknown = JSON.parse(raw)
      if (!Array.isArray(frame) || frame[0] !== "AUTH") return
      const event = frame[1] as { id?: unknown } | null
      if (typeof event !== "object" || event === null) return
      if (!responses.some((r) => r[0] === "OK" && r[1] === event.id && r[2] === true)) return
      this.nip29.recordOwnerAttestation(event as NostrEvent)
    } catch {
      // A malformed attestation never fails the handshake.
    }
  }

  private acceptedEvent(raw: string): NostrEvent | undefined {
    try {
      const frame: unknown = JSON.parse(raw)
      if (!Array.isArray(frame) || frame[0] !== "EVENT") return undefined
      const e = frame[1] as { kind?: unknown; pubkey?: unknown; tags?: unknown } | null
      return typeof e === "object" && e !== null && typeof e.kind === "number" &&
        typeof e.pubkey === "string" && Array.isArray(e.tags)
        ? (e as unknown as NostrEvent)
        : undefined
    } catch {
      return undefined
    }
  }

  private threadsTouchedBy(event: unknown): readonly ThreadRef[] {
    if (typeof event !== "object" || event === null) return []
    const e = event as { kind?: unknown; pubkey?: unknown; tags?: unknown }
    if (typeof e.kind !== "number" || typeof e.pubkey !== "string" || !Array.isArray(e.tags)) return []
    if (!e.tags.every((t) => Array.isArray(t) && t.every((v) => typeof v === "string"))) return []
    try {
      return this.nip29.threadRootsTouched(event as NostrEvent)
    } catch {
      return []
    }
  }

  /** Push relay-signed membership notifications to matching live subscriptions. */
  private async deliverNotifications(): Promise<void> {
    const events = this.nip29.drainNotifications()
    if (events.length === 0) return
    const runtime = this.getRuntime()
    for (const event of events) {
      const subs = await runtime.runPromise(
        Effect.gen(function* () {
          const manager = yield* SubscriptionManager
          return yield* manager.getMatchingSubscriptions(event)
        })
      )
      await this.broadcastEvents(
        subs.map((sub) => ({
          connectionId: sub.connectionId,
          subscriptionId: sub.subscriptionId,
          event,
        }))
      )
    }
  }

  /**
   * Broadcast events to matching subscriptions
   */
  private async broadcastEvents(broadcasts: readonly BroadcastMessage[]): Promise<void> {
    for (const broadcast of broadcasts) {
      const ws = this.getWebSocketByConnectionId(broadcast.connectionId)
      if (ws && this.nip29.canRead(broadcast.event, this.authenticatedPubkey(broadcast.connectionId))) {
        const message: RelayMessage = [
          "EVENT",
          broadcast.subscriptionId,
          broadcast.event,
        ] as RelayMessage
        try {
          ws.send(JSON.stringify(message))
        } catch {
          // Connection may have closed, hibernation API handles cleanup
        }
      }
    }
  }

  /**
   * CORS headers for NIP-11 and the HTTP bridge
   */
  private corsHeaders(): Record<string, string> {
    return { ...RELAY_CORS_HEADERS }
  }
}
