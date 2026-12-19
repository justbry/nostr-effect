/**
 * Git read gate for the DO relay: a port of Buzz's `authorize_git_read`
 * (`api/git/transport.rs`) and its `resolve_repo_binding` (`api/git/binding.rs`),
 * plus `buzz-protect` parsing (`buzz-core/src/git_perms.rs`).
 *
 * The `buzz-channel` tag of the live kind:30617 announcement for
 * `(owner, d = repo)` is the ACL: the caller's current membership role in that
 * channel decides. No owner bypass. Pure rules here; the host supplies the facts.
 */

export const KIND_REPO_ANNOUNCEMENT = 30617
export const KIND_REPO_STATE = 30618

export const CHANNEL_ROLES = ["owner", "admin", "member", "guest", "bot"] as const
export type ChannelRole = (typeof CHANNEL_ROLES)[number]

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

export type RepoBinding =
  | { readonly type: "bound"; readonly channelId: string }
  | { readonly type: "not_bound" }
  | { readonly type: "broken" }

/**
 * Only the first `buzz-channel` tag counts and it must carry a UUID: a bad first
 * tag is broken even when a later one is valid, so an author cannot pick the
 * channel by appending a tag. The channel id is lowercased.
 */
export const resolveRepoBinding = (tags: readonly (readonly string[])[]): RepoBinding => {
  const first = tags.find((t) => t[0] === "buzz-channel")
  if (first === undefined) return { type: "not_bound" }
  const value = first[1]
  return value !== undefined && UUID.test(value) ? { type: "bound", channelId: value.toLowerCase() } : { type: "broken" }
}

/** One `buzz-protect` tag: `["buzz-protect", pattern, rule...]`. */
export interface ProtectRule {
  readonly pattern: string
  /** Strictest `push:<role>` of the tag (owner, admin or member). */
  readonly pushRole?: "owner" | "admin" | "member"
  readonly noForcePush: boolean
  readonly noDelete: boolean
  readonly requirePatch: boolean
}

export const MAX_PROTECTION_RULES = 50
const PUSH_RANK = { member: 1, admin: 2, owner: 3 } as const

export type ProtectParse =
  | { readonly ok: true; readonly rules: readonly ProtectRule[] }
  | { readonly ok: false; readonly error: string }

/**
 * Parse every `buzz-protect` tag. A structurally bad tag (fewer than a pattern
 * and one rule, a pattern outside `refs/`, `push:` with a bad role, `push:bot`,
 * `push:guest`, more than 50 tags) fails the whole parse, as in Buzz, where it
 * denies the push. Unknown rule strings are skipped. Patterns are kept as
 * written: matching them is the gateway's job.
 */
export const parseProtectTags = (tags: readonly (readonly string[])[]): ProtectParse => {
  const rules: ProtectRule[] = []
  for (const tag of tags) {
    if (tag[0] !== "buzz-protect") continue
    if (rules.length >= MAX_PROTECTION_RULES) return { ok: false, error: "too many buzz-protect rules" }
    const [, pattern, ...ruleStrings] = tag
    if (pattern === undefined || ruleStrings.length === 0) return { ok: false, error: "buzz-protect tag needs pattern + at least one rule" }
    if (!pattern.startsWith("refs/") || pattern.length > 256 || /\s/.test(pattern)) {
      return { ok: false, error: `invalid buzz-protect pattern: ${pattern}` }
    }
    let pushRole: ProtectRule["pushRole"]
    let noForcePush = false
    let noDelete = false
    let requirePatch = false
    for (const rule of ruleStrings) {
      if (rule.startsWith("push:")) {
        const role = rule.slice(5)
        if (role !== "owner" && role !== "admin" && role !== "member") {
          return { ok: false, error: `invalid role in push rule: ${role}` }
        }
        if (pushRole === undefined || PUSH_RANK[role] > PUSH_RANK[pushRole]) pushRole = role
      } else if (rule === "no-force-push") noForcePush = true
      else if (rule === "no-delete") noDelete = true
      else if (rule === "require-patch") requirePatch = true
    }
    rules.push({ pattern, ...(pushRole === undefined ? {} : { pushRole }), noForcePush, noDelete, requirePatch })
  }
  return { ok: true, rules }
}

/** What the gateway learns about a repo for one caller. */
export interface RepoAccess {
  readonly channelId: string
  readonly role: ChannelRole
  /** The bound channel is archived: reads stay open, writes are refused (Buzz `policy.rs`). */
  readonly archived: boolean
  readonly protect: readonly ProtectRule[]
  /** A `buzz-protect` tag is malformed, so `protect` is empty and the gateway must treat the repo as read-only. */
  readonly protectMalformed: boolean
}

/** Facts the rule reads; the host answers them from the DO's own tables. */
export interface GitAccessFacts {
  /** Tags of the live kind:30617 for `(owner, d)`, or undefined when none resolves. */
  readonly announcementTags: (owner: string, repo: string) => readonly (readonly string[])[] | undefined
  /** The caller's current role in the channel, or undefined when not an active member of a live channel. */
  readonly roleIn: (channelId: string, pubkey: string) => ChannelRole | undefined
  readonly isArchived: (channelId: string) => boolean
}

const HEX64 = /^[0-9a-f]{64}$/

/**
 * `null` for a missing, deleted, unbound or broken announcement, a non-member
 * or an unrecognised role, and an invalid owner or pubkey. No owner bypass: an
 * owner removed from the channel loses read.
 */
export const authorizeGitRead = (
  facts: GitAccessFacts,
  owner: string,
  repo: string,
  pubkey: string
): RepoAccess | null => {
  const ownerKey = owner.toLowerCase()
  if (!HEX64.test(ownerKey) || !HEX64.test(pubkey) || repo === "") return null
  const tags = facts.announcementTags(ownerKey, repo)
  if (tags === undefined) return null
  const binding = resolveRepoBinding(tags)
  if (binding.type !== "bound") return null
  const role = facts.roleIn(binding.channelId, pubkey)
  if (role === undefined || !CHANNEL_ROLES.includes(role)) return null
  const protect = parseProtectTags(tags)
  return {
    channelId: binding.channelId,
    role,
    archived: facts.isArchived(binding.channelId),
    protect: protect.ok ? protect.rules : [],
    protectMalformed: !protect.ok,
  }
}
