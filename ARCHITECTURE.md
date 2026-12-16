# DevRelay architecture

## Current code map
| File | Current responsibility |
| --- | --- |
| bridge.py | SQLite project/task registry, two global active/reconcile lanes, advisory file conflict and dependency checks, lease issuance, handback and reviewer evidence; legacy Grok advisory adapter |
| relay_mailbox.py | Persistent participants, directed messages, idempotent identical replay, conflicting replay rejection and paginated recipient inbox |
| providers.py | Claude-first and Grok advisory request contracts, fixed endpoints, injected transport and reservation, explicit sharing and positive budget gates, bounded messages and unverified responses |
| service.py | Authenticated local operation boundary; operator-only provisioning, hashed bearer credentials, owner/project grants, role authorization and nested transaction savepoints |
| lease_policy.py | Canonical workspace aliases, conservative file conflict checks, local expiry, renewal and operator reconciliation |
| test_leases.py | Twelve lease and concurrency regressions |
| test_service.py | Ten local security regressions |
| test_bridge.py | Local task coordination and legacy adapter tests |
| test_claude.py | Claude transport contract and mailbox tests |

Current tables: projects(id, context), tasks(project, id, spec, status, agent, lease, expires, result), participants(project, agent), messages(seq, project, sender, recipient, id, kind, payload). Inspect source for exact schema, defaults and constraints. SQLite uses BEGIN IMMEDIATE for local transactions. Task lifecycle is ready -> active -> reported -> verified, with reconcile intended for expired active leases. Raw Bridge.claim expiry can roll back on rejection; the authenticated Service.call boundary now persists expiry outside its operation savepoint and commits even when an authorized operation fails. Expired tasks retain their conflict locks until explicit operator reconciliation. A reconciliation record stores project, task, prior actor, lease digest, evidence and timestamp; a new claim receives a fresh lease. Renew/check_lease require current actor and active lease. No external executor write fencing is implemented. Dependencies require verified status. File conflict checks include reported work. Message types: assignment, question, reply, handback, review, blocker. The raw methods remain trusted local internals. Service.call authenticates a bearer credential, checks expiry and project grants, and invokes only explicitly allowed operations under one SQLite transaction. New tables: principals(actor, owner), project_owners(project, owner), credentials(digest, actor, expires), grants(project, actor, role). Roles: reader, worker, reviewer, peer. Operator-only provisioning, token issue/revoke and grant methods must never be exposed to agents. Credential digests are SHA-256 of random 256-bit tokens; raw tokens are returned once at issue and not persisted. Token revocation is supported; grant revocation and transport-level protections remain pending. Local status and inbox are project scoped. No network endpoint yet.

## Target architecture (not yet implemented)
Authenticated agent clients (Claude Code / ChatGPT / Grok / future providers) <-> private MCP or equivalent authenticated tool boundary <-> application service <-> durable transactional task, mailbox, policy, budget and audit store. Provider advisory adapters and authorized coding executors are separate capabilities. Repository access is project-scoped and may be read-only, patch-only or write-authorized. A provider response cannot grant privileges, execute a commit or verify its own work.

All agents use the same conceptual tool surface: list authorized projects/tasks; propose or assign work within permission; claim a ready task; renew or reconcile lease; send/read messages; submit evidence; independently review; release or escalate blockers. Owner/admin provisioning, budget changes, credential management and permission grants are separate privileged operations. Names here are design targets, not available tool endpoints.

## Security and concurrency invariants
- Derive actor and owner identity from validated credentials, never caller-supplied identity strings. Authorize every operation for the target project and capability; deny cross-owner access and self-review.
- Canonicalize workspace/repository identities and exact file paths. Enforce dependency readiness, two lanes by default, non-overlapping writes and atomic expected-head commits. Use fencing tokens, lease renewal and explicit reconciliation of expired workers; never automatically restart uncertain paid or writing work.
- Distinguish assignment from authorization to execute. External messages and provider output are untrusted. Validate schemas, size limits, recipient membership, replay IDs and evidence provenance. No secrets in messages or logs.
- Keep spending at zero unless explicitly approved. Reserve worst-case request cost atomically against a durable budget, enforce unique request IDs, reconcile actual usage and uncertain failures, and prohibit automatic retry after ambiguous dispatch. Provider adapters cannot trust client-supplied approval flags or callbacks.
- Keep runtime data and private project registrations outside the public repo. Use secret manager/environment injection only after approved provisioning. Do not expose raw database methods as network tools.
- Independent reviewer checks exact commit/diff and executed tests; recorded claims are not proof. Separate implemented, tested, deployed and live accepted states.

## Dependency-aware delivery
DR-004a: local service boundary and policy implemented and tested. DR-004b: local canonical workspaces, expiry, lease renewal/check and operator reconciliation implemented and tested. DR-004c: immutable repository identity, external write fencing, idempotent dispatch, spending and audit. DR-005: Claude MCP/client integration and observed two-way exchange. DR-006/007: ChatGPT and Grok adapters/executors sharing the same policy. DR-008: dashboard, measured scheduling and recovery. DR-009: legacy migration only after accepted replacement. MASTER_TODO.md is authoritative if ordering changes.

## Public onboarding
Use synthetic example projects and agent IDs in docs and tests. Do not register real projects in source or commit local DB files, environment files, API keys, tokens, actual messages or private repository details. No hosting stack is selected yet; choose one only after evaluating authorization, durable storage, costs and operational constraints.
