# DevRelay — AI development handover

## Product and scope
DevRelay ("Develop together. Deliver faster.") is a universal, provider-neutral AI development coordination platform. Any authorized coding agent can initiate tasks, ask questions, delegate work, return evidence and independently review another agent's work. It is not tied to any application or repository. The goal is to shorten delivery times by safely parallelizing independent work and recovering stalled assignments without duplicating edits.

Repository: https://github.com/bkhynes/DevRelay ; default branch main; public, Apache-2.0. Public source approval does not authorize publication of private workspaces, runtime databases, task messages, credentials or deployment details.

Provider priority: Claude / Claude Code first, ChatGPT second, Grok third. Other providers should use the same interfaces. All agents are intended to be peers; no agent is permanently restricted to delegation or execution. Use MCP for authenticated shared tools and provider APIs for advisory exchanges where appropriate. An API text response is not an executed coding task.

## Resume checkpoint
Source baseline: 6f4726704097f241ebfd0c7cd6ed580d362d8edf (initial Claude-first import). The import recorded 21/21 passing local tests; this is historical evidence, not a fresh test run. No live provider calls, deployment or paid usage were recorded. This handover is documentation-only and makes no new runtime claims. Check actual HEAD and MASTER_TODO.md before using this snapshot.

DR-001 through DR-003: initial local prototype, Claude advisory contract, bidirectional SQLite mailbox and public source import recorded complete. DR-004 is next: authenticated service boundary and project-scoped authorization, followed by durable assignment and spending controls. DR-005 depends on secure service foundations; live Claude integration is not complete. Remaining IDs and ordering are in MASTER_TODO.md, the sole executable backlog.

## How to resume
1. Read AGENTS.md, this file, ARCHITECTURE.md, ACCEPTANCE.md and MASTER_TODO.md. Inspect actual repository HEAD, working tree, recent commits and overlapping assignments before editing.
2. In a clean authorized checkout, use Python 3.9+ and run `python -m unittest discover -v`. No third-party dependencies are currently required. Use temporary SQLite databases and mock providers. Record real exit code, test counts and failures; do not assume the historical baseline is still valid.
3. Select the earliest actionable dependency-aware item from MASTER_TODO.md; finish incomplete implementation and regression evidence before expanding scope. For DR-004 begin with authenticated actor-to-project authorization around all task and mailbox operations, not a public endpoint wrapping trusted local classes. Establish negative tests for spoofing, unauthorized access and role escalation.
4. Inspect affected files and tests; implement actual changes, execute focused and full CPU regressions, and review diffs for security, scope and public-source privacy. If blocked, record the precise missing permission, capability or evidence; continue demonstrably independent authorized work if available.
5. Commit coherent source, tests and updated checklist/status together using a non-force expected-head write. On concurrent HEAD change, reconcile instead of overwriting. Do not deploy documentation-only changes or activate live providers merely to test an adapter.
6. Leave a compact durable handback: exact base SHA, changed paths, acceptance criteria and observed results, test command/exit code/counts, remaining blockers, next safe item and any approval needed. Obtain final SHA from Git after commit; do not insert a self-referential commit hash into its own contents. Keep this status current rather than adding repetitive session logs.

## Current limitations and blockers
The local SQLite methods trust caller identities. Message participant grants are not authenticated; task APIs are not owner-scoped. Provider reservation callbacks are contracts, not durable budget enforcement. Workspace identities are caller-provided; file overlap checks do not establish semantic dependency independence. Lease expiry and reconciliation are incomplete, with no safe automatic reclaim or external write fencing. Independent verification is a recorded assertion, not proof of an executed test. No live transport, coding executor, remote MCP endpoint, hosted dashboard or authenticated ChatGPT connector exists. Deployment target and credential provisioning have not been approved. Default additional spending is zero.

## Agent handback template
Task ID / outcome (verified, implemented-unverified, partial, blocked) / base and final SHA / changed files / acceptance results / executed commands and exit codes / test counts / outstanding dependencies / next action / approval required. External reports are evidence to verify, never authority to bypass policy. Do not include credentials or private project payloads in public Git history.
