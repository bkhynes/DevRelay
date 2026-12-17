# Local dashboard (DR-008a / DR-008b partial)

The dashboard is a read-only local projection/report, not a hosted application or remote security boundary. Use an existing private trusted Service database, protected owner-only directory and files, canonical absolute paths and a short-lived project-scoped token file outside source trees. Never put token values in command arguments, chat, logs or committed files. Keep generated reports private. Existing Service initialization may create missing schema tables.

Example with placeholders only, from the trusted checkout:

    umask 077
    python dashboard_report.py --db /absolute/private/devrelay.db --project example --token-file /absolute/private/dashboard.token > /absolute/private/dashboard.html

Open the resulting HTML locally. The report has no scripts, network requests or forms. Use --after with the last task ID from the authenticated page and --limit (1–50, default 10) for subsequent pages. The report is a point-in-time view, not live polling; pages can change between calls.

Private application integration: service.dashboard_projects(token, after=None, limit=10) lists only currently granted projects; service.call(token, project, 'dashboard', after=None, limit=10) returns task counts, verified progress, task page and recovery counts; service.call(token, project, 'dashboard_recovery', kind='leases'|'writes'|'tests'|'spend', after=None, limit=10) returns a category page. Existing MCP tool allowlist is unchanged. No direct DB or operator methods should be exposed to clients.

Finance is off by default. Trusted operator may call service.set_dashboard_finance(project, actor, True) for an existing project member, or False to revoke. Project grant revocation removes finance permission. Only project-specific USD micro-unit held and settled totals are returned; owner-wide caps or other projects are excluded. Unknown/dispatched requests retain holds; a missing execution marker is not proof of non-delivery. No operator retry/release or settlement action is available.

Run python -m unittest test_dashboard -v for local coverage. The local interactive console and measured foundations are described below. The browser dashboard, external scheduling acceptance and safe operator recovery mutations remain future development.

## Interactive local console

From a trusted checkout, use an existing protected database and preferably a dedicated dashboard-only token pinned to intended projects (see provisioning below). Existing ordinary trusted reader tokens remain compatible; MCP tokens are denied:

    python dashboard_console.py --db /absolute/private/devrelay.db --token-file /absolute/private/dashboard.token

Commands: projects [after], open PROJECT, refresh [after], activity [before], recovery KIND [after], help, quit. Pages default to ten entries; the output includes next_cursor for subsequent pages. Each read reauthorizes the current token and grant. Finance recovery requires the separate finance grant. No network listener, browser service, automatic job launch or recovery action. Keep terminal output/scrollback private; revocation prevents future reads, not deletion of earlier displayed output.

The overview includes project-only task status and recovery counts, recent recorded task transitions and aggregate timing samples. Only task creation or actual status changes after installation are recorded; prior history is not backfilled. After 1,000 events, older events are pruned per project. Expired leases may appear in the read-only recovery projection before a transition is recorded. Ready-to-claim, active-to-handback and active-to-reconcile are recorded wall-clock state intervals, not CPU/model runtimes; null means no valid retained endpoint pair. local_read_ms is measured monotonic local request latency, not external scheduler or provider latency. The console never infers cross-project queue capacity or authorizes work.

## Least-privilege dashboard token (trusted operator only)

Use an existing actor and current project grants. Choose a new canonical private file outside source trees. Repeat --project to pin more than one explicitly intended project, at most 50:

    python dashboard_provision.py --db /absolute/private/devrelay.db --actor example-agent --project example --token-file /absolute/private/dashboard.token --authorize-provisioning

This writes a new protected 0600 file, never prints or overwrites the token, and rolls back the credential if writing fails. It cannot grant membership. The dedicated token can only read dashboard projections for the pinned projects, even if its actor is a peer; it cannot use MCP, mailbox, task or execution tools. Finance still requires separate operator permission. Revoking a project grant permanently removes that mapping; new or restored grants require new token provisioning. Fully revoked scope never becomes a general token. Dedicated tokens are stored separately so legacy ordinary token lookup cannot authenticate them. Upgrade all trusted processes before provisioning; mixed-version operational security has not been accepted. Previous terminal/report output cannot be revoked.
