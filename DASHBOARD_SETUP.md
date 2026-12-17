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

From a trusted checkout, use an existing protected database and a protected short-lived ordinary reader actor token with only intended project grants (not an MCP token):

    python dashboard_console.py --db /absolute/private/devrelay.db --token-file /absolute/private/dashboard.token

Commands: projects [after], open PROJECT, refresh [after], activity [before], recovery KIND [after], help, quit. Pages default to ten entries; the output includes next_cursor for subsequent pages. Each read reauthorizes the current token and grant. Finance recovery requires the separate finance grant. No network listener, browser service, automatic job launch or recovery action. Keep terminal output/scrollback private; revocation prevents future reads, not deletion of earlier displayed output.

The overview includes project-only task status and recovery counts, recent recorded task transitions and aggregate timing samples. Only task creation or actual status changes after installation are recorded; prior history is not backfilled. After 1,000 events, older events are pruned per project. Expired leases may appear in the read-only recovery projection before a transition is recorded. Ready-to-claim, active-to-handback and active-to-reconcile are recorded wall-clock state intervals, not CPU/model runtimes; null means no valid retained endpoint pair. local_read_ms is measured monotonic local request latency, not external scheduler or provider latency. The console never infers cross-project queue capacity or authorizes work.
