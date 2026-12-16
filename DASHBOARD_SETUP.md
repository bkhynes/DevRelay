# Local dashboard (DR-008a)

The dashboard is a read-only local projection/report, not a hosted application or remote security boundary. Use an existing private trusted Service database, protected owner-only directory and files, canonical absolute paths and a short-lived project-scoped token file outside source trees. Never put token values in command arguments, chat, logs or committed files. Keep generated reports private. Existing Service initialization may create missing schema tables.

Example with placeholders only, from the trusted checkout:

    umask 077
    python dashboard_report.py --db /absolute/private/devrelay.db --project example --token-file /absolute/private/dashboard.token > /absolute/private/dashboard.html

Open the resulting HTML locally. The report has no scripts, network requests or forms. Use --after with the last task ID from the authenticated page and --limit (1–50, default 10) for subsequent pages. The report is a point-in-time view, not live polling; pages can change between calls.

Private application integration: service.dashboard_projects(token, after=None, limit=10) lists only currently granted projects; service.call(token, project, 'dashboard', after=None, limit=10) returns task counts, verified progress, task page and recovery counts; service.call(token, project, 'dashboard_recovery', kind='leases'|'writes'|'tests'|'spend', after=None, limit=10) returns a category page. Existing MCP tool allowlist is unchanged. No direct DB or operator methods should be exposed to clients.

Finance is off by default. Trusted operator may call service.set_dashboard_finance(project, actor, True) for an existing project member, or False to revoke. Project grant revocation removes finance permission. Only project-specific USD micro-unit held and settled totals are returned; owner-wide caps or other projects are excluded. Unknown/dispatched requests retain holds; a missing execution marker is not proof of non-delivery. No operator retry/release or settlement action is available.

Run python -m unittest test_dashboard -v for local coverage. The interactive dashboard, measured scheduling and safe operator recovery workflows remain future development.
