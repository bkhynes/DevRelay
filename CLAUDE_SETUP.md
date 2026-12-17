# Experimental local Claude Code connection

This is a limited stdio MCP compatibility prototype, not a complete remote MCP server or a verified Claude Code integration. It implements the initialize lifecycle through the 2025-11-25 protocol family; simulated clients and separate Python subprocess clients are tested, including bidirectional persistent messages. The actual Claude Code executable was not available in the test environment. No provider requests, task execution, budget tools, or external Git writes are exposed. Messages can propose assignments but cannot authorize them.

## Operator prerequisites
Use a trusted local Python 3.9+ checkout and an existing operator-provisioned DevRelay database. Provision one actor and a project grant per client using the trusted Service methods; do not expose these methods to clients. Issue a short-lived project-pinned mailbox token using the operator-only Service.issue_mcp_token(actor, project, ttl=3600) and supply it through a protected environment (never in a Git-tracked config, CLI argument, chat, or logs). Restrict the database and checkout to trusted local OS users. A process with unrestricted filesystem access to the database can bypass the application boundary; do not treat stdio as an OS sandbox.

Set DEVRELAY_DB to the absolute path of the existing database and DEVRELAY_PROJECT to the authorized project. Supply exactly one of DEVRELAY_TOKEN through the operator's protected inherited environment or DEVRELAY_TOKEN_FILE containing the absolute path of an operator-created owner-only regular POSIX token file (0600 recommended, no final symlink). Use a protected parent directory; a same-user process can still read it. Never include the token itself in client JSON or command-line arguments. The file mode/owner/type are checked at open. For Claude Code, register a local stdio server using the absolute trusted Python executable and absolute mcp_stdio.py path, passing the protected environment through the client configuration. See https://code.claude.com/docs/en/mcp for client configuration. Do not commit actual configuration values. Do not start a paid Claude session without authorization.

The maximum three tools are status (after task ID, limit 1–10), inbox (after sequence cursor, limit 1–10), and send (recipient, message_id, kind, payload). Both read pages default to ten items. Readers discover status/inbox only. Each call rechecks the credential and current project grant. Repeated identical messages are idempotent. Agents may initiate questions and proposed assignments in either direction; recipients poll their inbox. No autonomous wakeup or push messaging is implemented.

## Acceptance
Run python -m unittest discover -v. A real Claude Code client connection, protocol interoperability, protected provisioning, and two-way exchange with a second authorized client must still be observed before claiming live integration. Keep external executor, remote transport and paid provider requests disabled until the outstanding DR-004c2 safeguards pass. No client installation or token provisioning was performed during this batch.

## Offline preflight helper (POSIX)
From a trusted checkout, with an existing operator-provisioned DB and token file in protected directories (both files owner-only), run:

    python claude_preflight.py --db /absolute/private/devrelay.db --project example --token-file /absolute/private/agent.token --probe

The probe starts only the local Python MCP server, exercises initialization, tool listing and status, and prints a sanitized result plus Claude executable presence. It does not launch Claude, install software, initiate model calls or exchange private messages. Omit --probe to print a Claude-compatible mcpServers JSON config with paths only; keep it local and untracked. Do not pipe it into an existing config without reviewing/merging. The files and directories must remain protected; this is not isolation against the same OS user. See https://code.claude.com/docs/en/mcp for the actual client setup. A fresh read-only host probe during the latest 201-test batch confirmed the Claude executable, Python MCP SDK, Docker, Podman and Bubblewrap were absent. No installation or Claude session was attempted. Real client acceptance still requires explicit authorized access.

## Scoped credential migration and file safeguards

Existing unrestricted actor tokens are rejected by MCP initialization; provision a fresh mailbox-only token using the trusted operator method above, outside chat and source control. Each token is pinned to one project even when its actor is a member of multiple projects. Project grant revocation permanently invalidates that project's scoped tokens; regrant requires new provisioning. Scoped tokens cannot access dashboard, finance, task assignment or execution APIs. All calls recheck current permission.

Use canonical absolute database and token file paths, owner-only parent directories (0700), owner-only single-link regular files (0600), no symbolic links or hardlinks, and protected existing SQLite journal/WAL/SHM files. The preflight validates exact generated local subprocess settings and starts only the Python mailbox server with a minimized environment. No Claude executable or provider session is launched. These checks assume trusted local OS ownership, not an OS sandbox or protection against hostile same-user filesystem races.

## Trusted local operator provisioning and two-client probe

With an existing protected DB and existing actor/project grant, choose a new private token path outside source trees. Only the trusted operator may authorize this action:

    python mcp_provision.py --db /absolute/private/devrelay.db --actor example-agent --project example --token-file /absolute/private/new.token --authorize-provisioning

The CLI writes a new 0600 mailbox-only token file, never overwrites existing files or prints the secret, and rolls back on write failure. The file and database are separate resources; a crash before DB commit may leave an unusable file. Do not retry on the same path or expose the provisioning helper to agents.

    python mcp_interop.py

This offline probe creates its own disposable synthetic database and two local Python client configurations. It validates challenge/reply, replay, recipient isolation, exact revocation denial and survival of the other client. It does not launch Claude or ChatGPT, use real project data, or send any paid requests. Actual provider-client acceptance remains pending.
