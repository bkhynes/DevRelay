# Experimental local Claude Code connection

This is a limited stdio MCP compatibility prototype, not a complete remote MCP server or a verified Claude Code integration. It implements the initialize lifecycle through the 2025-11-25 protocol family; simulated clients and separate Python subprocess clients are tested, including bidirectional persistent messages. The actual Claude Code executable was not available in the test environment. No provider requests, task execution, budget tools, or external Git writes are exposed. Messages can propose assignments but cannot authorize them.

## Operator prerequisites
Use a trusted local Python 3.9+ checkout and an existing operator-provisioned DevRelay database. Provision one actor and a project grant per client using the trusted Service methods; do not expose these methods to clients. Issue a short-lived token and supply it through a protected environment (never in a Git-tracked config, CLI argument, chat, or logs). Restrict the database and checkout to trusted local OS users. A process with unrestricted filesystem access to the database can bypass the application boundary; do not treat stdio as an OS sandbox.

Set DEVRELAY_DB to the absolute path of the existing database and DEVRELAY_PROJECT to the authorized project. Supply exactly one of DEVRELAY_TOKEN through the operator's protected inherited environment or DEVRELAY_TOKEN_FILE containing the absolute path of an operator-created owner-only regular POSIX token file (0600 recommended, no final symlink). Use a protected parent directory; a same-user process can still read it. Never include the token itself in client JSON or command-line arguments. The file mode/owner/type are checked at open. For Claude Code, register a local stdio server using the absolute trusted Python executable and absolute mcp_stdio.py path, passing the protected environment through the client configuration. See https://code.claude.com/docs/en/mcp for client configuration. Do not commit actual configuration values. Do not start a paid Claude session without authorization.

The three tools are status, inbox (after cursor, limit 1–10), and send (recipient, message_id, kind, payload). Each call rechecks the credential and current project grant. Repeated identical messages are idempotent. Agents may initiate questions and proposed assignments in either direction; recipients poll their inbox. No autonomous wakeup or push messaging is implemented.

## Acceptance
Run python -m unittest discover -v. A real Claude Code client connection, protocol interoperability, protected provisioning, and two-way exchange with a second authorized client must still be observed before claiming live integration. Keep external executor, remote transport and paid provider requests disabled until the outstanding DR-004c2 safeguards pass. No client installation or token provisioning was performed during this batch.

## Offline preflight helper (POSIX)
From a trusted checkout, with an existing operator-provisioned DB and token file in protected directories (both files owner-only), run:

    python claude_preflight.py --db /absolute/private/devrelay.db --project example --token-file /absolute/private/agent.token --probe

The probe starts only the local Python MCP server, exercises initialization, tool listing and status, and prints a sanitized result plus Claude executable presence. It does not launch Claude, install software, initiate model calls or exchange private messages. Omit --probe to print a Claude-compatible mcpServers JSON config with paths only; keep it local and untracked. Do not pipe it into an existing config without reviewing/merging. The files and directories must remain protected; this is not isolation against the same OS user. See https://code.claude.com/docs/en/mcp for the actual client setup. Claude executable/official MCP SDK were not available during the latest test run. Real client acceptance still requires explicit authorized access.
