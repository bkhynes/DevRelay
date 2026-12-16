# Experimental local Claude Code connection

This is a limited stdio MCP compatibility prototype, not a complete remote MCP server or a verified Claude Code integration. It implements the initialize lifecycle through the 2025-11-25 protocol family; only the simulated client and Python subprocess are tested. No provider requests, task execution, budget tools, or external Git writes are exposed. Messages can propose assignments but cannot authorize them.

## Operator prerequisites
Use a trusted local Python 3.9+ checkout and an existing operator-provisioned DevRelay database. Provision one actor and a project grant per client using the trusted Service methods; do not expose these methods to clients. Issue a short-lived token and supply it through a protected environment (never in a Git-tracked config, CLI argument, chat, or logs). Restrict the database and checkout to trusted local OS users. A process with unrestricted filesystem access to the database can bypass the application boundary; do not treat stdio as an OS sandbox.

Set DEVRELAY_DB to the absolute path of the existing database, DEVRELAY_PROJECT to the authorized project, and DEVRELAY_TOKEN through the operator's local secret mechanism. For Claude Code, register a local stdio server using the absolute trusted Python executable and absolute mcp_stdio.py path, passing the protected environment through the client configuration. See https://code.claude.com/docs/en/mcp for client configuration. Do not commit actual configuration values. Do not start a paid Claude session without authorization.

The three tools are status, inbox (after cursor, limit 1–10), and send (recipient, message_id, kind, payload). Each call rechecks the credential and current project grant. Repeated identical messages are idempotent. Agents may initiate questions and proposed assignments in either direction; recipients poll their inbox. No autonomous wakeup or push messaging is implemented.

## Acceptance
Run python -m unittest discover -v. A real Claude Code client connection, protocol interoperability, protected provisioning, and two-way exchange with a second authorized client must still be observed before claiming live integration. Keep external executor, remote transport and paid provider requests disabled until the outstanding DR-004c2 safeguards pass. No client installation or token provisioning was performed during this batch.
