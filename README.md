# DevRelay
Develop together. Deliver faster.

Project-neutral local coordination prototype. Claude is the first planned live integration, followed by ChatGPT and Grok. The existing Grok mock contract is retained. The common SQLite mailbox allows any registered participant to initiate or receive messages; it is not a network or authentication service. Provider adapters return unverified proposals, not executed code.

Python 3.9+ standard library only. Run `python -m unittest discover -v` from this directory. 128 tests passed in the latest local regression run (including twelve new broker and independent review/resolution tests). No network requests, credentials, or costs were incurred.

## Resume development (any AI agent or human)

Read [AGENTS.md](AGENTS.md), [PROJECT_STATUS.md](PROJECT_STATUS.md), [ARCHITECTURE.md](ARCHITECTURE.md), [MASTER_TODO.md](MASTER_TODO.md) and [ACCEPTANCE.md](ACCEPTANCE.md). These contain the product goals, current checkpoint, code map, pending work, safety rules and exact resume procedure. No prior chat history is required. Claude Code can use CLAUDE.md as its entry point.

 The new service.py provides a local authenticated operation boundary with project grants and bearer credentials. It is not a network service. An experimental mailbox-only local stdio MCP interface is now available for future Claude Code client acceptance; see [CLAUDE_SETUP.md](CLAUDE_SETUP.md). Separate subprocess clients have exchanged messages; actual Claude Code client compatibility has not been validated. Verification through the authenticated local service requires an operator-attested exact review receipt and immutable GitHub or standalone workspace binding. Standalone reviews additionally require lease-bound observed filesystem snapshots; the local expected-head write intent fence requires fresh exact GitHub read observations. The one-shot CAS adapter contract has no live adapter and is tested only with a synthetic provider; GitHub reviews and write resolution also require independent reads. The new authenticated read client has only been tested with synthetic responses. Offline Claude configuration and local probe are available; the exact logical and serialized packet admission layers send no provider requests. Never expose the raw local classes or operator methods directly to an untrusted client. The transport and budget callbacks are dependency injection points, not implemented security controls. A future authenticated service must derive actor identity and approval server-side. Claude API and MCP documentation: https://platform.claude.com/docs/en/api/messages/create and https://platform.claude.com/docs/en/agents-and-tools/mcp-connector .

Licensed under Apache-2.0. See LICENSE.
