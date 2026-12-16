# DevRelay
Develop together. Deliver faster.

Project-neutral local coordination prototype. Claude is the first planned live integration, followed by ChatGPT and Grok. The existing Grok mock contract is retained. The common SQLite mailbox allows any registered participant to initiate or receive messages; it is not a network or authentication service. Provider adapters return unverified proposals, not executed code.

Python 3.9+ standard library only. Run `python -m unittest discover -v` from this directory. 21 tests passed in the initial import regression run. No network requests, credentials, or costs were incurred.

See MASTER_TODO.md for active work and ACCEPTANCE.md for gates. Never expose the local classes directly to an untrusted client. The transport and budget callbacks are dependency injection points, not implemented security controls. A future authenticated service must derive actor identity and approval server-side. Claude API and MCP documentation: https://platform.claude.com/docs/en/api/messages/create and https://platform.claude.com/docs/en/agents-and-tools/mcp-connector .

Licensed under Apache-2.0. See LICENSE.
