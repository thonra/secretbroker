# CLAUDE.md snippet — credential handling via KeyBroker

Paste the block below into a project's `CLAUDE.md` (or your user-level `~/.claude/CLAUDE.md`)
to make agents route all credential use through KeyBroker.

> Note: if the `keybroker` MCP server is connected, agents already receive equivalent guidance
> automatically (via the server's `initialize.instructions`). This snippet is for reinforcing the
> convention, or for skills that use the CLI (`keybroker`) over Bash rather than MCP.

---

```markdown
## Credentials

Never hardcode secrets, read plaintext tokens from env/files, or ask the user to paste a
token/cookie. Route authenticated requests through KeyBroker. Treat approved commands as trusted:
they can read injected plaintext. Treat returned state-file paths and proxy tokens as short-lived
bearer capabilities.

A "scope" is the exact host you are calling, e.g. `api.github.com`, `api.bilibili.com`.

- **MCP tools** (preferred): `kb_list_scopes` to discover available scopes; `kb_exec` to run a
  trusted command (curl, etc.) with the credential injected; `kb_get_state_file` for a Playwright
  storageState / cookie-jar file; `kb_grant` for a scope-locked proxy endpoint when hitting one
  host repeatedly.
- **CLI** (if no MCP): `keybroker scopes` to list; `keybroker exec --scope <host> -- <cmd>` to run
  with injection; `keybroker state --scope <host> --format playwright` for a file;
  `keybroker grant --scope <host>` for a proxy endpoint + token.

A request may prompt the user to approve it (Touch ID) — expected; just wait. If you get
`SCOPE_NOT_FOUND`, that domain has no stored credential: tell the user to
`keybroker import --scope <host>` (browser cookies) or `keybroker add` (a manual token) instead
of hardcoding or faking one.
```
