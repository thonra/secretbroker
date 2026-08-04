# CLAUDE.md snippet — credential handling via SecretBroker

Paste the block below into a project's `CLAUDE.md` (or your user-level `~/.claude/CLAUDE.md`)
to make agents route all credential use through SecretBroker.

> Note: if the `secretbroker` MCP server is connected, agents already receive equivalent guidance
> automatically (via the server's `initialize.instructions`). This snippet is for reinforcing the
> convention, or for skills that use the CLI (`secretbroker`) over Bash rather than MCP.

---

```markdown
## Credentials

Never hardcode secrets, read plaintext tokens from env/files, or ask the user to paste a
token/cookie. Route authenticated requests through SecretBroker. Treat approved commands as trusted:
they can read injected plaintext. Treat returned state-file paths and proxy tokens as short-lived
bearer capabilities.

A "scope" is the exact host you are calling, e.g. `api.github.com`, `api.bilibili.com`.

- **MCP tools** (preferred): `sb_list_scopes` to discover available scopes; `sb_exec` to run a
  trusted command (curl, etc.) with the credential injected; `sb_get_state_file` for a Playwright
  storageState / cookie-jar file; `sb_grant` for a scope-locked proxy endpoint when hitting one
  host repeatedly.
- **CLI** (if no MCP): `secretbroker scopes` to list; `secretbroker exec --scope <host> -- <cmd>` to run
  with injection; `secretbroker state --scope <host> --format playwright` for a file;
  `secretbroker grant --scope <host>` for a proxy endpoint + token.

A request may prompt the user to approve it (Touch ID) — expected; just wait. If you get
`SCOPE_NOT_FOUND`, that domain has no stored credential: tell the user to
`secretbroker import --scope <host>` (browser cookies) or `secretbroker add` (a manual token) instead
of hardcoding or faking one.
```
