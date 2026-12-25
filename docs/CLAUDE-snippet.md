# CLAUDE.md snippet — credential handling via SecretBroker

Paste this block into a project's `CLAUDE.md`, or into
`~/.claude/CLAUDE.md`, to route credential use through SecretBroker.

If the `secretbroker` MCP server is connected, agents already receive equivalent
guidance through `initialize.instructions`. Use this snippet to reinforce that
guidance or for skills that call the CLI from Bash.

---

```markdown
## Credentials

Never hardcode secrets, read plaintext credentials from environment variables
or files, or ask the user to paste a credential. Route authenticated requests
through SecretBroker. Approved commands can read injected plaintext, so use only
trusted commands. Treat state-file paths and proxy tokens as short-lived bearer
capabilities.

Use the destination host as the scope. Add a path prefix to narrow it when
appropriate.

- **MCP tools** (preferred): `sb_list_scopes` discovers scopes; `sb_exec` gives
  curl a private cookie jar or injects a Secret through environment variables
  (pass `credentials` when one command needs several Secrets);
  `sb_get_state_file` creates a Playwright state or cookie-jar file; `sb_grant`
  returns a local endpoint and proxy token. Send the HTTP request separately
  with `X-SecretBroker-Token` and treat upstream response data as sensitive.
- **CLI** (without MCP): use `secretbroker scopes`, `secretbroker exec`,
  `secretbroker state`, and `secretbroker grant` for the same operations.

`exec -- curl` authenticates automatically only with a Cookie credential. It
does not convert an injected Secret into an `Authorization` header. Use `grant`
for Bearer or custom-header HTTP authentication.

A request may prompt for Touch ID or the account password. For an on-demand
provider, SecretBroker first tries Credential and optional Parse privately; it
opens Terminal for Sign-in and retries only when needed. An External Secret may
load from a remote store and open Terminal if its approved Loader requests
authentication. Keep the original call pending and wait. Do not ask for the
resulting value, invoke either Loader yourself, or retry in parallel.
SecretBroker resumes the approved operation. If
you receive `SCOPE_NOT_FOUND`, ask the user to run
`secretbroker import --scope <host>` for browser cookies or `secretbroker add`
to enter a Secret. Never hardcode or fabricate a credential.
```
