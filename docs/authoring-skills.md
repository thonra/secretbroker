# Writing a skill or tool that uses SecretBroker

> This is also served at runtime as the MCP resource **`secretbroker://authoring`** — a connected
> agent can `resources/read` it on demand, even from an unrelated project.

## Mental model (the one thing to get right)

Do **not** fetch a secret and store it. Delegate the authenticated action to SecretBroker, which
injects the credential into an approved process or creates a short-lived capability. This design
reduces routine plaintext handling; it does not make the approved process or returned file safe.

**Never:** hardcode tokens, read plaintext from env/files, or ask the user to paste a token.

## The request key: scope

`scope` = the exact host you are calling (`api.github.com`, `api.bilibili.com`). It's how
SecretBroker finds the right credential. Discover what exists with `sb_list_scopes`.

## Pick the right tool

| You want to… | Use | Notes |
|---|---|---|
| Run a trusted command with auth (curl, a script) | `sb_exec` | Returns redacted stdout/stderr and exit status. `env_name` injects the token under the names your tool reads. |
| Drive a trusted browser process | `sb_get_state_file` | Returns a path to plaintext `storageState` or cookie-jar material. |
| Call one host many times | `sb_grant` | Returns a scope-locked proxy endpoint and short-lived bearer token. |
| The scope you need is missing | `sb_request_scope` | Asks the user to import their browser login (Touch ID, shows which cookies); you get only the names. |

## Extras you may need

- **`account`** — when several credentials exist for one host (e.g. two accounts), pass
  `account=<name>` to pick one.
- **Approval** — a request may prompt the user (Touch ID). Just wait for the result.
- **`SCOPE_NOT_FOUND`** — no credential exists for that domain. Call **`sb_request_scope`** to ask
  the user to import their browser login for it: it always prompts them (Touch ID), shows them
  exactly which cookies would be imported, and on success returns only the cookie **names** to you
  (never values). Never fabricate or hardcode a credential.

## Worked example (MCP)

A skill step that calls the bilibili API with the user's logged-in session:

```json
sb_exec { "scope": "api.bilibili.com",
          "command": ["curl","-s","https://api.bilibili.com/x/web-interface/nav"] }
```

The user's current cookies are injected into curl. SecretBroker removes exact known credential values
from MCP output, but the command can still encode or exfiltrate them. Use only commands you trust.

## Bash-only skills (no MCP)

The CLI injects into the child process. That process can read the secret and can print it:

```bash
secretbroker exec --scope api.github.com -- curl -s https://api.github.com/user
secretbroker exec --scope api.openai.com --env OPENAI_API_KEY -- python gen.py
secretbroker git  --scope github.com -- clone https://github.com/org/repo.git
```

## Checklist for a credential-using skill

- [ ] No secret literal, no `os.environ["...TOKEN"]` read of a real token, no "paste your key" prompt.
- [ ] Every authenticated call goes through `sb_exec` / `sb_get_state_file` / `sb_grant`.
- [ ] `scope` is the host you actually call.
- [ ] On `SCOPE_NOT_FOUND`, you instruct the user to add the credential — you don't work around it.
- [ ] The approved command and every state-file consumer are trusted with plaintext credentials.
