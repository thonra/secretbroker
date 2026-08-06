# Write a skill or tool that uses SecretBroker

This guide is also available at runtime as the MCP resource
`secretbroker://authoring`. A connected agent can read it from any project.

## Mental model

Do not fetch and store a secret. Ask SecretBroker to perform the authenticated
operation. It injects the credential into an approved process or creates a
short-lived capability. This reduces routine plaintext handling, but it does
not make an approved process or returned file safe.

Never hardcode a secret, read plaintext credentials from environment variables
or files, or ask the user to paste a credential.

## The request key: scope

`scope` is the exact host you are calling, such as `api.github.com`. SecretBroker
uses it to select a credential. Call `sb_list_scopes` to discover available
scopes.

## Pick the right tool

| You want to… | Use | Notes |
|---|---|---|
| Run a trusted authenticated command | `sb_exec` | Cookies reach curl through a private jar. Secrets enter environment variables named by `env_name`; `sb_exec` does not construct HTTP authentication headers. |
| Drive a trusted browser process | `sb_get_state_file` | Returns a path to plaintext `storageState` or cookie-jar material. |
| Send HTTP requests with automatic header injection | `sb_grant` | Returns a scope-locked proxy endpoint and short-lived bearer token. The proxy adds the configured authentication header. |
| The scope you need is missing | `sb_request_scope` | Asks the user to authenticate and import their browser login; it shows the cookie names, and you get only those names. |

## Extras you may need

- **`account`** — when several credentials exist for one host, pass
  `account=<name>` to select one.
- **Approval** — a request may prompt the user for Touch ID or their account
  password. Wait for the result.
- **Command providers** — an `sb_exec` or `sb_grant` call first attempts
  Credential and optional Parse privately. If Sign-in is needed, the same call
  may open Terminal, run Sign-in, and retry Credential and Parse. Keep the tool
  call pending and wait.
  Do not ask for the resulting value, invoke the provider yourself, or retry in
  parallel; SecretBroker resumes the approved operation automatically.
- **External Secrets** — a scope may load a long-lived value from a remote
  store through a selected reusable Loader before `sb_exec` or `sb_grant`
  continues. Keep the original call pending.
  The daemon shares one load across concurrent requests. Terminal may open if
  the approved Loader requests authentication. Do not invoke the Loader, inspect
  its reference, ask for its value, or retry the tool in parallel.
- **`SCOPE_NOT_FOUND`** — no credential matches the domain. Call
  `sb_request_scope` to ask the user to import a browser login. The user sees and
  approves the cookie names; the tool returns names, never values.

## Worked example (MCP)

A skill step that calls the bilibili API with the user's logged-in session:

```json
sb_exec { "scope": "api.bilibili.com",
          "command": ["curl","-s","https://api.bilibili.com/x/web-interface/nav"] }
```

SecretBroker injects the user's current cookies into curl. It removes exact
known credential values from MCP output, but the command can still encode or
exfiltrate them. Use only commands you trust.

## Bash-only skills (no MCP)

The CLI injects credentials into the child process. Use bare curl only with a
Cookie credential; Secret-backed commands must read an injected environment
variable themselves:

```bash
# Cookie credential: SecretBroker adds a private cookie jar to curl.
secretbroker exec --scope github.com -- curl -s https://github.com/notifications

# Secret credential: Python reads OPENAI_API_KEY from its environment.
secretbroker exec --scope api.openai.com --env OPENAI_API_KEY -- python gen.py

secretbroker git  --scope github.com -- clone https://github.com/org/repo.git
```

For Bearer or custom-header HTTP authentication, use `sb_grant` or
`secretbroker grant`. `exec -- curl` does not add an authentication header for a
Secret.

## Checklist for a credential-using skill

- [ ] No secret literal, plaintext credential read, or "paste your key" prompt.
- [ ] Every authenticated call goes through `sb_exec` / `sb_get_state_file` / `sb_grant`.
- [ ] `scope` is the host you actually call.
- [ ] Bare curl uses a Cookie credential; Secret-backed HTTP calls use `grant`
      or a trusted command that reads the injected environment variable.
- [ ] On `SCOPE_NOT_FOUND`, instruct the user to add the credential; do not work around it.
- [ ] If Terminal opens for a provider or External Secret, you wait for the original tool call and
      never ask the user to paste its result.
- [ ] The approved command and every state-file consumer are trusted with plaintext credentials.
