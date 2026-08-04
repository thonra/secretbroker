# Use Cases

Use the exact destination host as the scope. SecretBroker injects credentials into approved operations, but approved commands and state-file consumers can access plaintext. Treat them as trusted code.

## Bearer-token API

Add the token once:

```bash
secretbroker add --name github \
  --type token \
  --scope api.github.com \
  --env-name GH_TOKEN
```

Run a trusted CLI that reads the configured variable:

```bash
secretbroker exec --scope api.github.com -- gh api user
```

Or through MCP:

```json
{
  "scope": "api.github.com",
  "command": ["gh", "api", "user"],
  "env_name": "GH_TOKEN"
}
```

For automatic HTTP header injection, use a reverse-proxy grant. A direct `exec` request provides tokens through environment variables; it does not add a bearer header to arbitrary commands.

## Tool-specific environment variable

Many SDKs read a fixed variable such as `OPENAI_API_KEY`.

```bash
secretbroker add --name openai \
  --type token \
  --scope api.openai.com \
  --env-name OPENAI_API_KEY

secretbroker exec --scope api.openai.com --env OPENAI_API_KEY -- \
  python3 generate.py
```

One credential may define several names:

```bash
secretbroker add --name llm \
  --scope api.openai.com \
  --env-name OPENAI_API_KEY,OPENAI_TOKEN
```

## Custom API-key header

Use a custom header for proxy requests:

```bash
secretbroker add --name service \
  --type api-key \
  --scope api.service.example \
  --header X-API-Key
```

The reverse proxy injects `X-API-Key: <value>` instead of a bearer authorization header.

## One token for several hosts

```bash
secretbroker add --name llm \
  --scope api.openai.com \
  --scope oai.azure.com
```

Keep this list narrow. Each added scope expands where the credential may be requested.

## Shared credential across trusted clients

Store one credential and define policies per daemon-verified code identifier:

```bash
secretbroker policy set api.example.com --client com.secretbroker.cli --mode each-time
secretbroker policy set api.example.com --client com.secretbroker.mcp --mode window --window 5m
```

Self-reported labels improve approval and audit readability but never select a
policy or authenticate a caller.

## Browser-authenticated site

Import a live browser profile:

```bash
secretbroker import --scope .github.com --browser chrome --profile Default
```

Then run a cookie-aware command:

```bash
secretbroker exec --scope github.com -- \
  curl --fail --silent https://github.com/notifications
```

The live source reflects refreshed browser cookies on the next request.

## Browser automation

Create short-lived Playwright state:

```bash
STATE_PATH=$(secretbroker state --scope .example.com --format playwright)
```

Use the path in a trusted automation process and release or revoke it as soon as possible. The state currently contains cookies but not localStorage.

## Many requests to one host

Create a proxy grant:

```bash
secretbroker grant --scope api.github.com --max-uses 100 --ttl 5m --json
```

Send each request to the returned loopback endpoint with the returned `X-SecretBroker-Token`. The proxy fixes the upstream origin and refuses expired or exhausted grants.

This mode avoids giving the caller a token value directly, but the proxy token is still a short-lived bearer capability.

## Protected download

```bash
secretbroker exec --scope downloads.example.com -- \
  curl --fail --location \
  --output artifact.zip \
  https://downloads.example.com/releases/artifact.zip
```

SecretBroker's reverse proxy does not follow redirects automatically. Direct `exec` uses the selected command's redirect behavior, so review cross-origin redirects before approving a download.

## Git over HTTPS

```bash
secretbroker add --name github-git --type token --scope github.com
secretbroker git --scope github.com -- \
  clone https://github.com/owner/private-repository.git
```

The Git wrapper uses `GIT_ASKPASS` and disables interactive credential helpers.

## Human reveal and copy

Use the menu-bar credential manager. Reveal and copy require user authentication, and copied values clear after 30 seconds when unchanged.

Raw CLI access is disabled by default. A release build can enable it with
`SECRETBROKER_ALLOW_RAW=1`, but every request still requires a trusted signed caller
and fresh daemon-side user authentication. Raw output writes plaintext to
standard output and records the exposure in the audit log.

## Rotating browser sessions

Live import stores the browser and profile reference:

```bash
secretbroker import --scope .example.com
```

When the site rotates cookies, the next approved operation reads the current database. If the session expires, sign in again in the same profile. Use `--snapshot` only when you need a fixed point-in-time copy.

## Scheduled jobs with interactive approval

SecretBroker currently marks every credential as sensitive, so it downgrades
`auto` policies to `each-time`. Unattended credential release is therefore not
available.

A bounded recurring job can reuse an identical approval during a short window:

```bash
secretbroker policy set logs.example.internal \
  --client com.secretbroker.cli \
  --mode window \
  --window 5m
```

The first matching request prompts the user. Later requests during the window
must use the same signed CLI build, scope, credential content, delivery mode,
and operation summary. Self-reported labels do not select the policy or isolate
individual jobs.

## Multiple accounts on one site

```bash
secretbroker import --scope .example.com --profile Default --name personal
secretbroker import --scope .example.com --profile "Profile 1" --name work

secretbroker exec --scope api.example.com --account work -- \
  curl --fail --silent https://api.example.com/me
```

Without `--account`, SecretBroker rejects an ambiguous match.

## Choosing a mode

| Need | Mode | Main limitation |
|---|---|---|
| One command or API call | `exec` / `sb_exec` | Approved process can read and expose injected values |
| Browser automation state | `state` / `sb_get_state_file` | Returned path points to plaintext material |
| Many calls to one origin | `grant` / `sb_grant` | Proxy token is a short-lived bearer capability |
| Human inspection | App reveal/copy | Plaintext reaches the UI or clipboard |
| Raw scripting | `get --raw` | Disabled by default and intentionally high risk |
