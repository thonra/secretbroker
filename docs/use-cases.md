# Use Cases

Use the exact destination host as the scope. SecretBroker injects credentials into approved operations, but approved commands and state-file consumers can access plaintext. Treat them as trusted code.

In an `exec` command, `--` ends SecretBroker options and starts the child argv:

```text
secretbroker exec [broker options] -- [child command and arguments]
```

Cookie credentials authenticate bare curl commands through a private cookie
jar. Secret credentials enter environment variables; `exec` does not turn them
into HTTP headers. Use an environment-aware CLI or SDK, or use `grant` for
automatic Bearer and custom-header injection.

## Bearer authentication

Store the secret once:

```bash
secretbroker add --name github \
  --scope api.github.com \
  --env-name GH_TOKEN
```

Run a trusted CLI that reads the configured variable:

```bash
secretbroker exec --scope api.github.com -- gh api user
```

Or call `sb_exec` through MCP with these arguments:

```json
{
  "scope": "api.github.com",
  "command": ["gh", "api", "user"],
  "env_name": "GH_TOKEN"
}
```

For automatic HTTP header injection, use a reverse-proxy grant. A direct `exec`
request injects the secret through environment variables; it does not add a
Bearer header to arbitrary commands.

## Tool-specific environment variable

Many SDKs read a fixed variable such as `OPENAI_API_KEY`.

```bash
secretbroker add --name openai \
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

## One command that needs several tokens

A deployment script may read one token for GitHub and another for a package
registry. Name both; you approve them together.

```bash
secretbroker exec \
  --credential api.github.com --env GH_TOKEN \
  --credential registry.npmjs.org --env NPM_TOKEN \
  -- ./deploy.sh
```

Through MCP, call `sb_exec` with these arguments:

```json
{
  "credentials": [
    {"scope": "api.github.com", "env_name": "GH_TOKEN"},
    {"scope": "registry.npmjs.org", "env_name": "NPM_TOKEN"}
  ],
  "command": ["./deploy.sh"]
}
```

See [several credentials for one command](guide.md#several-credentials-for-one-command)
for the rules.

## Long-lived secret in a remote secret manager

Use an External Secret when AWS Secrets Manager, 1Password, Vault, or a custom
wrapped-encryption service remains the source of truth. First open **Loaders**
and create a reusable AWS Loader that runs:

```bash
/opt/homebrew/bin/aws secretsmanager get-secret-value \
  --secret-id "$SECRETBROKER_EXTERNAL_REFERENCE" \
  --query SecretString --output text
```

If `SecretString` is a JSON object, set the Loader's default Parse command to
`/opt/homebrew/bin/jq -er .api_key`. Then choose **Add → Connect an External
Secret**, select that Loader, and set Reference to the AWS secret name or ARN.
Multiple AWS secrets can select the same Loader. For 1Password, create a Loader
that runs `/opt/homebrew/bin/op read "$SECRETBROKER_EXTERNAL_REFERENCE"`, then
use an `op://vault/item/field` reference on each External Secret.

SecretBroker does not implement either provider API. It runs the selected code,
validates Loader → Parse output, and caches the final value only in daemon
memory. Interpreter-based loaders automatically bind their primary script or
JAR by content hash; list extra code inputs under **Bound artifacts**. After
setup, callers use the same scope-based operation as a local Secret:

```bash
secretbroker exec --scope api.service.example -- printenv SERVICE_TOKEN
```

MCP callers use `sb_exec` or `sb_grant` without knowing whether the selected
credential is local or external. The tool call remains pending while the daemon
loads. If the Loader returns exit 20, the app may open Terminal for the approved
authentication operation; the agent waits and never receives the loaded value.

Use an External Secret for a reusable, remotely stored value. Use an On-demand
Command Provider when a CLI login or exchange creates a short-lived value for
one approved operation.

## Short-lived secret from a CLI login

Register an on-demand provider instead of copying a temporary secret into the
vault:

```bash
secretbroker provider add \
  --name cloud-session \
  --scope api.cloud.example \
  --env-name CLOUD_TOKEN \
  --sign-in "/opt/homebrew/bin/cloudctl login" \
  --credential "/opt/homebrew/bin/cloudctl token print --json" \
  --parse "/opt/homebrew/bin/jq -er .access_token"
```

Then use it like a vault-backed Secret:

```bash
secretbroker exec --scope api.cloud.example -- /opt/homebrew/bin/cloudctl account show
```

If the current CLI session is valid, Credential completes without opening a
window. Otherwise SecretBroker opens Terminal for `cloudctl login`, obtains the
secret privately, and resumes the original command. Add `--parse` when
Credential returns structured output such as JSON. In the app, **Test Command**
runs Credential → Parse and any required Sign-in fallback before you save the
provider. MCP `sb_exec` and `sb_grant` use the same flow: the agent waits but
never receives the secret.

The provider commands run as the current user and are not sandboxed. Use an
explicit shell only when needed, keep scopes narrow, and treat every configured
executable as trusted code.

## Custom API-key header

Use a custom header for proxy requests:

```bash
secretbroker add --name service \
  --scope api.service.example \
  --header X-API-Key
```

The reverse proxy injects `X-API-Key: <value>` instead of a bearer authorization header.

## One secret for several hosts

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

Because the selected credential contains cookies, SecretBroker adds a private
`--cookie <jar-path>` argument to curl. The live source reflects refreshed
browser cookies on the next request.

## Browser automation

Create short-lived Playwright state:

```bash
STATE_PATH=$(secretbroker state --scope .example.com --format playwright)
```

Pass the path to a trusted browser process. To release the file early, use the
[JSON state receipt](guide.md#create-browser-state) to get the grant ID.

## Many requests to one host

Create a proxy grant:

```bash
secretbroker grant --scope api.github.com --max-uses 100 --ttl 5m --json
```

Send each request to the loopback endpoint with the returned proxy token in
`X-SecretBroker-Token`. The token authorizes that local proxy only. See
[proxy usage](guide.md#use-the-reverse-proxy) for request syntax and limits.

## Protected download with browser cookies

Import the browser session that protects the download:

```bash
secretbroker import --scope downloads.example.com --browser chrome --profile Default
```

Then run curl with the generated cookie jar:

```bash
secretbroker exec --scope downloads.example.com -- \
  curl --fail --location \
  --output artifact.zip \
  https://downloads.example.com/releases/artifact.zip
```

Direct `exec` uses curl's redirect behavior. Review cross-origin redirects before
approving `--location`.

For a Bearer or custom-header Secret, create a one-use proxy grant instead:

```bash
secretbroker grant --scope downloads.example.com --max-uses 1 --ttl 2m --json

curl --fail \
  --header "X-SecretBroker-Token: <proxy-token>" \
  --output artifact.zip \
  "<endpoint>/releases/artifact.zip"
```

Replace `<endpoint>` and `<proxy-token>` with the values returned by `grant`.
The proxy injects the upstream authentication header and does not follow
redirects automatically.

## Git over HTTPS

```bash
secretbroker add --name github-git --scope github.com
secretbroker git --scope github.com -- \
  clone https://github.com/owner/private-repository.git
```

The approval displays the complete Git command. For an existing repository it also lists the remotes and the hooks the command can run. See [Git over HTTPS](guide.md#run-git-over-https).

## Human reveal and copy

Use the menu-bar credential manager. Reveal and copy require user authentication, and copied values clear after 30 seconds when unchanged.

The [raw CLI operation](interface-contract.md#raw) is disabled by default and
writes plaintext to stdout when enabled and authenticated.

## Rotating browser sessions

Live import stores the browser and profile reference:

```bash
secretbroker import --scope .example.com
```

When the site rotates cookies, the next approved operation reads the current database. If the session expires, sign in again in the same profile. Use `--snapshot` only when you need a fixed point-in-time copy.

## Scheduled jobs with interactive approval

Credentials added through the supported flows are sensitive, so an `auto`
policy falls back to `each-time`. A recurring job can reuse a matching
approval during a configured window:

```bash
secretbroker policy set logs.example.internal \
  --client com.secretbroker.cli \
  --mode window \
  --window 5m
```

On the first matching request, choose the configured duration in **Approval
Reuse**, then approve. Later matching requests can issue new grants until
the [approval window](guide.md#approval-mode) expires.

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
| One trusted CLI or SDK invocation | `exec` / `sb_exec` | The process can read and expose injected cookies or environment variables |
| Browser automation state | `state` / `sb_get_state_file` | Returned path points to plaintext material |
| HTTP calls with broker-injected authentication headers | `grant` / `sb_grant` | Proxy token is a short-lived bearer capability |
| Human inspection | App reveal/copy | Plaintext reaches the UI or clipboard |
| Raw scripting | `get --raw` | Disabled by default and intentionally high risk |
