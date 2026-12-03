# Releasing SecretBroker for macOS

SecretBroker releases are universal ZIP archives for macOS 13 or later. The
archive contains `SecretBroker.app` and a sibling `bin/` directory with
`secretbroker`, `secretbrokerd`, and `secretbroker-mcp`. Each executable contains
both Apple Silicon (`arm64`) and Intel (`x86_64`) slices built with SwiftPM.
The app carries the same three tools in `Contents/Helpers`. The signing scripts
sign the helpers before signing the app and copy their signed bytes to `bin/`.
The independent verification checks the app's nested signatures and compares
each embedded tool with its verified standalone copy. The app installs the
tools on first open and runs the daemon from the installed support directory.
See the [installation guide](guide.md#install-the-release-app).

Each GitHub release has these three assets.

| Asset | Contents |
| --- | --- |
| `SecretBroker-<version>-macOS.zip` | Developer ID-signed app and tools |
| `SecretBroker-<version>-macOS.zip.sha256` | SHA-256 of the final ZIP |
| `SecretBroker-<version>-notarization.json` | Apple's log for the signed ZIP submitted before stapling |

Apple scans the signed ZIP and creates online tickets for its code. The workflow
requires an `Accepted` result and checks that the log's SHA-256 matches the submitted
ZIP. It staples the app ticket and creates a fresh distribution ZIP. The
standalone tools use Apple's online tickets. The hash in the Apple log therefore
covers a different ZIP from the public checksum. [Apple's notarization workflow](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow)

## First-time repository setup

Configure these controls in `thonra/secretbroker` after merging the workflow.

1. Protect `main` with required pull requests and the CI `build-and-test`
   check. Restrict direct pushes and block force pushes and deletion. A sole
   maintainer can leave the required approval count at zero and review changes
   before merging. Require independent review when another authorized
   maintainer can review. Keep Actions' default workflow token permissions
   read-only. Disable write tokens and secrets for fork pull requests.
2. Create the `release-signing` and `release-publish` Actions environments.
   In each, choose **Selected branches and tags**, add a **tag** rule for
   `v*`, set required reviewers, and disable administrator bypass. Also add a
   **branch** rule for `main` to `release-signing` for the manual verification
   workflow. Keep `release-publish` limited to tags and free of Apple
   credentials.
3. With one maintainer, add that account as a required reviewer and leave
   **Prevent self-review** off so the maintainer can approve through **Review
   deployments**. Turn it on when another authorized reviewer can approve.
   The signing reviewer should confirm the workflow, ref and commit that
   passed the source gate. The publishing reviewer should confirm verification
   passed for the same run.
4. Set the credentials below and set the repository Actions variable
   `RELEASE_APPLE_TEAM_ID` to the public 10-character Apple Developer Team ID.
   Run [manual signing verification](#verify-signing-on-github) before enabling
   tag releases.
5. Create two active tag rulesets for `v*`. Restrict creation in the first
   ruleset to the smallest available release-maintainer role or allowlist. On
   a personal repository, use the repository administrator role if named teams
   are unavailable. Restrict updates and deletions in the second ruleset with
   no bypass actors. Confirm both rulesets apply before creating a release tag.
6. Enable **Release immutability** in the repository's general settings.
   Immutability protects the tag and assets when the draft is published. Drafts
   remain editable during upload and recovery.
7. Set the repository Actions variable `RELEASE_ENABLED` to `true` after
   checking all controls. Clear it to pause new tag releases.

[GitHub tag rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/creating-rulesets-for-a-repository) · [Protection rules for environments](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments) · [Immutable releases](https://docs.github.com/en/repositories/releasing-projects-on-github/managing-releases-in-a-repository#preventing-changes-to-releases)

The Release workflow runs only on tag pushes in the target repository. It
checks protection, the stable version format, the event commit and the tag's
ancestry on `main`. The tagged release tooling must match the current tooling
on `main`. Build and verification use read-only tokens. The signing job uses
the protected signing environment on a GitHub-hosted runner and deletes the
temporary keychain and certificate export before it uploads files. Publishing
uses a separate environment and a `contents: write` workflow token. It
downloads only the artifact ID from the verification job of that run.

## Configure and rotate credentials

Use the **Environment secrets** for `release-signing`.

| Name | Source |
| --- | --- |
| `CSC_LINK` | Base64 of the password-protected Developer ID Application `.p12` with its private key |
| `CSC_KEY_PASSWORD` | Password protecting the `.p12` export |
| `APPLE_API_KEY_BASE64` | Base64 of the App Store Connect Team API key `.p8` |
| `APPLE_API_KEY_ID` | Key ID for that Team API key |
| `APPLE_API_ISSUER` | Issuer UUID for the App Store Connect Team API key |

These names and formats match the public Orca fork signing script. For
`CSC_LINK`, supply the base64 bytes of the `.p12` file. The signing job rejects
URLs, paths, and data URIs. It selects the identity for `RELEASE_APPLE_TEAM_ID`
from its temporary keychain. If the export omits the Developer ID G2
intermediate, it checks the bundled public Apple certificate against the
pinned SHA-256 and system trust before importing it. Use a **Team** key
authorized for notarization for the same Apple team. `notarytool` stores the
validated profile in the temporary keychain after reading the temporary
`.p8` file. The signing step removes the export, key file, and keychain.
[Orca fork signing script](https://github.com/thonra/orca/blob/6ce59fb6b341c1aef8fe36c7824e702e23779870/config/scripts/desktop-distribution/macos/fork-mac-release-signing.sh) · [Apple PKI](https://www.apple.com/certificateauthority/) · [Apple Team API notarization](https://developer.apple.com/documentation/technotes/tn3147-migrating-to-the-latest-notarization-tool)

GitHub's secrets API exposes names and metadata only. To reuse the same
credentials, obtain the original files and values from your secure store and
enter them separately in the target repository's `release-signing`
environment. On a trusted macOS terminal, pipe each file as base64 into
GitHub CLI.

```bash
/usr/bin/base64 -i /secure/path/developer-id.p12 |
  gh secret set CSC_LINK --env release-signing --repo thonra/secretbroker
/usr/bin/base64 -i /secure/path/AuthKey_EXAMPLE.p8 |
  gh secret set APPLE_API_KEY_BASE64 --env release-signing --repo thonra/secretbroker
```

Use the GitHub UI or `gh secret set NAME --env release-signing --repo thonra/secretbroker`
with its prompt for the other values. Keep these values out of repository-wide
and organization-wide Actions secrets visible to SecretBroker. Remove any
legacy copies scoped to this repository after confirming the replacement
environment. The fork requires no workflow, token, or bridge to supply
SecretBroker secrets.
[GitHub runner keychains](https://docs.github.com/en/actions/how-tos/deploy/deploy-to-third-party-platforms/sign-xcode-applications) · [GitHub Actions secrets API](https://docs.github.com/en/rest/actions/secrets)

Before expiration, issue a replacement Developer ID Application certificate,
export its `.p12`, and update both export secrets together. To rotate the API
key, replace the `.p8`, Key ID and issuer as a set. Run manual signing
verification before the next production tag and revoke the retired key after
any other authorized users have migrated. For suspected exposure, pause
releases, cancel active signing runs, and revoke the affected Apple credential
before provisioning its replacement. A team change also requires updating
`RELEASE_APPLE_TEAM_ID`.

## Verify signing on GitHub

After the workflow is on protected `main` and `release-signing` is configured,
open **Actions → Verify macOS Signing → Run workflow** and select `main`.
Enter a numeric test bundle version in `MAJOR.MINOR.PATCH` format, such as
`0.0.1`. You can also start the same workflow with GitHub CLI.

```bash
gh workflow run release-rehearsal.yml --repo thonra/secretbroker --ref main -f version=0.0.1
```

Open the resulting run. Once the protected-source check passes, review the
requested commit and version and approve **release-signing** through **Review
deployments**. The runner builds, signs, notarizes, staples, and checks the
final ZIP using the release scripts. It deletes the temporary credentials
before running the distribution checks. Record the run URL and the summary's
verified commit, test version, and ZIP SHA-256. The signing log also reports
Apple's submission ID. The runner removes the test ZIP after verification
and leaves only logs and summary evidence. The workflow uses read-only
permissions and requires no version tag or `RELEASE_ENABLED` variable.

## Rehearse and validate

Run the same certificate-free packaging rehearsal used in CI from a supported
Xcode installation.

```bash
./release.sh --dry-run 0.1.1
```

The rehearsal compiles both architectures, signs ad hoc, and reopens the ZIP to
check the bundle, Mach-O slices, and signatures. It uses a temporary directory
and makes no Apple or GitHub release requests. CI also runs
`python3 scripts/test-first-launch.py`, which launches a release-shaped debug
bundle using ad-hoc signatures and a synthetic vault in a temporary directory.

For an authorized local signing test, use your local Developer ID Application
identity and a `notarytool` profile for the same Apple team.

```bash
xcrun notarytool store-credentials secretbroker-local \
  --key /secure/path/AuthKey_EXAMPLE.p8 --key-id ABCDEF1234 \
  --issuer 00000000-0000-0000-0000-000000000000
SECRETBROKER_SIGNING_IDENTITY='Developer ID Application: Example (ABCDE12345)' \
SECRETBROKER_RELEASE_TEAM_ID=ABCDE12345 \
SECRETBROKER_NOTARY_PROFILE=secretbroker-local \
  ./release.sh 0.1.1
```

This uses Apple's live signing and notarization services and writes verified
files under `dist/`. It does not publish anything to GitHub. To verify
downloaded public assets on a clean Mac, place all three assets in one
directory. Get the expected Team ID through a trusted maintainer channel.

```bash
SECRETBROKER_RELEASE_TEAM_ID=ABCDE12345 ./release.sh --verify 0.1.1 /path/to/downloads
```

Verification checks the published hash, app version, executable set, both
architectures, Developer ID team and identifiers, hardened runtime and secure
timestamps. It validates the app staple and assesses the app with
`syspolicy_check distribution` on macOS 14 or later, or `spctl` on macOS 13.
It checks standalone tool notarization online with `codesign`.

After the protected signing rehearsal passes, test the verified Developer ID
build in a disposable macOS account. Extract only the app, move it to
`~/Applications`, open it and run the installed CLI's `status` command. Quit
and reopen it, then repeat with a v0.1.0 install in the disposable account to
check the existing CLI and MCP paths. Use synthetic credentials for any vault
checks and confirm the menu-bar credential and approval windows open.

## Publish a version

1. Confirm CI passed on the reviewed `main` commit. Choose a new stable version
   like `v0.1.0`. The version after `v` becomes the app's version.
2. As an authorized tag creator, create and push the annotated tag on that
   commit. Push one tag at a time.

   ```bash
   git fetch --no-tags origin main
   git tag -a v0.1.0 FETCH_HEAD -m 'SecretBroker 0.1.0'
   git push origin refs/tags/v0.1.0
   ```

3. Follow the **Release** run for the tag. Review the signing deployment after
   the source and build checks pass. Review the publishing deployment after
   verification succeeds. The publisher uploads the three files to a draft,
   compares their GitHub-reported hashes against the verified bytes, and
   publishes the draft only when the set is complete.
4. Check that the release is public and immutable and that all three assets
   are present. Download and verify them using the command above.

## Recover a failed release

- If the workflow rejects the tag, inspect its protection, commit, ancestry,
  and the current release tooling. Leave existing tags in place. When a code
  change is needed, merge it and use a new version tag.
- For signing failures, confirm the export's private key, password, Team ID
  and certificate validity. For Apple failures, use the submission ID printed
  by CI with `xcrun notarytool info <id> --keychain-profile <profile>` or
  `xcrun notarytool log <id> --keychain-profile <profile>`. A polling timeout
  can leave the submission running at Apple. Correct the cause before rerunning
  the failed jobs.
- If only publishing failed, rerun the failed job in the same workflow run
  while its verified artifact remains available. The workflow recognizes its
  own draft by the run, commit, and ZIP hash recorded in the release notes,
  reuses matching uploaded assets, and adds missing files. An existing public
  release is left intact.
- If a draft contains incomplete, foreign, or mismatched assets, publishing
  stops. A maintainer should inspect the draft, its provenance, and the verified
  bytes. For a draft owned by this workflow, remove only a confirmed failed
  upload placeholder before retrying. If the verified artifact expired or a
  rebuild produced different bytes, reconcile or remove the unpublished draft
  explicitly before retrying. A published release that needs corrections
  requires a new version.

[GitHub secure workflow guidance](https://docs.github.com/en/actions/reference/security/secure-use)
