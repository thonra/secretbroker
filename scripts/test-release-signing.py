#!/usr/bin/env python3
"""Exercise release gates and credential handling with inert fixtures."""
import base64
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SECRET_NAMES = {
    "CSC_LINK", "CSC_KEY_PASSWORD", "APPLE_API_KEY_BASE64", "APPLE_API_KEY_ID", "APPLE_API_ISSUER"
}
FAKE_TOOLS = r"""#!/usr/bin/env python3
import os
from pathlib import Path
import stat
import sys

tool = Path(sys.argv[0]).name
args = sys.argv[1:]
event = args[0] if args else tool
assert not any(k in os.environ for k in (
    "CSC_LINK", "CSC_KEY_PASSWORD", "APPLE_API_KEY_BASE64", "APPLE_API_KEY_ID", "APPLE_API_ISSUER"
))
with Path(os.environ["TEST_EVENTS"]).open("a") as log:
    log.write(event + "\n")
old_keychain = "/fixture path/login.keychain-db"

if tool == "uuidgen":
    print("test-temporary-keychain-password")
elif tool == "security":
    if event == "list-keychains":
        if len(args) == 3:
            print(f'    "{old_keychain}"')
        else:
            assert args[-1] == old_keychain
            assert args[1:4] == ["-d", "user", "-s"]
            with Path(os.environ["TEST_EVENTS"]).open("a") as log:
                log.write("set-search-list\n" if len(args) == 6 else "restore-search-list\n")
    elif event == "create-keychain":
        Path(args[-1]).touch()
    elif event == "delete-keychain":
        Path(args[-1]).unlink()
    elif event == "import":
        assert Path(args[-1]).is_file()
        if "pkcs12" in args:
            certificate = Path(args[1])
            assert certificate.read_bytes() == b"certificate fixture"
            assert stat.S_IMODE(certificate.stat().st_mode) == 0o600
            assert args[args.index("-P") + 1] == "fixture-password"
        else:
            assert "x509" in args and Path(args[1]).name == "DeveloperIDG2CA.cer"
    elif event == "find-certificate":
        sys.exit(1)
    elif event == "find-identity":
        print('  1) 0000000000000000000000000000000000000000 "Developer ID Application: Fixture (ABCDE12345)"')
    else:
        assert event in {"unlock-keychain", "set-keychain-settings", "set-key-partition-list", "verify-cert"}
elif tool == "xcrun":
    assert args[:3] == ["notarytool", "store-credentials", "secretbroker-ci"]
    assert args[3] == "--keychain" and Path(args[4]).is_file()
    assert args[5] == "--key"
    key_file = Path(args[6])
    assert key_file.read_bytes() == b"-----BEGIN PRIVATE KEY-----\nfixture-only\n-----END PRIVATE KEY-----\n"
    assert stat.S_IMODE(key_file.stat().st_mode) == 0o600
    assert stat.S_IMODE(key_file.parent.stat().st_mode) == 0o700
    assert args[7:] == ["--key-id", "ABCDEF1234", "--issuer", "00000000-0000-0000-0000-000000000000"]
    if os.environ.get("TEST_FAIL_NOTARY"):
        sys.exit(2)
else:
    assert tool == "release.sh" and args == ["--sign", "0.0.1", "input.zip", "output"]
    assert os.environ["SECRETBROKER_NOTARY_PROFILE"] == "secretbroker-ci"
    keychain = Path(os.environ["SECRETBROKER_SIGNING_KEYCHAIN"])
    assert keychain.is_file()
    assert sorted(p.name for p in keychain.parent.iterdir()) == ["signing.keychain-db"]
    assert os.environ["SECRETBROKER_SIGNING_IDENTITY"] == "Developer ID Application: Fixture (ABCDE12345)"
"""


def read_workflow(name):
    data = subprocess.check_output([
        "/usr/bin/ruby", "-ryaml", "-rjson", "-e", "puts JSON.generate(YAML.safe_load(File.read(ARGV[0])))",
        str(ROOT / ".github/workflows" / name),
    ])
    workflow = json.loads(data)
    # YAML 1.1 parsers treat GitHub's unquoted on key as a boolean.
    return workflow, workflow.get("on", workflow.get("true"))


class SigningTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="secretbroker-sign-test.")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.runner = self.root / "runner"
        self.runner.mkdir()
        scripts = self.root / "scripts"
        (scripts / "certificates").mkdir(parents=True)
        self.signer = scripts / "sign-ci-release.sh"
        shutil.copyfile(ROOT / "scripts/sign-ci-release.sh", self.signer)
        shutil.copyfile(
            ROOT / "scripts/certificates/DeveloperIDG2CA.cer", scripts / "certificates/DeveloperIDG2CA.cer"
        )
        stub = self.root / "stub"
        stub.write_text(FAKE_TOOLS)
        stub.chmod(0o700)
        for name in ("security", "xcrun", "uuidgen", "release.sh"):
            (self.root / name).symlink_to(stub)
        self.events_file = self.root / "events.log"
        self.env = {
            "PATH": f"{self.root}:/usr/bin:/bin",
            "LC_ALL": "C",
            "RUNNER_TEMP": str(self.runner),
            "TEST_EVENTS": str(self.events_file),
            "CSC_LINK": base64.b64encode(b"certificate fixture").decode(),
            "CSC_KEY_PASSWORD": "fixture-password",
            "APPLE_API_KEY_BASE64": base64.b64encode(
                b"-----BEGIN PRIVATE KEY-----\nfixture-only\n-----END PRIVATE KEY-----\n"
            ).decode(),
            "APPLE_API_KEY_ID": "ABCDEF1234",
            "APPLE_API_ISSUER": "00000000-0000-0000-0000-000000000000",
            "SECRETBROKER_RELEASE_TEAM_ID": "ABCDE12345",
        }

    def sign(self, **overrides):
        self.events_file.write_text("")
        result = subprocess.run(
            ["/bin/bash", str(self.signer), "0.0.1", "input.zip", "output"],
            env=self.env | overrides, text=True, capture_output=True,
        )
        self.assertEqual(list(self.runner.iterdir()), [])
        self.assertNotIn("fixture-password", result.stderr + result.stdout)
        self.assertNotIn("fixture-only", result.stderr + result.stdout)
        return result, self.events_file.read_text().splitlines()

    def test_team_api_profile_and_keychain_cleanup(self):
        result, events = self.sign()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("set-search-list", events)
        self.assertIn("verify-cert", events)
        self.assertEqual(events.count("import"), 2)
        self.assertEqual(
            events[-5:], ["notarytool", "--sign", "delete-keychain", "list-keychains", "restore-search-list"]
        )

    def test_notary_failure_still_cleans_up(self):
        result, events = self.sign(TEST_FAIL_NOTARY="1")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(events[-4:], ["notarytool", "delete-keychain", "list-keychains", "restore-search-list"])

    def test_reject_nonencoded_and_invalid_inputs_before_apple_tools(self):
        cases = (
            ("CSC_LINK", "https://example.invalid/signing.p12"),
            ("CSC_LINK", "file:///tmp/signing.p12"),
            ("CSC_LINK", "data:application/x-pkcs12;base64,Zml4dHVyZQ=="),
            ("CSC_LINK", "/tmp/signing.p12"),
            ("CSC_LINK", "Z==="),
            ("APPLE_API_KEY_BASE64", "https://example.invalid/key.p8"),
            ("APPLE_API_KEY_BASE64", base64.b64encode(b"invalid key fixture").decode()),
            ("APPLE_API_KEY_ID", "invalid"),
            ("APPLE_API_ISSUER", "invalid"),
        )
        for name, value in cases:
            with self.subTest(name=name, value=value):
                result, events = self.sign(**{name: value})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(name, result.stderr)
                self.assertEqual(events, [])


class RehearsalTest(unittest.TestCase):
    def test_public_intermediate_against_system_trust_offline(self):
        certificate = ROOT / "scripts/certificates/DeveloperIDG2CA.cer"
        subprocess.run([
            "/usr/bin/security", "verify-cert", "-q", "-c", str(certificate),
            "-p", "basic", "-l", "-L", "-N",
        ], check=True)

    def test_permissions_and_secret_isolation(self):
        workflow, triggers = read_workflow("release-rehearsal.yml")
        release, production_triggers = read_workflow("release.yml")
        self.assertEqual(set(triggers), {"workflow_dispatch"})
        self.assertEqual(set(production_triggers), {"push"})
        self.assertEqual(production_triggers["push"], {"tags": ["v*"]})
        self.assertEqual(workflow["permissions"], {})
        self.assertEqual(set(workflow["jobs"]), {"source", "verify"})
        self.assertEqual(workflow["jobs"]["source"]["if"], "github.repository == 'thonra/secretbroker'")
        verify = workflow["jobs"]["verify"]
        self.assertEqual(verify["needs"], "source")
        self.assertEqual(verify["environment"], "release-signing")
        self.assertEqual(verify["permissions"], {"contents": "read"})
        signing_steps = [
            step for step in verify["steps"] if "sign-ci-release.sh" in step.get("run", "")
        ]
        self.assertEqual(len(signing_steps), 1)
        self.assertEqual(set(signing_steps[0]["env"]), SECRET_NAMES)
        for name in SECRET_NAMES:
            self.assertEqual(signing_steps[0]["env"][name], "${{ secrets." + name + " }}")
        rendered = json.dumps(workflow)
        self.assertEqual(rendered.count("secrets."), len(SECRET_NAMES))
        self.assertNotIn("upload-artifact", rendered)
        self.assertNotIn("release create", rendered)
        self.assertIn("release.sh --verify", rendered)
        self.assertIn("GITHUB_STEP_SUMMARY", rendered)
        self.assertEqual(release["jobs"]["publish"]["environment"], "release-publish")

    def test_manual_source_gate_runs_without_secrets(self):
        workflow, _ = read_workflow("release-rehearsal.yml")
        gate = workflow["jobs"]["source"]["steps"][0]["run"]
        with tempfile.TemporaryDirectory(prefix="secretbroker-rehearsal-test.") as temporary:
            output = Path(temporary) / "output"
            env = {
                "PATH": "/usr/bin:/bin",
                "DEFAULT_BRANCH": "main",
                "GITHUB_REF": "refs/heads/main",
                "GITHUB_REF_PROTECTED": "true",
                "VERSION": "0.0.1",
                "GITHUB_OUTPUT": str(output),
            }
            result = subprocess.run(["/bin/bash", "-c", gate], env=env, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(output.read_text(), "version=0.0.1\n")
            for overrides in (
                {"GITHUB_REF": "refs/heads/feature"},
                {"GITHUB_REF": "refs/tags/v0.0.1"},
                {"GITHUB_REF_PROTECTED": "false"},
                {"DEFAULT_BRANCH": "feature"},
                {"VERSION": "v0.0.1"},
                {"VERSION": "0.0.1\ninjected=true"},
            ):
                with self.subTest(overrides=overrides):
                    output.unlink(missing_ok=True)
                    result = subprocess.run(["/bin/bash", "-c", gate], env=env | overrides, capture_output=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
