#!/usr/bin/env python3
"""Check one command that uses several credentials, with synthetic data.

Usage: test-multiple-credentials.py [unittest arguments]. Tests share nothing, so
separate test names can run at the same time. Set OLD_BIN to a directory with
binaries of an earlier version to also check real mixed versions.
"""

import hashlib
import importlib.util
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path


def load(name):
    path = Path(__file__).with_name(name + ".py")
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


lifecycle = load("test-broker-lifecycle")
editing = load("test-edit-credential")
activity = load("test-activity")
Channel, succeeds, wait_for = lifecycle.Channel, lifecycle.succeeds, lifecycle.wait_for

BIN = Path(os.environ.get("BIN", ".build/debug")).resolve()
OLD_BIN = os.environ.get("OLD_BIN")
FEATURE = "multiple-credentials-v1"
OLD_APP = ["command-provider-v1", "external-secret-v1", "external-loader-library-v1",
           "management-approval-v1", "active-grants-v1"]
PROGRAM = "/usr/bin/true"
TARGET = {
    "workingDirectory": "/", "environmentDigest": "0" * 64,
    "files": [{"role": "Program", "path": PROGRAM, "resolvedPath": PROGRAM,
               "digest": hashlib.sha256(Path(PROGRAM).read_bytes()).hexdigest()}],
}
GIT, NPM, AWS = "git.example.test", "npm.example.test", "aws.example.test"

# Browser logins normally come from a browser. Turn a synthetic Secret into one
# directly in the isolated development vault instead.
MAKE_COOKIE_LOGIN = editing.RENAME_IN_VAULT.replace(
    '["name"] = arguments[3]', '["type"] = "cookie-set"')


class App:
    """The approval App, answering only when a test says so."""

    def __init__(self, path, capabilities):
        self.channel = Channel.__new__(Channel)
        self.channel.socket = socket.socket(socket.AF_UNIX)
        self.channel.socket.connect(str(path))
        self.channel.buffer = b""
        self.channel.send(op="hello_approver", contract="0.1", capabilities=capabilities)
        assert self.channel.read()["op"] == "hello_ok"

    def prompt(self, timeout=10):
        deadline = time.monotonic() + timeout
        while True:
            frame = self.channel.read(max(deadline - time.monotonic(), 0.01))
            if frame["op"] == "approval_request":
                return frame

    def decide(self, prompt, approved=True, choice="once"):
        self.channel.send(op="approval_decision", id=prompt["id"], approved=approved,
                          grantScope=choice)

    def is_quiet(self, seconds=0.4):
        try:
            return self.prompt(seconds) is None
        except TimeoutError:
            return True


def use(scope, *names, account=None):
    entry = {"scope": scope}
    if names:
        entry["envNames"] = list(names)
    if account:
        entry["account"] = account
    return entry


class MultipleCredentialsTest(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="sb-multi.", dir="/private/tmp")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.home = self.root / "data"
        self.home.mkdir()
        self.log = self.home / "audit.log"
        self.sock = self.root / "s"
        self.daemon = None
        self.addCleanup(self.stop)

    def start(self, binaries=BIN, capabilities=OLD_APP + [FEATURE], **extra):
        self.stop()
        environment = {
            key: value for key, value in os.environ.items()
            if not key.startswith(("SECRETBROKER_", "KEYBROKER_"))
        }
        environment.update(
            SECRETBROKER_HOME=str(self.home), SECRETBROKER_SOCK=str(self.sock),
            SECRETBROKER_DEV_FILEKEY="1", SECRETBROKER_DEV_ALLOW_UNSIGNED="1",
            SECRETBROKER_DEV_NO_PROMPT="1",
            SECRETBROKER_REAP_INTERVAL="1", SECRETBROKER_APPROVAL_TIMEOUT="10")
        environment.update(extra)
        self.environment = environment
        with (self.root / "daemon.log").open("ab") as output:
            self.daemon = subprocess.Popen(
                [Path(binaries) / "secretbrokerd"], env=environment, stdin=subprocess.PIPE,
                stdout=output, stderr=output)
        wait_for(self.sock.exists, 10)
        self.app = App(self.sock, capabilities)
        self.addCleanup(self.app.channel.close)

    def stop(self):
        if self.daemon:
            self.daemon.terminate()
            self.daemon.wait(timeout=10)
            self.daemon.stdin.close()
            self.daemon = None
            self.sock.unlink(missing_ok=True)

    # Requests

    def open(self, **request):
        channel = Channel(self.sock)
        self.addCleanup(channel.close)
        channel.send(**request)
        return channel

    def rpc(self, **request):
        channel = self.open(**request)
        try:
            return channel.read(20)
        finally:
            channel.close()

    def ok(self, **request):
        return succeeds(self.rpc(**request))

    def as_app(self, **request):
        """Send a request from a peer the debug daemon treats as the App."""
        relay = self.root / "SecretBrokerApp"
        if not relay.exists():
            source = self.root / "relay.c"
            source.write_text(editing.RELAY)
            subprocess.run(["xcrun", "clang", source, "-o", relay], check=True)
        hello = {"op": "hello", "contract": "0.1", "capabilities": OLD_APP}
        output = subprocess.run(
            [relay, self.sock], check=True, capture_output=True, text=True, timeout=30,
            input="".join(json.dumps(frame) + "\n" for frame in (hello, request))).stdout
        return succeeds(json.loads(output.splitlines()[1]))

    def approved(self, **request):
        """A request, such as a policy change, that asks for approval."""
        channel = self.open(**request)
        self.app.decide(self.app.prompt())
        return succeeds(channel.read(20))

    def app_approved(self, **request):
        result = {}
        thread = threading.Thread(target=lambda: result.update(self.as_app(**request)))
        thread.start()
        self.app.decide(self.app.prompt(30))
        thread.join(30)
        return result

    def execute(self, *credentials, command=("deploy",), **fields):
        return {"op": "exec", "credentials": list(credentials), "command": list(command),
                "commandTarget": TARGET, **fields}

    def ask(self, request, during=None, approved=True, choice="once"):
        """Send a request that must open a prompt. Returns the prompt and the answer."""
        channel = self.open(**request)
        prompt = self.app.prompt()
        if during:
            during()
        self.app.decide(prompt, approved, choice)
        response = channel.read(20)
        channel.close()
        return prompt, response

    def finish(self, request, response, seconds=15):
        """Wait for credentials that load after approval, as the clients do."""
        identifier = succeeds(response)["acquisition"]["id"]
        deadline = time.monotonic() + seconds
        while True:
            info = self.ok(op="acquisition_status", acquisitionID=identifier)["acquisition"]
            if info["state"] in ("ready", "failed", "cancelled", "timed-out"):
                return self.rpc(**request, acquisitionID=identifier)
            self.assertLess(time.monotonic(), deadline, info)
            time.sleep(0.1)

    # Credentials

    def add(self, name, scope, value=None, env=None):
        request = {"op": "add", "name": name, "value": value or f"value-of-{name}",
                   "scopes": [scope]}
        if env:
            request["envNames"] = env
        return self.ok(**request)["credentials"][0]["id"]

    def add_provider(self, name, scope, script, env=None, timeout=30, sign_in=()):
        return self.approved(
            op="add_command", name=name, scopes=[scope], envNames=env or [],
            commandSource={
                "capture": {"executable": "/bin/sh", "arguments": ["-c", script]},
                "interactive": [{"executable": path, "arguments": []} for path in sign_in],
                "timeoutSeconds": timeout})["credentials"][0]["id"]

    def add_external(self, name, scope, path, env=None):
        loader = self.app_approved(op="add_external_loader", externalLoader={
            "name": f"Loader of {name}",
            "program": {
                "command": {"executable": "/bin/sh", "arguments": ["{source}"]},
                "managedSource": {"language": "Shell", "fileExtension": "sh",
                                  "contents": 'cat "$SECRETBROKER_EXTERNAL_REFERENCE"\n'},
                "artifacts": [], "timeoutSeconds": 10}})["externalLoader"]
        self.source = {
            "provider": "Synthetic", "reference": str(path), "configuration": {},
            "loader": {"loaderID": loader["id"], "approvedRevision": loader["revision"]},
            "parseMode": "loader-default",
            "refresh": {"loadOnStart": False, "loadOnDemand": True, "maxStalenessSeconds": 0}}
        added = self.app_approved(op="add_external", name=name, scopes=[scope],
                                  envNames=env or [], externalSource=self.source)
        self.external_revision = added["externalRecordRevision"]
        return added["credentials"][0]["id"]

    def add_pair(self):
        return (self.add("git", GIT, env=["GIT_TOKEN"]), self.add("npm", NPM, env=["NPM_TOKEN"]))

    # Observations

    # Some earlier versions cannot list grants.
    lists_grants = True

    def grants(self):
        return self.ok(op="list_grants")["activeGrants"]["grants"]

    def events(self, mode=None, **filters):
        events = self.ok(op="audit", limit=100, **filters)["auditPage"]["events"]
        return [event for event in events if mode in (None, event["mode"])]

    def details(self, event):
        return json.loads(event["detail"])

    def assert_refused(self, response, code, *parts):
        self.assertFalse(response["ok"], response)
        error = response["error"]
        self.assertEqual(error["code"], code, error)
        for part in parts:
            self.assertIn(part, error["message"])
        for field in ("injectEnv", "grant", "acquisition", "materialPath"):
            self.assertNotIn(field, response)
        self.assert_nothing_left()

    def assert_nothing_left(self):
        if self.lists_grants:
            self.assertEqual([g for g in self.grants() if g["kind"] == "grant"], [])
        self.assertEqual(self.ok(op="status")["status"].get("activeAcquisitions", 0), 0)
        material = self.home / "material"
        self.assertEqual(list(material.iterdir()) if material.exists() else [], [])

    # 1 and 2. One command, one prompt

    def cli(self, *arguments, binaries=BIN, **options):
        return subprocess.Popen(
            [Path(binaries) / "secretbroker", *arguments], env=self.environment,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, **options)

    def mcp(self, arguments, binaries=BIN):
        process = subprocess.Popen(
            [Path(binaries) / "secretbroker-mcp"], env=self.environment, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        process.stdin.write(json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "sb_exec", "arguments": arguments}}) + "\n")
        process.stdin.close()
        self.addCleanup(process.stdout.close)
        return process

    def mcp_result(self, process):
        result = json.loads(process.stdout.readline())["result"]
        process.wait(timeout=10)
        return result["isError"], result["content"][0]["text"]

    def test_cli_runs_one_command_with_every_secret_after_one_prompt(self):
        self.start()
        self.add_pair()
        self.add("aws one", AWS)
        self.add("aws two", AWS)
        script = 'echo "$GH $NPM_TOKEN $A $B [$SECRETBROKER_TOKEN$KEYBROKER_TOKEN$COOKIE_JAR]"'
        process = self.cli(
            "exec", "--as", "test agent", "--credential", GIT, "--env", "GH", "--credential", NPM,
            "--credential", AWS, "--account", "aws two", "--env", "A,B", "--ttl", "90s", "--",
            "/bin/sh", "-c", script + "; echo ran >> " + str(self.root / "runs"))
        prompt = self.app.prompt()
        self.assertFalse((self.root / "runs").exists())
        uses = [(c["name"], c["scope"], c["envNames"]) for c in prompt["credentials"]]
        self.assertEqual(sorted(uses), [
            ("aws two", AWS, ["A", "B"]), ("git", GIT, ["GH"]), ("npm", NPM, ["NPM_TOKEN"])])
        self.assertEqual(prompt["grantTTLSeconds"], 90)
        self.assertEqual(prompt["clientLabel"], "test agent")
        self.app.decide(prompt)
        output, errors = process.communicate(timeout=20)
        self.assertEqual(process.returncode, 0, errors)
        self.assertEqual(
            output, "value-of-git value-of-npm value-of-aws two value-of-aws two []\n")
        self.assertTrue(self.app.is_quiet())
        self.assertEqual((self.root / "runs").read_text(), "ran\n")
        self.assert_nothing_left()

    def test_cli_explains_misplaced_options(self):
        self.start()
        self.add_pair()
        for arguments, message in [
            (["--env", "A", "--credential", GIT, "--credential", NPM],
             "--env must follow the --credential"),
            (["--credential", GIT, "--account", "a", "--account", "b"], "--account"),
            (["--credential", GIT, "--credential", NPM, "--evn", "A"], "--evn"),
            (["--credential", GIT, "--credential"], "--credential"),
            # An older CLI used only the first scope, so this form stays refused.
            (["--scope", GIT, "--env", "A", "--scope", NPM, "--env", "B"], "use --credential"),
            (["--scope", GIT, "--credential", NPM], "use --credential"),
        ]:
            process = self.cli("exec", *arguments, "--", "/bin/echo", "ran")
            output, errors = process.communicate(timeout=10)
            self.assertNotEqual(process.returncode, 0)
            self.assertEqual(output, "")
            self.assertIn(message, errors)
        self.assertTrue(self.app.is_quiet())

    def test_mcp_runs_one_command_and_masks_every_value(self):
        self.start()
        self.add_pair()
        process = self.mcp({
            "credentials": [{"scope": GIT, "env_name": "GH"},
                            {"scope": NPM, "account": "npm", "env_name": ["N1", "COOKIE_JAR"]}],
            "command": ["/bin/sh", "-c",
                        'echo "$GH/$N1"; echo "$COOKIE_JAR" >&2; [ "$GH" = value-of-git ]'
                        ' && [ "$N1" = value-of-npm ]']})
        prompt = self.app.prompt()
        self.assertEqual(len(prompt["credentials"]), 2)
        self.app.decide(prompt)
        failed, text = self.mcp_result(process)
        self.assertFalse(failed, text)
        result = json.loads(text)
        self.assertEqual(result["exit_code"], 0)
        self.assertEqual(result["stdout"], "[REDACTED]/[REDACTED]\n")
        self.assertEqual(result["stderr"], "[REDACTED]\n")
        self.assertTrue(self.app.is_quiet())
        self.assert_nothing_left()

    def test_mcp_explains_unusable_arguments(self):
        self.start()
        self.add_pair()
        pair = [{"scope": GIT}, {"scope": NPM}]
        for arguments, message in [
            ({}, "scope"),
            ({"credentials": []}, "credentials"),
            ({"credentials": pair, "scope": GIT}, "scope"),
            ({"credentials": pair, "env_name": "A"}, "env_name"),
            ({"credentials": [{"scope": GIT, "env": "A"}, {"scope": NPM}]}, "env"),
            ({"credentials": [{"scope": GIT, "env_name": 1}, {"scope": NPM}]}, "env_name"),
            ({"credentials": [{"account": "git"}, {"scope": NPM}]}, "scope"),
            ({"credentials": [GIT, NPM]}, "credentials"),
        ]:
            failed, text = self.mcp_result(self.mcp({"command": ["/bin/echo", "x"], **arguments}))
            self.assertTrue(failed, text)
            self.assertIn(message, text)
        self.assertTrue(self.app.is_quiet())

    def test_one_credential_works_as_before(self):
        self.start()
        self.add("git", GIT, env=["GIT_TOKEN"])
        script = 'echo "$GIT_TOKEN $EXTRA $SECRETBROKER_TOKEN $KEYBROKER_TOKEN ${COOKIE_JAR:+jar}"'
        expected = " ".join(["value-of-git"] * 4) + " jar\n"
        for order in (["--env", "EXTRA", "--scope", GIT], ["--scope", GIT, "--env", "EXTRA"]):
            process = self.cli("exec", *order, "--", "/bin/sh", "-c", script)
            prompt = self.app.prompt()
            self.assertNotIn("credentials", prompt)
            self.assertEqual((prompt["scope"], prompt["credentialName"]), (GIT, "git"))
            self.app.decide(prompt)
            self.assertEqual(process.communicate(timeout=20)[0], expected)
        # A list with one entry is the same request.
        process = self.mcp({"credentials": [{"scope": GIT, "env_name": "EXTRA"}],
                            "command": ["/bin/sh", "-c", script]})
        prompt = self.app.prompt()
        self.assertNotIn("credentials", prompt)
        self.app.decide(prompt)
        self.assertIn("jar", self.mcp_result(process)[1])
        event = self.events("exec")[0]
        self.assertIn("credentialSetID", event)
        self.assertNotIn("credentials", self.details(event))

    # 3. All or nothing

    def test_one_credential_option_works_like_scope(self):
        self.start()
        self.add_pair()
        process = self.cli("exec", "--credential", GIT, "--env", "GH", "--", "/bin/sh", "-c",
                           'echo "$GH $SECRETBROKER_TOKEN"')
        prompt = self.app.prompt()
        self.assertNotIn("credentials", prompt)
        self.app.decide(prompt)
        self.assertEqual(process.communicate(timeout=20)[0], "value-of-git value-of-git\n")

    def test_a_refusal_or_no_answer_stops_the_command(self):
        self.start(SECRETBROKER_APPROVAL_TIMEOUT="2")
        ids = self.add_pair()
        request = self.execute(use(GIT), use(NPM))
        _, response = self.ask(request, approved=False)
        self.assert_refused(response, "APPROVAL_DENIED", "git", "npm", "not run")
        channel = self.open(**request)
        self.app.prompt()
        self.assert_refused(channel.read(), "APPROVAL_TIMEOUT", "git", "npm", "not run")
        denied = self.events("exec")
        self.assertEqual([e["decision"] for e in denied], ["timeout", "denied"])
        for event in denied:
            self.assertEqual({c["id"] for c in self.details(event)["credentials"]}, set(ids))

    def test_a_missing_credential_is_named_before_any_prompt(self):
        self.start()
        self.add_pair()
        self.add("npm 2", NPM)
        for entry, code, parts in [
            (use("absent.example.test", "A"), "SCOPE_NOT_FOUND", ["absent.example.test"]),
            (use(GIT, account="other"), "SCOPE_NOT_FOUND", [GIT, "other"]),
        ]:
            response = self.rpc(**self.execute(use(NPM, account="npm"), entry))
            self.assert_refused(response, code, *parts, "not run", "retry")
        response = self.rpc(**self.execute(use(GIT), use(NPM)))
        self.assert_refused(response, "INVALID_ARGS", NPM, "account", "not run")
        self.assertTrue(self.app.is_quiet())

    def test_a_change_during_approval_stops_the_command(self):
        self.start()
        changes = {
            "value": lambda i: self.as_app(op="update_credential", credentialSetID=i, value="new"),
            "variable": lambda i: self.as_app(
                op="update_credential", credentialSetID=i, envNames=["OTHER"]),
            "name": lambda i: self.as_app(
                op="update_credential", credentialSetID=i, name="renamed"),
            "deletion": lambda i: self.as_app(op="rm", credentialSetID=i),
            "scope": lambda i: self.ok(op="scope_rm", credentialSetID=i, scopes=[NPM]),
            "policy": lambda i: self.ok(op="policy_set", scope=NPM, policyMode="each-time",
                                        policyClient="*", window="1m"),
            "ambiguity": lambda i: self.add("second npm", NPM),
        }
        self.add("git", GIT, env=["GIT_TOKEN"])
        for name, change in changes.items():
            with self.subTest(name):
                if name == "policy":
                    self.approved(op="policy_set", scope=NPM, policyMode="window", window="5m")
                npm = self.add(f"npm-{name}", NPM, env=["NPM_TOKEN"])
                prompt, response = self.ask(
                    self.execute(use(GIT), use(NPM)), during=lambda: change(npm))
                self.assertIsNotNone(prompt["credentials"])
                self.assertFalse(response["ok"])
                self.assert_refused(
                    response, response["error"]["code"], f"npm-{name}", NPM, "not run")
                self.assertNotIn("“git”", response["error"]["message"])
                for credential in self.ok(op="list")["credentials"]:
                    if NPM in credential["scopes"]:
                        self.as_app(op="rm", credentialSetID=credential["id"])

    def test_panic_during_approval_stops_the_command(self):
        self.start()
        self.add_pair()
        channel = self.open(**self.execute(use(GIT), use(NPM)))
        self.app.prompt()
        self.ok(op="panic")
        self.assert_refused(channel.read(), "APPROVAL_DENIED")

    def test_stored_on_demand_and_external_secrets_are_delivered_together(self):
        self.start()
        self.add("git", GIT, env=["GIT_TOKEN"])
        self.add_provider("npm", NPM, "sleep 0.3; printf made-npm", env=["NPM_TOKEN"])
        remote = self.root / "remote"
        remote.write_text("remote-aws")
        self.add_external("aws", AWS, remote, env=["AWS_TOKEN"])
        for scope in (GIT, NPM, AWS):
            self.approved(op="policy_set", scope=scope, policyMode="window", window="1h")
        request = self.execute(use(GIT), use(NPM), use(AWS), command=["deploy", "made-npm"])
        prompt, response = self.ask(request)
        # A value that is loaded for this command cannot be approved in advance.
        self.assertEqual(prompt["allowedGrants"], ["once"])
        for part in ("Credential provider for “npm”", "External loader for “aws”"):
            self.assertIn(part, prompt["summary"])
        response = succeeds(self.finish(request, response))
        self.assertEqual(response["injectEnv"], {
            "GIT_TOKEN": "value-of-git", "NPM_TOKEN": "made-npm", "AWS_TOKEN": "remote-aws"})
        self.assertNotIn("materialPath", response)
        self.assertEqual(len(self.grants()), 1)
        self.assertNotIn("made-npm", self.log.read_text())
        self.assertNotIn("made-npm", json.dumps(self.grants()))
        # The external value is cached now, but the command provider still asks.
        prompt, response = self.ask(request)
        self.assertNotIn("External loader", prompt["summary"])
        self.assertEqual(len(succeeds(self.finish(request, response))["injectEnv"]), 3)
        self.assertTrue(self.app.is_quiet())

    def test_a_failed_source_stops_the_others_and_is_named(self):
        self.start()
        self.add("git", GIT, env=["GIT_TOKEN"])
        started, late = self.root / "started", self.root / "late"
        self.add_provider(
            "slow", AWS, f"touch {started}; sleep 3; touch {late}; printf x", env=["A"])
        self.add_provider(
            "broken", NPM, f"while [ ! -e {started} ]; do sleep 0.05; done; exit 3", env=["B"])
        request = self.execute(use(GIT), use(AWS), use(NPM))
        _, response = self.ask(request)
        begun = time.monotonic()
        response = self.finish(request, response)
        self.assertLess(time.monotonic() - begun, 2.5)
        self.assert_refused(response, "CREDENTIAL_EXPIRED", "“broken”", NPM, "not run", "retry")
        self.assertNotIn("“slow”", response["error"]["message"])
        time.sleep(3)
        self.assertFalse(late.exists())

    def test_a_ready_value_is_dropped_when_another_source_fails(self):
        self.start()
        go = self.root / "go"
        self.add_provider("quick", GIT, "printf quick-value", env=["A"])
        self.add_provider(
            "broken", NPM, f"while [ ! -e {go} ]; do sleep 0.05; done; exit 3", env=["B"])
        request = self.execute(use(GIT), use(NPM))
        _, response = self.ask(request)
        wait_for(lambda: [e for e in self.events("acquire") if e["result"] == "OK"], 5)
        go.touch()
        self.assert_refused(self.finish(request, response), "CREDENTIAL_EXPIRED", "“broken”")
        results = [e["decision"] for e in self.events("acquire")]
        self.assertIn("cancelled", results)

    def test_a_change_while_sources_load_stops_the_command(self):
        self.start()
        git = self.add("git", GIT, env=["GIT_TOKEN"])
        go = self.root / "go"
        self.add_provider(
            "npm", NPM, f"while [ ! -e {go} ]; do sleep 0.05; done; printf made", env=["N"])
        for change, name in (
            (lambda: self.as_app(op="update_credential", credentialSetID=git, value="new"), "“git”"),
            (lambda: self.as_app(op="rm", credentialSetID=git), GIT),
        ):
            go.unlink(missing_ok=True)
            request = self.execute(use(GIT), use(NPM))
            _, response = self.ask(request)
            change()
            go.touch()
            response = self.finish(request, response)
            self.assert_refused(response, response["error"]["code"], name, "not run", "retry")

    def test_a_cached_value_that_changes_while_another_loads_is_not_delivered(self):
        self.start()
        remote = self.root / "remote"
        remote.write_text("first")
        external = self.add_external("aws", AWS, remote, env=["AWS_TOKEN"])
        single = {"op": "exec", "scope": AWS, "command": ["x"], "commandTarget": TARGET}
        _, response = self.ask(single)
        loaded = succeeds(self.finish(single, response))
        self.ok(op="release", grantID=loaded["grant"]["grantID"])
        go = self.root / "go"
        self.add_provider(
            "npm", NPM, f"while [ ! -e {go} ]; do sleep 0.05; done; printf made", env=["N"])
        request = self.execute(use(AWS), use(NPM))
        _, response = self.ask(request)
        remote.write_text("second")
        refresh = {"op": "refresh_external", "credentialSetID": external}
        started = self.app_approved(**refresh)["acquisition"]["id"]
        wait_for(lambda: self.as_app(op="acquisition_status", acquisitionID=started)[
            "acquisition"]["state"] == "ready", 5)
        go.touch()
        self.assert_refused(
            self.finish(request, response), "CREDENTIAL_EXPIRED", "“aws”", "not run")

    def test_an_abandoned_request_drops_its_sources(self):
        self.start()
        self.add_provider("quick", GIT, "printf quick", env=["A"])
        self.add_provider("slow", NPM, "sleep 20; printf slow", env=["B"])
        request = self.execute(use(GIT), use(NPM))
        _, response = self.ask(request)
        group = succeeds(response)["acquisition"]["id"]
        self.assertEqual(self.ok(op="status")["status"]["activeAcquisitions"], 2)
        # Another request cannot take over the approved sources.
        other = self.execute(use(GIT), use(NPM), command=["other"])
        self.assertFalse(self.rpc(**other, acquisitionID=group)["ok"])
        self.assert_nothing_left()
        _, response = self.ask(request)
        group = succeeds(response)["acquisition"]["id"]
        self.ok(op="acquisition_cancel", acquisitionID=group)
        self.assert_nothing_left()
        self.assertFalse(self.rpc(**request, acquisitionID=group)["ok"])
        self.ask(request)
        self.assertEqual(self.ok(op="panic")["panic"]["cancelledAcquisitions"], 2)
        self.assert_nothing_left()

    def test_a_vanished_client_leaves_no_value(self):
        self.start()
        self.add_provider("quick", GIT, "printf quick", env=["A"])
        self.add_provider("slow", NPM, "sleep 20; printf slow", env=["B"])
        self.ask(self.execute(use(GIT), use(NPM)))
        wait_for(lambda: self.ok(op="status")["status"]["activeAcquisitions"] == 0, 9)

    def test_a_quick_source_waits_for_one_with_a_longer_limit(self):
        self.start(SECRETBROKER_CAPTURE_TIMEOUT="60")
        self.add_provider("quick", GIT, "printf quick", env=["A"], timeout=30)
        self.add_provider("slow", NPM, "sleep 33; printf slow", env=["B"], timeout=90)
        request = self.execute(use(GIT), use(NPM))
        _, response = self.ask(request)
        self.assertEqual(
            succeeds(self.finish(request, response, 45))["injectEnv"],
            {"A": "quick", "B": "slow"})

    def test_a_timeout_mentions_sign_in_only_when_there_is_one(self):
        self.start(SECRETBROKER_CAPTURE_TIMEOUT="1")
        self.add("git", GIT, env=["GIT_TOKEN"])
        self.add_provider("slow", NPM, "sleep 20", env=["B"])
        self.add_provider("login", AWS, "exit 1", env=["C"], sign_in=["/usr/bin/true"])
        waiting = self.execute(use(GIT), use(AWS))
        _, held = self.ask(waiting)
        request = self.execute(use(GIT), use(NPM))
        _, response = self.ask(request)
        response = self.finish(request, response)
        self.assertEqual(response["error"]["code"], "APPROVAL_TIMEOUT")
        self.assertIn("“slow”", response["error"]["message"])
        self.assertIn("Check its credential command", response["error"]["message"])
        self.assertNotIn("sign-in", response["error"]["message"])
        # Nobody completes the sign-in of this one.
        response = self.finish(waiting, held, 40)
        self.assert_refused(response, "APPROVAL_TIMEOUT", "“login”", "sign-in")

    def test_a_source_sees_no_descriptor_of_another(self):
        self.start()
        scopes = [f"host-{number}.example.test" for number in range(8)]
        for number, scope in enumerate(scopes):
            self.add_provider(f"p{number}", scope, "sleep 0.5; echo /dev/fd/*", env=[f"V{number}"])
        request = self.execute(*map(use, scopes))
        _, response = self.ask(request)
        seen = succeeds(self.finish(request, response))["injectEnv"]
        self.assertEqual(len(seen), 8)
        for value in seen.values():
            # The standard three, and what the shell opens to list them.
            self.assertLessEqual(len(value.split()), 5, value)

    # 4. Conflicts

    def test_conflicts_are_explained_before_any_prompt(self):
        self.start()
        git = self.add("git", GIT, env=["TOKEN"])
        self.add("npm", NPM, env=["TOKEN"])
        self.add("plain", AWS)
        self.approved(op="scope_add", credentialSetID=git, scopes=["mirror.example.test"])
        cases = [
            ([use(GIT), use(NPM)], ["TOKEN", "“git”", "“npm”", "--env", "env_name"]),
            ([use(GIT, "X"), use(NPM, "Y", "X")], ["X", "“git”", "“npm”"]),
            ([use(GIT, "A"), use(GIT, "B")], ["“git”", "twice"]),
            ([use(GIT, "A"), use("mirror.example.test", "B")], ["“git”", "twice", "mirror"]),
            ([use(GIT + "/one", "A"), use(GIT + "/two", "B")], ["“git”", "twice", "/one", "/two"]),
            ([use(GIT), use(AWS)], ["“plain”", "--env", "env_name"]),
            ([use(GIT), use(AWS, "not valid")], ["“plain”", "not valid"]),
            ([use(GIT)], ["2"]),
            ([], ["2"]),
            ([use(GIT)] * 9, ["8"]),
            ([use(GIT, *[f"A{i}" for i in range(20)]), use(NPM, *[f"B{i}" for i in range(20)])],
             ["32"]),
        ]
        for credentials, parts in cases:
            response = self.rpc(**self.execute(*credentials))
            self.assert_refused(response, "INVALID_ARGS", *parts)
        for extra in ({"scope": GIT}, {"account": "git"}, {"envNames": ["A"]}):
            response = self.rpc(**self.execute(use(GIT, "A"), use(NPM), **extra))
            self.assert_refused(response, "INVALID_ARGS", next(iter(extra)))
        # Other operations must not ignore the list and use one credential.
        for operation in ("grant", "state", "get"):
            response = self.rpc(op=operation, scope=GIT, credentials=[use(GIT), use(NPM)])
            self.assert_refused(response, "INVALID_ARGS", "exec")
        self.assertTrue(self.app.is_quiet())
        # The suggested fix works although both credentials store the same name.
        _, response = self.ask(self.execute(use(GIT), use(NPM, "NPM_TOKEN")))
        self.assertEqual(succeeds(response)["injectEnv"],
                         {"TOKEN": "value-of-git", "NPM_TOKEN": "value-of-npm"})

    def test_browser_logins_are_refused_before_any_prompt(self):
        self.start()
        git = self.add("git", GIT)
        self.add("npm", NPM, env=["NPM_TOKEN"])
        self.stop()
        script = self.root / "edit.swift"
        script.write_text(MAKE_COOKIE_LOGIN)
        subprocess.run(["swift", script, self.home, git, "-"], check=True, timeout=60)
        self.start()
        response = self.rpc(**self.execute(use(GIT, "A"), use(NPM)))
        self.assert_refused(response, "INVALID_ARGS", "“git”", "browser login", "not run")
        self.assertTrue(self.app.is_quiet())

    # 5. Policy and reuse

    def test_the_strictest_policy_decides(self):
        self.start()
        self.add_pair()
        self.add("aws", AWS, env=["AWS_TOKEN"])

        def policies(**modes):
            for scope, (mode, window) in {GIT: modes["git"], NPM: modes["npm"]}.items():
                fields = {"window": window} if window else {}
                self.as_app(op="policy_set", scope=scope, policyMode=mode, **fields)

        for git, npm, allowed, seconds in [
            (("window", "2m"), ("window", "5m"), ["once", "window"], 120),
            (("window", "2m"), ("each-time", None), ["once"], 0),
        ]:
            with self.subTest(git=git, npm=npm):
                policies(git=git, npm=npm)
                for order in ([use(GIT), use(NPM)], [use(NPM), use(GIT)]):
                    prompt, _ = self.ask(self.execute(*order), approved=False)
                    self.assertEqual(prompt["allowedGrants"], allowed)
                    self.assertEqual(prompt["defaultWindowSecs"], seconds)
        policies(git=("window", "5m"), npm=("window", "5m"))
        prompt, _ = self.ask(self.execute(use(GIT), use(NPM), use(AWS)), approved=False)
        self.assertEqual(prompt["allowedGrants"], ["once"])

    def test_reuse_needs_the_same_combination_command_and_place(self):
        self.start()
        self.add_pair()
        self.add("aws", AWS, env=["AWS_TOKEN"])
        for scope in (GIT, NPM, AWS):
            self.approved(op="policy_set", scope=scope, policyMode="window", window="1h")
        trio = [use(GIT), use(NPM), use(AWS)]
        _, response = self.ask(self.execute(*trio), choice="window")
        succeeds(response)
        for same in (trio, trio[::-1]):
            response = self.ok(**self.execute(*same))
            self.assertEqual(response["grant"]["issuedVia"], "window")
            self.assertEqual(len(response["injectEnv"]), 3)
        self.assertTrue(self.app.is_quiet())
        elsewhere = {**TARGET, "workingDirectory": "/private/tmp"}
        program = {**TARGET, "files": [{**TARGET["files"][0], "digest": "f" * 64}]}
        single = {"op": "exec", "scope": GIT, "command": ["deploy"], "commandTarget": TARGET}
        for other in (
            self.execute(*trio[:2]), single, self.execute(*trio, command=["deploy", "-x"]),
            {**self.execute(*trio), "commandTarget": elsewhere},
            {**self.execute(*trio), "commandTarget": program},
            self.execute(use(GIT, "OTHER"), *trio[1:]),
            self.execute(*trio, ttl="1h"),
        ):
            self.assertEqual(self.ask(other, approved=False)[1]["error"]["code"],
                             "APPROVAL_DENIED")
        # The approval of a pair does not extend to a larger combination.
        self.ok(op="panic")
        succeeds(self.ask(self.execute(*trio[:2]), choice="window")[1])
        self.assertEqual(self.ask(self.execute(*trio), approved=False)[1]["ok"], False)
        self.ok(**self.execute(*trio[:2]))
        # Without a known program nothing can be reused.
        unknown = self.execute(*trio[:2])
        del unknown["commandTarget"]
        prompt, _ = self.ask(unknown, approved=False)
        self.assertEqual(prompt["allowedGrants"], ["once"])
        self.assertIn("WARNING:", prompt["summary"])

    def test_concurrent_requests_share_or_keep_their_own_approval(self):
        self.start()
        self.add_pair()
        self.add("aws", AWS, env=["AWS_TOKEN"])
        for scope in (GIT, NPM, AWS):
            self.approved(op="policy_set", scope=scope, policyMode="window", window="1h")
        pair = self.execute(use(GIT), use(NPM))
        same = [self.open(**pair) for _ in range(5)]
        self.app.decide(self.app.prompt(), choice="window")
        for channel in same:
            self.assertEqual(len(succeeds(channel.read(20))["injectEnv"]), 2)
        self.assertTrue(self.app.is_quiet())
        self.ok(op="panic")
        combinations = [[GIT, NPM], [GIT, AWS], [NPM, AWS], [GIT, NPM, AWS]]
        channels = [self.open(**self.execute(*map(use, c))) for c in combinations]
        answers = {}
        for _ in combinations:
            prompt = self.app.prompt()
            scopes = tuple(sorted(c["scope"] for c in prompt["credentials"]))
            answers[scopes] = len(answers) % 2 == 0
            self.app.decide(prompt, answers[scopes], "window")
        for combination, channel in zip(combinations, channels):
            response = channel.read(20)
            self.assertEqual(response["ok"], answers[tuple(sorted(combination))])
            if response["ok"]:
                self.assertEqual(len(response["injectEnv"]), len(combination))
        self.assertEqual(len(answers), 4)

    # 6 and 7. Masking, active grants, and history

    def test_the_prompt_shows_the_whole_request_whatever_the_vault_contains(self):
        """Anyone can add a credential, so its value must not hide what is approved."""
        self.start()
        self.add_pair()
        self.add_provider("made", AWS, "printf made", env=["MADE"])
        warning = "Repository hooks: pre-push"
        for number, value in enumerate([
            "deploy", "-x", PROGRAM, "Program", "Directory: /", "WARNING", "WARNING: ", "hooks",
            "Credential provider", "/bin/sh",
        ]):
            self.add(f"other-{number}", f"other-{number}.example.test", value=value)
        command = {
            "command": ["deploy", "-x"], "commandTarget": TARGET,
            "commandContext": {"details": ["Branch: main"], "warnings": [warning],
                               "digest": "0" * 64}}
        expected = "\n".join([
            "Command: deploy -x", "Directory: /", f"Program: {PROGRAM}", f"WARNING: {warning}",
            "Branch: main"])

        single = self.ask({"op": "exec", "scope": GIT, **command}, approved=False)[0]
        several = self.ask(
            {"op": "exec", "credentials": [use(GIT), use(NPM)], **command}, approved=False)[0]
        self.assertEqual(single["summary"], expected)
        self.assertEqual(several["summary"], expected)
        self.assertEqual(several["clientLabel"], single["clientLabel"])

        single = self.ask({"op": "exec", "scope": AWS, **command}, approved=False)[0]
        several = self.ask(
            {"op": "exec", "credentials": [use(GIT), use(AWS)], **command}, approved=False)[0]
        for prompt in (single, several):
            self.assertTrue(prompt["summary"].startswith(expected + "\n"), prompt["summary"])
            self.assertIn("printf made", prompt["summary"])
            self.assertIn("/bin/sh", prompt["summary"])
            self.assertNotIn("[REDACTED]", prompt["summary"])

        # Records keep hiding every value of the vault.
        self.ask({"op": "exec", "credentials": [use(GIT), use(NPM)], **command})
        operations = [self.details(event)["operation"] for event in self.events("exec")]
        operations += [grant["operation"] for grant in self.grants()]
        self.assertEqual(len(operations), 6)
        for operation in operations:
            self.assertIn("[REDACTED]", operation)
            self.assertNotIn(PROGRAM, operation)

    def test_one_use_is_one_record_that_lists_every_credential(self):
        self.start()
        ids = self.add_pair()
        for scope in (GIT, NPM):
            self.approved(op="policy_set", scope=scope, policyMode="window", window="1h")
        other = self.add("aws", AWS)
        request = self.execute(
            use(GIT), use(NPM), command=["deploy", "value-of-git", "--x=value-of-npm"])
        channel = Channel.__new__(Channel)
        channel.socket = socket.socket(socket.AF_UNIX)
        channel.socket.connect(str(self.sock))
        channel.buffer = b""
        channel.send(op="hello", contract="0.1", clientLabel="agent value-of-npm")
        channel.read()
        channel.send(**request)
        prompt = self.app.prompt()
        # The user sees the real command. Records below hide the values.
        self.assertIn("Command: deploy value-of-git '--x=value-of-npm'\n", prompt["summary"])
        self.app.decide(prompt, choice="window")
        grant = succeeds(channel.read())["grant"]
        channel.close()

        active = {g["kind"]: g for g in self.grants()}
        self.assertEqual(sorted(active), ["grant", "remembered-approval"])
        events = self.events("exec")
        self.assertEqual(len(events), 1)
        for record in (*active.values(), self.details(events[0])):
            self.assertEqual({c["id"] for c in record["credentials"]}, set(ids))
            self.assertEqual({c["name"]: c["envNames"] for c in record["credentials"]},
                             {"git": ["GIT_TOKEN"], "npm": ["NPM_TOKEN"]})
            self.assertEqual(record["credentialName"], "git, npm")
            self.assertEqual(record["operation"].count("[REDACTED]"), 2)
            self.assertNotIn("value-of", json.dumps(record))
        self.assertEqual(events[0]["scope"], f"{GIT}, {NPM}")
        self.assertNotIn("credentialSetID", events[0])
        for identifier in ids:
            self.assertEqual(len(self.events("exec", credentialSetID=identifier)), 1)
        self.assertEqual(self.events("exec", credentialSetID=other), [])

        # Ending the access in the App ends all of it, including reuse.
        self.as_app(op="release", grantID=grant["grantID"])
        self.assertEqual(self.grants(), [])
        for identifier in ids:
            ended = self.events("release", credentialSetID=identifier)
            self.assertEqual(len(ended), 2)
            for event in ended:
                self.assertEqual(self.details(event)["endReason"], "ended-by-user")
        self.assertFalse(self.ask(request, approved=False)[1]["ok"])

        text = self.log.read_text() + json.dumps(self.events())
        for value in ("value-of-git", "value-of-npm"):
            self.assertNotIn(value, text)
        self.assertTrue(self.ok(op="audit", verify=True)["auditChain"]["intact"])
        self.assertTrue(activity.released_format_is_intact(self.log.read_text().splitlines()))

    def test_an_expired_grant_is_recorded_with_every_credential(self):
        self.start()
        ids = self.add_pair()
        succeeds(self.ask(self.execute(use(GIT), use(NPM), ttl="1s"))[1])
        wait_for(lambda: self.events("expire"), 6)
        self.assertEqual(self.grants(), [])
        for identifier in ids:
            self.assertEqual(len(self.events("expire", credentialSetID=identifier)), 1)

    def test_changing_one_credential_ends_the_access(self):
        self.start()
        git = self.add("git", GIT, env=["GIT_TOKEN"])
        request = self.execute(use(GIT), use(NPM))
        for scope in (GIT, NPM):
            self.approved(op="policy_set", scope=scope, policyMode="window", window="1h")
        for name, change in {
            "edit": lambda i: self.as_app(op="update_credential", credentialSetID=i, value="n"),
            "scope": lambda i: self.ok(op="scope_rm", credentialSetID=i, scopes=[NPM]),
            "delete": lambda i: self.as_app(op="rm", credentialSetID=i),
        }.items():
            with self.subTest(name):
                npm = self.add(f"npm-{name}", NPM, env=["NPM_TOKEN"])
                succeeds(self.ask(request, choice="window")[1])
                self.assertEqual(len(self.grants()), 2)
                change(npm)
                self.assertEqual(self.grants(), [])
                if name != "delete":
                    self.as_app(op="rm", credentialSetID=npm)
        # A new name alone keeps issued access, as for one credential.
        npm = self.add("npm", NPM, env=["NPM_TOKEN"])
        succeeds(self.ask(request, choice="window")[1])
        self.as_app(op="update_credential", credentialSetID=git, name="renamed")
        self.assertEqual([g["credentialName"] for g in self.grants()], ["renamed, npm"])
        self.assertEqual([c["name"] for c in self.grants()[0]["credentials"]], ["renamed", "npm"])
        self.assertIn(npm, [c["id"] for c in self.grants()[0]["credentials"]])

    # 8. Mixed versions

    def impostor(self, hello):
        """A service that answers the handshake with `hello` and records requests."""
        requests = []
        server = socket.socket(socket.AF_UNIX)
        path = self.root / "old"
        path.unlink(missing_ok=True)
        server.bind(str(path))
        server.listen()
        self.addCleanup(server.close)

        def serve():
            while True:
                try:
                    peer, _ = server.accept()
                except OSError:
                    return
                with peer, peer.makefile("rwb") as stream:
                    stream.readline()
                    stream.write(json.dumps(hello).encode() + b"\n")
                    stream.flush()
                    line = stream.readline()
                    if line:
                        requests.append(json.loads(line))
                        stream.write(json.dumps({"ok": True, "requestID": "r", "injectEnv": {
                            "GIT_TOKEN": "only-one"}}).encode() + b"\n")
                        stream.flush()

        threading.Thread(target=serve, daemon=True).start()
        self.environment = {**os.environ, "SECRETBROKER_SOCK": str(path)}
        return requests

    def test_clients_refuse_a_service_without_the_feature(self):
        hello = {"op": "hello_ok", "contract": "0.1", "server": "old", "vaultState": "unlocked"}
        requests = self.impostor(hello)
        ran = self.root / "ran"
        process = self.cli(
            "exec", "--credential", GIT, "--credential", NPM, "--", "/usr/bin/touch", ran)
        _, errors = process.communicate(timeout=10)
        self.assertNotEqual(process.returncode, 0)
        self.assertIn("Update SecretBroker", errors)
        failed, text = self.mcp_result(self.mcp({
            "credentials": [{"scope": GIT}, {"scope": NPM}], "command": ["/usr/bin/touch", str(ran)]}))
        self.assertTrue(failed)
        self.assertIn("Update SecretBroker", text)
        self.assertEqual(requests, [])
        self.assertFalse(ran.exists())
        # One credential still works with that service, and in the old form.
        process = self.cli("exec", "--scope", GIT, "--", "/usr/bin/true")
        process.communicate(timeout=10)
        self.assertEqual(requests[0]["scope"], GIT)
        self.assertNotIn("credentials", requests[0])

    def test_the_request_has_no_field_an_older_service_could_run(self):
        requests = self.impostor({
            "op": "hello_ok", "contract": "0.1", "server": "new", "vaultState": "unlocked",
            "capabilities": [FEATURE]})
        self.cli("exec", "--credential", GIT, "--account", "a", "--env", "A", "--credential", NPM,
                 "--", "/usr/bin/true").communicate(timeout=10)
        self.assertEqual(requests[0]["credentials"], [
            {"scope": GIT, "account": "a", "envNames": ["A"]}, {"scope": NPM}])
        for field in ("scope", "account", "envNames"):
            self.assertNotIn(field, requests[0])

    def test_an_app_without_the_feature_is_never_asked(self):
        self.start(capabilities=OLD_APP)
        self.add_pair()
        response = self.rpc(**self.execute(use(GIT), use(NPM)))
        self.assert_refused(response, "POLICY_FORBIDDEN", "update", "app")
        self.assertTrue(self.app.is_quiet())
        self.app.channel.close()
        wait_for(lambda: b"" == self.app.channel.buffer, 1)
        response = self.rpc(**self.execute(use(GIT), use(NPM)))
        self.assert_refused(response, "POLICY_FORBIDDEN", "app")

    @unittest.skipUnless(OLD_BIN, "OLD_BIN is not set")
    def test_real_older_versions(self):
        self.start(binaries=OLD_BIN)
        self.add_pair()
        ran = self.root / "ran"
        process = self.cli(
            "exec", "--credential", GIT, "--credential", NPM, "--", "/usr/bin/touch", ran)
        self.assertIn("Update SecretBroker", process.communicate(timeout=10)[1])
        self.assertFalse(ran.exists())
        response = self.rpc(**self.execute(use(GIT), use(NPM)))
        self.lists_grants = self.rpc(op="list_grants")["ok"]
        self.assert_refused(response, "INVALID_ARGS", "scope")
        self.lists_grants = True
        self.assertTrue(self.app.is_quiet())
        # An older MCP server rejects the new argument form.
        failed, text = self.mcp_result(self.mcp({
            "credentials": [{"scope": GIT}, {"scope": NPM}], "command": ["/usr/bin/true"]},
            binaries=OLD_BIN))
        self.assertTrue(failed)
        self.assertIn("scope", text)
        # An older CLI refuses the new options, also with a new service.
        self.start()
        process = self.cli(
            "exec", "--credential", GIT, "--env", "A", "--credential", NPM, "--env", "B", "--",
            "/usr/bin/touch", ran, binaries=OLD_BIN)
        self.assertIn("--scope required", process.communicate(timeout=10)[1])
        self.assertNotEqual(process.returncode, 0)
        self.assertFalse(ran.exists())
        self.assertTrue(self.app.is_quiet())
        # Records of the new version stay readable and valid for the old one.
        succeeds(self.ask(self.execute(use(GIT), use(NPM)))[1])
        self.start(binaries=OLD_BIN)
        verified = self.ok(op="audit", verify=True)
        if "auditChain" in verified:
            self.assertTrue(verified["auditChain"]["intact"])
            name = self.details(self.events("exec")[0])["credentialName"]
            self.assertEqual(name, "git, npm")
        else:
            # These versions report in words, and list events without details.
            self.assertTrue(verified["message"].startswith("audit chain OK"), verified)
            self.assertNotIn("WARNING", verified["message"])
            event = [e for e in self.ok(op="audit")["audit"] if e["mode"] == "exec"][-1]
            self.assertEqual((event["scope"], event["result"]), (f"{GIT}, {NPM}", "OK"))


def run_side_by_side(file, case):
    """Each test starts its own daemon, so run them side by side."""
    pending, failed = list(unittest.TestLoader().getTestCaseNames(case)), []
    lock = threading.Lock()

    def work():
        while True:
            with lock:
                if not pending:
                    return
                name = pending.pop()
            result = subprocess.run(
                [sys.executable, file, f"{case.__name__}.{name}"], capture_output=True, text=True)
            with lock:
                skipped = "skipped=" in result.stderr
                print("FAIL" if result.returncode else "SKIP" if skipped else "PASS", name,
                      sep=": ", flush=True)
                if result.returncode:
                    failed.append(result.stderr)

    workers = [threading.Thread(target=work) for _ in range(4)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()
    print("\n".join(failed))
    return bool(failed)


if __name__ == "__main__":
    if len(sys.argv) > 1:
        unittest.main()
    sys.exit(run_side_by_side(__file__, MultipleCredentialsTest))
