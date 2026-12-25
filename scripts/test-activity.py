#!/usr/bin/env python3
"""Check audit details, history paging, and ending one grant, with synthetic data.

Usage: test-activity.py [unittest arguments]. Tests share nothing, so separate
test names can run at the same time.
"""

import hashlib
import importlib.util
import json
import os
import subprocess
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "lifecycle", Path(__file__).with_name("test-broker-lifecycle.py"))
lifecycle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lifecycle)
Channel, succeeds, wait_for = lifecycle.Channel, lifecycle.succeeds, lifecycle.wait_for

BIN = Path(os.environ.get("BIN", ".build/debug")).resolve()
SCOPE = "127.0.0.1:9"  # The discard port: nothing answers, so no request leaves.
TOKEN = "fake token/it's+40%"


def sha(*parts):
    return "sha256:" + hashlib.sha256(b"".join(parts)).hexdigest()


def released_format_is_intact(lines):
    """Verify a log the way versions without `detail` do.

    They decode the fields they know, drop the rest, and hash that."""
    previous = "genesis"
    for line in lines:
        event = json.loads(line)
        event.pop("detail", None)
        event.pop("detailHash", None)
        claimed, event["hash"] = event["hash"], ""
        body = json.dumps(event, separators=(",", ":"), ensure_ascii=False)
        body = body.replace("/", "\\/").encode()
        if event["prevHash"] != previous or sha(previous.encode(), body) != claimed:
            return False
        previous = claimed
    return True


class ActivityTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="sb-act.", dir="/private/tmp")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.home = self.root / "data"
        self.home.mkdir()
        self.log = self.home / "audit.log"
        self.sock = self.root / "s"
        self.daemon = None
        self.addCleanup(self.stop)

    def start(self, **extra):
        self.stop()
        environment = {
            key: value for key, value in os.environ.items()
            if not key.startswith(("SECRETBROKER_", "KEYBROKER_"))
        }
        environment.update(
            SECRETBROKER_HOME=str(self.home), SECRETBROKER_SOCK=str(self.sock),
            SECRETBROKER_DEV_FILEKEY="1", SECRETBROKER_DEV_ALLOW_UNSIGNED="1",
            SECRETBROKER_DEV_APPROVE="1", SECRETBROKER_REAP_INTERVAL="1", **extra)
        self.environment = environment
        with (self.root / "daemon.log").open("ab") as output:
            self.daemon = subprocess.Popen(
                [BIN / "secretbrokerd"], env=environment, stdout=output, stderr=output)
        wait_for(self.sock.exists, 10)
        return self

    def stop(self):
        if self.daemon:
            self.daemon.terminate()
            self.daemon.wait(timeout=10)
            self.daemon = None
            self.sock.unlink(missing_ok=True)

    def rpc(self, **request):
        channel = Channel(self.sock)
        try:
            channel.send(**request)
            return channel.read()
        finally:
            channel.close()

    def ok(self, **request):
        return succeeds(self.rpc(**request))

    def add(self, name="demo", value=TOKEN, scope=SCOPE):
        return self.ok(op="add", name=name, value=value, scopes=[scope])["credentials"][0]["id"]

    def grants(self):
        return self.ok(op="list_grants")["activeGrants"]["grants"]

    def page(self, limit=50, **filters):
        return self.ok(op="audit", limit=limit, **filters)["auditPage"]

    def events(self, mode=None, **filters):
        events = self.page(**filters)["events"]
        return [event for event in events if mode in (None, event["mode"])]

    def details(self, event):
        return json.loads(event["detail"])

    def fetch(self, grant):
        request = urllib.request.Request(
            grant["proxyEndpoint"] + "/", headers={"X-SecretBroker-Token": grant["proxyToken"]})
        try:
            return urllib.request.urlopen(request, timeout=10).status
        except urllib.error.HTTPError as error:
            return error.code

    # Audit details

    def test_records_say_what_was_approved_without_known_values(self):
        self.start()
        self.add()
        self.add("other", "another-fake-value", "other.example")
        escaped = TOKEN.replace("'", "'\\''")
        self.ok(op="exec", scope=SCOPE, command=[
            "deploy", "--key", TOKEN, "--url", "https://x.example/?k=fake%20token%2Fit%27s%2B40%25",
            "--also", "another-fake-value", "line\nbreak"])
        event = self.events("exec")[0]
        details = self.details(event)
        self.assertEqual(details["credentialName"], "demo")
        self.assertIn("deploy --key", details["operation"])
        self.assertIn("line\\u{A}break", details["operation"])
        self.assertEqual(details["operation"].count("[REDACTED]"), 3, details)
        self.assertEqual(event["client"]["codeIdentifier"][:6], "debug.")
        text = self.log.read_text()
        for value in (TOKEN, escaped, escaped.replace("\\", "\\\\"), "fake%20token", "another-fake"):
            self.assertNotIn(value, text)
            self.assertNotIn(value.replace("/", "\\/"), text)

    def test_reused_approval_is_distinguished_from_a_new_one(self):
        self.start()
        self.add()
        self.ok(op="policy_set", scope=SCOPE, policyMode="window", window="5m")
        for _ in range(2):
            self.ok(op="grant", scope=SCOPE)
        reused = [self.details(event).get("reusedApproval") for event in self.events("proxy")]
        self.assertEqual(reused, [True, None])

    def test_expired_and_used_up_grants_are_recorded(self):
        self.start()
        self.add()
        short = self.ok(op="grant", scope=SCOPE, ttl="1s", maxUses=5)["grant"]["grantID"]
        single = self.ok(op="grant", scope=SCOPE, maxUses=1)
        self.assertEqual(self.fetch(single), 502)
        self.assertEqual(self.fetch(single), 410)
        wait_for(lambda: len(self.events("expire")) == 2, 6)
        reasons = {event["grantID"]: self.details(event) for event in self.events("expire")}
        self.assertEqual(reasons[short]["endReason"], "expired")
        self.assertEqual(reasons[single["grant"]["grantID"]]["endReason"], "used-up")
        self.assertEqual({d["credentialName"] for d in reasons.values()}, {"demo"})
        # A used-up grant still answers 410, as documented.
        self.assertEqual(self.fetch(single), 410)

    # Compatibility

    def test_git_requests_keep_their_details_and_warnings(self):
        self.start()
        self.add()
        program = "/usr/bin/git"
        digest = hashlib.sha256(Path(program).read_bytes()).hexdigest()
        self.ok(
            op="exec", scope=SCOPE, command=["git", "push", "origin", TOKEN],
            commandTarget={
                "workingDirectory": "/", "environmentDigest": "0" * 64,
                "files": [{"role": "Program", "path": program, "resolvedPath": program,
                           "digest": digest}],
            },
            commandContext={
                "details": ["Branch: main", "Remote: origin https://example.invalid/r.git"],
                "warnings": ["Repository hooks can run programs that read the credential: pre-push"],
                "digest": "1" * 64,
            })
        operation = self.details(self.events("exec")[0])["operation"].splitlines()
        self.assertIn("Command: git push origin '[REDACTED]'", operation)
        self.assertIn("WARNING: Repository hooks can run programs that read the credential: pre-push",
                      operation)
        self.assertIn("Git and the programs it starts can read this credential.", operation)
        self.assertIn("Branch: main", operation)

    def test_a_failed_start_is_recorded_once_and_keeps_the_log_valid(self):
        self.start()
        self.add()
        self.stop()
        key = self.home / "dev-master.key"
        saved = key.read_bytes()
        key.unlink()
        before = (self.home / "vault.enc").read_bytes()
        for _ in range(3):  # The app retries by itself.
            failed = subprocess.run([BIN / "secretbrokerd"], env=self.environment,
                                    capture_output=True, text=True, timeout=20)
            self.assertIn("fatal (key-missing)", failed.stderr)
        self.assertFalse(key.exists())
        self.assertEqual((self.home / "vault.enc").read_bytes(), before)
        key.write_bytes(saved)
        self.start()
        failures = self.events("start-failed")
        self.assertEqual([event["scope"] for event in failures], ["key-missing"])
        self.assertEqual(len(self.events("start-failed", outcome="failed")), 1)
        self.assertTrue(self.ok(op="audit", verify=True)["auditChain"]["intact"])
        self.assertTrue(released_format_is_intact(self.log.read_text().splitlines()))

    def test_versions_without_details_still_accept_the_log(self):
        self.start()
        self.add()
        self.ok(op="exec", scope=SCOPE, command=["true", "ünïcode/path"])
        self.stop()
        lines = self.log.read_text().splitlines()
        self.assertTrue(any("detailHash" in line for line in lines))
        self.assertTrue(released_format_is_intact(lines))
        # Such a version appends its own records; both kinds then verify together.
        old = json.loads(lines[-1])
        previous = old["hash"]
        old.pop("detail", None), old.pop("detailHash", None)
        old["prevHash"], old["hash"] = previous, ""
        body = json.dumps(old, separators=(",", ":"), ensure_ascii=False).replace("/", "\\/")
        old["hash"] = sha(previous.encode(), body.encode())
        with self.log.open("a") as output:
            output.write(
                json.dumps(old, separators=(",", ":"), ensure_ascii=False).replace("/", "\\/")
                + "\n")
        self.start()
        self.ok(op="exec", scope=SCOPE, command=["false"])
        chain = self.ok(op="audit", verify=True)["auditChain"]
        self.assertEqual((chain["intact"], chain["verifiedEvents"]), (True, len(lines) + 2))
        self.assertNotIn("auditNotices", self.ok(op="status")["status"])
        self.assertNotIn("detail", self.events("exec")[1])

    def test_details_from_a_later_version_still_verify(self):
        self.start()
        self.add()
        self.stop()
        lines = self.log.read_text().splitlines()
        event = json.loads(lines[0])
        detail = json.dumps({"credentialName": "demo", "taskID": "t1", "nested": {"n": [1.50]}})
        event["detail"] = detail
        event["detailHash"] = sha(b"genesis", event["hash"].encode(), detail.encode())
        self.log.write_text(json.dumps(event) + "\n")
        self.start()
        self.assertTrue(self.ok(op="audit", verify=True)["auditChain"]["intact"])
        self.assertEqual(self.events("add")[0]["detail"], detail)

    def test_changed_or_removed_details_break_the_chain(self):
        self.start()
        self.add()
        for name in ("first", "second"):
            self.ok(op="exec", scope=SCOPE, command=[name])
        original = self.log.read_text().splitlines()
        for change in ("edit", "strip", "hash-only"):
            event = json.loads(original[1])
            if change == "edit":
                event["detail"] = event["detail"].replace("first", "other")
            else:
                event.pop("detail")
                if change == "strip":
                    event.pop("detailHash")
            self.log.write_text("\n".join([original[0], json.dumps(event), original[2]]) + "\n")
            chain = self.ok(op="audit", verify=True)["auditChain"]
            self.assertFalse(chain["intact"], change)

    # Active grants

    def test_ending_one_grant_leaves_the_others(self):
        self.start()
        self.add()
        first = self.ok(op="grant", scope=SCOPE, maxUses=3)
        second = self.ok(op="grant", scope=SCOPE, maxUses=3, ttl="10m")
        jar = Path(self.ok(op="exec", scope=SCOPE, command=["sleep", "5"])["materialPath"])
        self.assertEqual(self.fetch(second), 502)
        listed = {grant["id"]: grant for grant in self.grants()}
        self.assertEqual(len(listed), 3)
        item = listed[second["grant"]["grantID"]]
        self.assertEqual((item["kind"], item["credentialName"], item["scope"], item["mode"]),
                         ("grant", "demo", SCOPE, "proxy"))
        self.assertEqual(item["limits"], [{"operation": "request", "max": 3, "remaining": 2}])
        self.assertIn("expiresAt", item)
        self.assertIn("client", item)
        self.assertNotIn(TOKEN, json.dumps(listed))
        self.assertNotIn(second["proxyToken"], json.dumps(listed))

        self.ok(op="release", grantID=first["grant"]["grantID"])
        self.assertEqual(self.fetch(first), 404)
        self.assertEqual(self.fetch(second), 502)
        self.assertTrue(jar.exists())
        self.ok(op="release", grantID=jar.parent.name)
        self.assertFalse(jar.parent.exists())
        self.assertEqual([grant["id"] for grant in self.grants()], [second["grant"]["grantID"]])
        release = self.events("release")[-1]
        self.assertEqual(self.details(release)["credentialName"], "demo")

    def test_remembered_approval_is_listed_and_can_be_ended(self):
        self.start()
        self.add()
        self.ok(op="policy_set", scope=SCOPE, policyMode="session")
        grant = self.ok(op="grant", scope=SCOPE)["grant"]["grantID"]
        remembered = [item for item in self.grants() if item["kind"] == "remembered-approval"]
        self.assertEqual(len(remembered), 1)
        self.assertNotIn("expiresAt", remembered[0])
        # The CLI releases its grant after every command; that must keep the approval.
        self.ok(op="release", grantID=grant)
        self.assertEqual([item["id"] for item in self.grants()], [remembered[0]["id"]])
        self.ok(op="release", grantID=remembered[0]["id"])
        self.assertEqual(self.grants(), [])
        self.ok(op="grant", scope=SCOPE)
        self.assertNotIn("reusedApproval", self.details(self.events("proxy")[0]))

    def test_ending_a_grant_in_the_app_also_forgets_its_approval(self):
        self.start()
        self.add()
        self.ok(op="policy_set", scope=SCOPE, policyMode="session")
        grant = self.ok(op="grant", scope=SCOPE)["grant"]["grantID"]
        # Debug builds derive the App role from the executable name.
        app = self.root / "SecretBrokerDev"
        app.write_bytes((BIN / "secretbroker").read_bytes())
        app.chmod(0o700)
        subprocess.run([app, "release", "--grant", grant], env=self.environment, check=True,
                       stdout=subprocess.DEVNULL)
        self.assertEqual(self.grants(), [])

    def test_app_is_told_how_many_grants_are_active(self):
        self.start()
        self.add()
        first = self.ok(op="grant", scope=SCOPE, maxUses=1)
        approver = Channel.__new__(Channel)
        approver.socket = lifecycle.socket.socket(lifecycle.socket.AF_UNIX)
        approver.socket.connect(str(self.sock))
        approver.buffer = b""
        self.addCleanup(approver.close)
        approver.send(op="hello_approver", contract="0.1", capabilities=["active-grants-v1"])
        self.assertEqual(approver.read()["op"], "hello_ok")
        frame = approver.read()
        self.assertEqual((frame["op"], frame["count"]), ("grants_changed", 1))
        self.assertIn("nextExpiry", frame)
        self.fetch(first)
        frame = approver.read()
        self.assertEqual((frame["op"], frame["count"]), ("grants_changed", 0))

    def test_ending_everything_empties_the_list(self):
        self.start()
        self.add()
        self.ok(op="policy_set", scope=SCOPE, policyMode="session")
        for _ in range(2):
            self.ok(op="grant", scope=SCOPE)
        self.ok(op="panic")
        self.assertEqual(self.grants(), [])

    # Retention

    LIMIT = 20_000

    def flood(self, count=400, **request):
        """Repeat a request that needs no approval."""
        for number in range(count):
            self.rpc(**(request or dict(op="release", grantID=f"gr_{number:08x}")))
        # A full log is verified in the background before it is replaced.
        time.sleep(0.3)

    def history(self):
        events, cursor = [], None
        while True:
            page = self.page(limit=200, **({"cursor": cursor} if cursor else {}))
            events += page["events"]
            cursor = page.get("nextCursor")
            if not cursor:
                return events, page["coverage"]

    def modes(self):
        return [event["mode"] for event in self.history()[0] if event["mode"] != "release"]

    def log_bytes(self):
        return sum(file.stat().st_size for file in self.home.glob("audit.log*"))

    def test_requests_without_effect_do_not_displace_other_records(self):
        self.start(SECRETBROKER_AUDIT_MAX_BYTES=str(self.LIMIT))
        self.add()
        self.ok(op="exec", scope=SCOPE, command=["true"])
        self.ok(op="policy_set", scope="other.example", policyMode="each-time")
        recorded = self.modes()
        self.assertEqual(sorted(recorded), ["add", "exec", "policy-set"])
        self.assertNotIn("completeSince", self.history()[1])
        self.flood()
        self.assertEqual(self.modes(), recorded)
        self.assertLess(self.log_bytes(), 6 * self.LIMIT)
        self.assertLess(len(self.history()[0]), 403)
        self.assertIn("completeSince", self.history()[1])
        self.assertTrue(self.ok(op="audit", verify=True)["auditChain"]["intact"])
        self.stop()
        self.start(SECRETBROKER_AUDIT_MAX_BYTES=str(self.LIMIT))
        self.flood()
        self.assertEqual(self.modes(), recorded)
        self.assertEqual(self.ok(op="status")["status"].get("auditNotices", []), [])

    def test_reused_approvals_do_not_displace_approvals_or_changes(self):
        self.start(SECRETBROKER_AUDIT_MAX_BYTES=str(self.LIMIT))
        self.add()
        self.ok(op="policy_set", scope="other.example", policyMode="each-time")
        self.ok(op="policy_set", scope=SCOPE, policyMode="session")
        self.flood(300, op="grant", scope=SCOPE)
        events, coverage = self.history()
        modes = [event["mode"] for event in events]
        self.assertEqual(modes[-4:], ["proxy", "policy-set", "policy-set", "add"])
        asked = [event for event in events if event["mode"] == "proxy"
                 and not self.details(event).get("reusedApproval")]
        self.assertEqual(len(asked), 1)
        self.assertLess(len(events), 304)
        self.assertLess(self.log_bytes(), 6 * self.LIMIT)
        # Some use without asking is gone, and the history says since when.
        self.assertIn("usesSince", coverage)
        self.assertNotIn("approvalsSince", coverage)
        self.assertNotIn("changesSince", coverage)

    def test_changed_logs_are_kept_and_reported_when_they_rotate(self):
        for name, change in (
            ("audit.log", lambda text: text.replace("gr_", "gx_").replace('"release"', '"relEase"', 1)),
            ("audit.log", lambda text: "".join(text.splitlines(True)[:-3])),
            ("audit.log.1", lambda text: text.replace('"release"', '"relEase"', 1)),
        ):
            with self.subTest(name=name):
                self.start(SECRETBROKER_AUDIT_MAX_BYTES=str(self.LIMIT))
                self.flood(80)
                file = self.home / name
                changed = change(file.read_text())
                file.write_text(changed)
                self.flood(80)
                wait_for(lambda: list(self.home.glob("audit.log.invalid-*")), 10)
                kept = list(self.home.glob("audit.log.invalid-*"))
                self.assertEqual(len(kept), 1)
                self.assertTrue(kept[0].read_text().startswith(changed))
                notices = self.ok(op="status")["status"]["auditNotices"]
                self.assertEqual(len(notices), 1)
                self.assertIn(kept[0].name, notices[0])
                self.assertIn("audit-recovery", self.modes())
                self.stop()
                for file in self.home.glob("audit.log*"):
                    file.unlink()

    def test_paging_continues_when_its_file_is_retired(self):
        self.start(SECRETBROKER_AUDIT_MAX_BYTES=str(self.LIMIT))
        for number in range(3):
            self.add(name=f"demo{number}")
        first = self.page(limit=1)
        self.flood()
        rest = self.page(limit=200, cursor=first["nextCursor"])["events"]
        names = [self.details(event)["credentialName"] for event in rest if event["mode"] == "add"]
        # Records from the second of the cursor may repeat, but none is skipped.
        self.assertEqual(names[-2:], ["demo1", "demo0"])

    def test_a_log_that_cannot_be_condensed_is_not_dropped(self):
        self.start(SECRETBROKER_AUDIT_MAX_BYTES=str(self.LIMIT))
        self.add()
        blocker = self.home / "audit.log.kept.new"
        blocker.mkdir()
        (blocker / "x").touch()
        self.flood(200)
        self.assertIn("add", self.modes_in(self.log, self.home / "audit.log.1"))

    def modes_in(self, *files):
        return [json.loads(line)["mode"] for file in files
                for line in file.read_text().splitlines()]

    # History

    def fill(self, count, path=None, start=0):
        """Write a valid log in the format of versions without details."""
        client = {"codeSignature": "x", "exePath": "/x", "pid": 1, "uid": 1, "trusted": True}
        previous, lines = "genesis", []
        for number in range(start, start + count):
            event = {
                "client": dict(sorted(client.items())),
                "credentialSetID": f"cs_{number % 2}",
                "decision": "denied" if number % 5 == 0 else "approved", "hash": "",
                "prevHash": previous, "rawExposure": False, "requestID": str(number),
                "result": "APPROVAL_DENIED" if number % 5 == 0 else "OK", "scope": "old.example",
                "ts": "2026-01-01T00:00:00Z", "mode": "exec",
            }
            event = dict(sorted(event.items()))
            body = json.dumps(event, separators=(",", ":"))
            event["hash"] = previous = sha(previous.encode(), body.encode().replace(b"/", b"\\/"))
            lines.append(json.dumps(event, separators=(",", ":")).replace("/", "\\/"))
        (path or self.log).write_text("\n".join(lines) + "\n")

    def test_history_pages_newest_first_across_a_rotated_log(self):
        self.fill(250, self.home / "audit.log.1")
        self.fill(130, start=250)
        self.start()
        self.assertEqual(self.ok(op="audit", verify=True)["auditChain"]["verifiedEvents"], 380)
        seen, cursor = [], None
        while True:
            page = self.page(limit=100, **({"cursor": cursor} if cursor else {}))
            self.assertLessEqual(len(page["events"]), 100)
            seen += [event["requestID"] for event in page["events"]]
            if len(seen) == 100:
                # Records written meanwhile must not shift later pages.
                self.add()
            cursor = page.get("nextCursor")
            if not cursor:
                break
        self.assertEqual(seen, [str(number) for number in reversed(range(380))])

    def test_history_filters_by_credential_and_result(self):
        self.fill(50)
        self.start()
        self.assertEqual(len(self.events(credentialSetID="cs_1")), 25)
        denied = self.events(outcome="denied")
        self.assertEqual(len(denied), 10)
        self.assertEqual(len(self.events(outcome="denied", credentialSetID="cs_0")), 5)
        self.assertEqual(self.rpc(op="audit", limit=5, outcome="nonsense")["error"]["code"],
                         "INVALID_ARGS")
        self.assertEqual(self.rpc(op="audit", limit=5, cursor="x")["error"]["code"],
                         "INVALID_ARGS")

    def test_a_full_log_stays_readable_and_fast(self):
        self.fill(5000)
        self.start()
        began = time.monotonic()
        page = self.page(limit=100)
        self.assertLess(time.monotonic() - began, 1)
        self.assertEqual(len(page["events"]), 100)
        result = subprocess.run(
            [BIN / "secretbroker", "audit", "--json"], env=self.environment, check=True,
            capture_output=True)
        events = json.loads(result.stdout)["audit"]
        self.assertEqual([event["requestID"] for event in events], [str(n) for n in range(5000)])

    def test_oversized_client_text_cannot_hide_history(self):
        self.start()
        self.add()
        channel = Channel.__new__(Channel)
        channel.socket = lifecycle.socket.socket(lifecycle.socket.AF_UNIX)
        channel.socket.connect(str(self.sock))
        channel.buffer = b""
        channel.send(op="hello", contract="0.1", clientLabel="x" * 900_000)
        channel.read()
        channel.send(op="exec", scope=SCOPE, command=["true"])
        succeeds(channel.read())
        channel.close()
        self.assertEqual([event["mode"] for event in self.events()], ["exec", "add"])

    def test_a_blocked_history_read_reports_an_error(self):
        self.start()
        self.add()
        self.log.chmod(0)
        self.assertEqual(self.rpc(op="audit", limit=5)["error"]["code"], "INTERNAL")
        self.log.chmod(0o600)


if __name__ == "__main__":
    unittest.main()
