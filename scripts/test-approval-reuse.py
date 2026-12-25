#!/usr/bin/env python3
"""Check approval modes and which program may reuse an approval, with synthetic data.

Usage: test-approval-reuse.py [unittest arguments]. Tests share nothing, so
separate test names can run at the same time. Set OLD_BIN to a directory with
binaries of an earlier version to also check a real return to that version.
"""

import importlib.util
import json
import os
import select
import subprocess
import sys
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "multiple", Path(__file__).with_name("test-multiple-credentials.py"))
multiple = importlib.util.module_from_spec(spec)
spec.loader.exec_module(multiple)
activity = multiple.activity
BIN, OLD_BIN, GIT, NPM, use = (
    multiple.BIN, multiple.OLD_BIN, multiple.GIT, multiple.NPM, multiple.use)
succeeds = multiple.succeeds

# Policies as earlier versions wrote them. The limits differ from the defaults.
EARLIER = [
    {"scope": GIT, "clientLabel": "*", "mode": "session", "defaultTTL": 120, "defaultMaxUses": 3},
    {"scope": NPM, "clientLabel": "debug.python3", "mode": "auto", "window": 600,
     "defaultTTL": 240, "defaultMaxUses": 2},
    {"scope": NPM, "clientLabel": "*", "mode": "auto", "defaultTTL": 60, "defaultMaxUses": 4},
    {"scope": "timed.example.test", "clientLabel": "*", "mode": "window", "window": 900,
     "defaultTTL": 300, "defaultMaxUses": 1},
    {"scope": "strict.example.test", "clientLabel": "*", "mode": "each-time",
     "defaultTTL": 30, "defaultMaxUses": 1},
]
# The same policies as this version reads and saves them.
CURRENT = [
    {**policy, "mode": "each-time", "replacedMode": policy["mode"]}
    if policy["mode"] in ("session", "auto") else policy for policy in EARLIER
]

# Sends one request twice, then replaces itself with a new program that does the
# same. The process number stays, as if the system had given it out again.
SAME_PID = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
static int ask(char **argv) {
  struct sockaddr_un address = {.sun_family = AF_UNIX};
  char line[65536];
  strcpy(address.sun_path, argv[1]);
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) return 3;
  FILE *peer = fdopen(fd, "r+");
  for (int frame = 2; frame < 4; frame++) {
    write(fd, argv[frame], strlen(argv[frame]));
    write(fd, "\n", 1);
    if (!fgets(line, sizeof(line), peer)) return 4;
  }
  fclose(peer);
  printf("%d %s", getpid(), line);
  fflush(stdout);
  return 0;
}
int main(int argc, char **argv) {
  if (argc != 5 || strlen(argv[1]) >= sizeof(((struct sockaddr_un *)0)->sun_path)) return 2;
  if (ask(argv) != 0 || ask(argv) != 0) return 5;
  if (strcmp(argv[4], "again") != 0) return 0;
  argv[4] = "last";
  execv(argv[0], argv);
  return 6;
}
"""


class MCP:
    """One running MCP server, as one agent keeps it open."""

    def __init__(self, test, **environment):
        self.process = subprocess.Popen(
            [BIN / "secretbroker-mcp"], env={**test.environment, **environment},
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)
        test.addCleanup(self.close)
        self.count = 0

    def send(self, tool, **arguments):
        self.count += 1
        self.process.stdin.write(json.dumps({
            "jsonrpc": "2.0", "id": self.count, "method": "tools/call",
            "params": {"name": tool, "arguments": arguments}}).encode() + b"\n")
        self.process.stdin.flush()

    def result(self):
        assert select.select([self.process.stdout], [], [], 20)[0], "the MCP server did not answer"
        result = json.loads(self.process.stdout.readline())["result"]
        assert not result["isError"], result
        return result["content"][0]["text"]

    def close(self):
        if self.process.poll() is None:
            self.process.stdin.close()
            self.process.wait(timeout=10)
            self.process.stdout.close()


class ApprovalReuseTest(multiple.MultipleCredentialsTest):
    """Uses the helpers of the parent, whose own tests are not repeated."""

    def policies(self):
        return self.ok(op="policy_list")["policies"]

    @property
    def policy_file(self):
        return self.home / "policies.json"

    def limited(self, *scopes, window="5m"):
        for scope in scopes:
            self.as_app(op="policy_set", scope=scope, policyMode="window", window=window)

    # Modes that are no longer available

    def test_retired_modes_are_refused_with_a_replacement(self):
        self.start()
        self.limited(GIT)
        before = self.policies()
        for mode in ("session", "auto"):
            for send in (self.rpc, lambda **request: self.as_app_raw(**request)):
                response = send(op="policy_set", scope=GIT, policyMode=mode)
                self.assertFalse(response["ok"])
                self.assertEqual(response["error"]["code"], "INVALID_ARGS")
                for part in (f"'{mode}'", "each-time", "window"):
                    self.assertIn(part, response["error"]["message"])
            process = self.cli("policy", "set", GIT, "--mode", mode)
            output, errors = process.communicate(timeout=10)
            self.assertEqual((process.returncode, output), (17, ""), errors)
            for part in (f"'{mode}'", "--mode each-time", "--mode window --window 5m"):
                self.assertIn(part, errors)
        self.assertTrue(self.app.is_quiet())
        self.assertEqual(self.policies(), before)

    def as_app_raw(self, **request):
        try:
            self.as_app(**request)
        except AssertionError as error:
            return {"ok": False, "error": error.args[0]}
        return {"ok": True}

    def test_the_command_line_refuses_retired_modes_by_itself(self):
        # An older service would still accept them.
        self.environment = {**os.environ, "SECRETBROKER_SOCK": str(self.root / "none")}
        process = self.cli("policy", "set", GIT, "--mode", "session")
        self.assertIn("--mode window --window 5m", process.communicate(timeout=10)[1])
        self.assertEqual(process.returncode, 17)

    def test_help_offers_only_the_current_modes(self):
        self.environment = dict(os.environ)
        text = self.cli("help").communicate(timeout=10)[0]
        self.assertIn("--mode each-time|window ", text)

    # Policies of earlier versions

    def test_earlier_policies_ask_every_time_and_keep_everything_else(self):
        original = json.dumps(EARLIER)
        self.policy_file.write_text(original)
        self.start()
        self.assertEqual(self.policies(), CURRENT)
        self.assertEqual(self.policy_file.read_text(), original)
        self.add_pair()
        requests = {
            "exec": {**self.execute(), "scope": GIT},
            "state": {"op": "state", "scope": GIT},
            "proxy": {"op": "grant", "scope": GIT},
            "auto": {"op": "grant", "scope": NPM},
            "several": self.execute(use(GIT), use(NPM)),
        }
        requests["exec"].pop("credentials")
        for name, request in requests.items():
            with self.subTest(name):
                for _ in range(2):
                    # An App of an earlier version can still answer "session".
                    prompt, response = self.ask(request, choice="session")
                    self.assertEqual(prompt["allowedGrants"], ["once"])
                    self.assertEqual(prompt["defaultWindowSecs"], 0)
                    self.assertEqual(succeeds(response)["grant"]["issuedVia"], "each-time")
        self.assertEqual([g for g in self.grants() if g["kind"] != "grant"], [])
        # The limits still come from the policy.
        prompt, response = self.ask(requests["proxy"])
        self.assertEqual((prompt["grantTTLSeconds"], prompt["grantMaxUses"]), (120, 3))

    def test_saving_keeps_the_other_policies_and_the_notice(self):
        self.policy_file.write_text(json.dumps(EARLIER))
        self.start()
        self.ok(op="policy_set", scope="new.example.test", policyMode="each-time")
        added = {"scope": "new.example.test", "clientLabel": "*", "mode": "each-time",
                 "defaultTTL": 300, "defaultMaxUses": 1}
        self.assertEqual(json.loads(self.policy_file.read_text()), CURRENT + [added])
        self.start()
        self.assertEqual(self.policies(), CURRENT + [added])

        listed = self.cli("policy", "list").communicate(timeout=10)[0]
        self.assertIn(f"{GIT} [*] = each-time (was session)\n", listed)
        self.assertIn(f"{NPM} [*] = each-time (was auto)\n", listed)
        self.assertIn("timed.example.test [*] = window\n", listed)
        self.assertIn("3 policies ask every time", listed)
        self.assertIn("--mode window --window 5m", listed)

        # Asking less often again needs approval. Choosing a mode ends the notice.
        self.approved(op="policy_set", scope=GIT, policyMode="window", window="1m")
        for client in ("*", "debug.python3"):
            self.as_app(op="policy_set", scope=NPM, policyMode="each-time", policyClient=client)
        self.assertFalse(any("replacedMode" in policy for policy in self.policies()))
        listed = self.cli("policy", "list").communicate(timeout=10)[0]
        self.assertNotIn("was ", listed)
        self.assertNotIn("NOTE", listed)

    def test_a_limited_policy_without_a_duration_asks_every_time(self):
        # Only a file that was edited by hand can lack the duration.
        broken = {"clientLabel": "*", "mode": "window", "defaultTTL": 300, "defaultMaxUses": 1}
        self.policy_file.write_text(json.dumps([
            {**broken, "scope": "*"},
            {**broken, "scope": GIT, "mode": "each-time"},
            {**broken, "scope": "timed.example.test", "window": 60}]))
        self.start()
        self.add_pair()
        # Removing the stricter policy uncovers the broken one, which is no looser.
        self.ok(op="policy_rm", scope=GIT)
        for request in ({"op": "grant", "scope": GIT}, self.execute(use(GIT), use(NPM))):
            for _ in range(2):
                prompt, response = self.ask(request, choice="window")
                self.assertEqual(prompt["allowedGrants"], ["once"])
                self.assertEqual(succeeds(response)["grant"]["issuedVia"], "each-time")

    def test_an_unknown_mode_still_stops_the_service(self):
        self.policy_file.write_text(json.dumps([{**EARLIER[0], "mode": "sometimes"}]))
        with self.assertRaises(AssertionError):
            multiple.wait_for = lambda condition, _: multiple.lifecycle.wait_for(condition, 2)
            self.start()
        self.assertIn("policy file", (self.root / "daemon.log").read_text())

    def test_no_approval_survives_a_restart(self):
        self.start()
        self.add_pair()
        self.limited(GIT)
        grant = {"op": "grant", "scope": GIT}
        succeeds(self.ask(grant, choice="window")[1])
        self.ok(**grant)
        self.start()
        self.assertEqual(self.grants(), [])
        succeeds(self.ask(grant)[1])

    @unittest.skipUnless(OLD_BIN, "OLD_BIN is not set")
    def test_a_real_older_version_is_never_looser(self):
        self.policy_file.write_text(json.dumps(EARLIER))
        self.start()
        self.add_pair()
        self.ok(op="policy_set", scope="new.example.test", policyMode="each-time")
        saved = self.policy_file.read_text()
        self.start(binaries=OLD_BIN)
        self.assertEqual({p["mode"] for p in self.policies()}, {"each-time", "window"})
        for scope in (GIT, NPM):
            for _ in range(2):
                prompt, response = self.ask({"op": "grant", "scope": scope}, choice="session")
                self.assertEqual(prompt["allowedGrants"], ["once"])
                self.assertEqual(succeeds(response)["grant"]["issuedVia"], "each-time")
        listed = self.cli("policy", "list", binaries=OLD_BIN).communicate(timeout=10)[0]
        self.assertIn(f"{GIT} [*] = each-time\n", listed)
        self.assertEqual(self.policy_file.read_text(), saved)
        # The older version can use and save its own modes, and returning works too.
        self.as_app(op="policy_set", scope=GIT, policyMode="session")
        self.start()
        modes = {(p["scope"], p["mode"], p.get("replacedMode")) for p in self.policies()}
        self.assertIn((GIT, "each-time", "session"), modes)
        self.assertIn((NPM, "each-time", None), modes)
        self.assertEqual(self.ask({"op": "grant", "scope": GIT})[0]["allowedGrants"], ["once"])

    # One running MCP server

    def test_each_mcp_server_asks_for_itself(self):
        self.start()
        self.add_pair()
        self.limited(GIT, NPM)
        both = [{"scope": GIT}, {"scope": NPM}]
        calls = [
            ("sb_exec", {"scope": GIT, "command": ["/usr/bin/true"], "client_label": "same"}),
            ("sb_exec", {"credentials": both, "command": ["/usr/bin/true"]}),
            ("sb_grant", {"scope": GIT, "max_uses": 2}),
            ("sb_get_state_file", {"scope": GIT}),
        ]
        first, second = MCP(self), MCP(self)
        for tool, arguments in calls:
            with self.subTest(tool, arguments=arguments):
                for server in (first, second):
                    server.send(tool, **arguments)
                    prompt = self.app.prompt()
                    self.assertEqual(prompt["allowedGrants"], ["once", "window"])
                    self.app.decide(prompt, choice="window")
                    server.result()
                # Now each has its own approval, under any name.
                for server in (first, second):
                    server.send(tool, **{**arguments, "client_label": "another name"})
                    server.result()
                self.assertTrue(self.app.is_quiet(0.2))
        remembered = [g for g in self.grants() if g["kind"] == "remembered-approval"]
        self.assertEqual(len(remembered), 2 * len(calls))
        self.assertEqual({g["client"]["pid"] for g in remembered},
                         {first.process.pid, second.process.pid})
        # A new server for the same agent starts without approvals.
        second.close()
        third = MCP(self)
        third.send(calls[0][0], **calls[0][1])
        self.app.decide(self.app.prompt(), choice="window")
        third.result()

    def test_the_prompt_says_who_can_reuse_the_approval(self):
        self.start()
        self.add_pair()
        server = MCP(self)
        for limited in (False, True):
            if limited:
                self.limited(GIT)
            command = self.cli("exec", "--scope", GIT, "--", "/usr/bin/true")
            prompt = self.app.prompt()
            self.assertEqual(prompt.get("reuseShared"), True if limited else None)
            self.app.decide(prompt)
            self.assertEqual(command.wait(timeout=10), 0, command.communicate())
            server.send("sb_grant", scope=GIT)
            prompt = self.app.prompt()
            self.assertEqual(prompt.get("reuseShared"), False if limited else None)
            self.app.decide(prompt)
            server.result()

    def test_simultaneous_requests_of_two_servers_each_ask(self):
        self.start()
        self.add_pair()
        self.limited(GIT)
        servers = [MCP(self), MCP(self)]
        for server in servers * 2:
            server.send("sb_grant", scope=GIT)
        for _ in servers:
            self.app.decide(self.app.prompt(), choice="window")
        for server in servers * 2:
            server.result()
        self.assertTrue(self.app.is_quiet())

    def test_one_server_asks_again_when_the_program_changes(self):
        self.start()
        self.add_pair()
        self.limited(GIT)
        script = self.root / "deploy.sh"
        script.write_text("#!/bin/sh\necho one\n")
        script.chmod(0o700)
        server = MCP(self)
        call = {"scope": GIT, "command": [str(script)]}
        for text, asks in (("one", True), ("one", False), ("two", True), ("two", False)):
            script.write_text(f"#!/bin/sh\necho {text}\n")
            server.send("sb_exec", **call)
            if asks:
                self.app.decide(self.app.prompt(), choice="window")
            self.assertIn(text, server.result())
        self.assertTrue(self.app.is_quiet())

    def test_a_process_number_used_again_does_not_carry_an_approval_over(self):
        self.start()
        self.add_pair()
        self.limited(GIT)
        source = self.root / "same-pid.c"
        source.write_text(SAME_PID)
        # Debug builds derive the role from the kernel-reported executable name.
        program = self.root / "secretbroker-mcp"
        subprocess.run(["xcrun", "clang", source, "-o", program], check=True)
        process = subprocess.Popen(
            [program, self.sock, json.dumps({"op": "hello", "contract": "0.1"}),
             json.dumps({"op": "grant", "scope": GIT}), "again"],
            stdout=subprocess.PIPE, text=True)
        for _ in range(2):
            self.app.decide(self.app.prompt(), choice="window")
        output = process.communicate(timeout=20)[0]
        self.assertEqual(process.returncode, 0)
        answers = [line.split(" ", 1) for line in output.splitlines()]
        self.assertEqual({int(pid) for pid, _ in answers}, {process.pid})
        self.assertEqual(len(answers), 4)
        for _, answer in answers:
            succeeds(json.loads(answer))
        self.assertTrue(self.app.is_quiet())

    def test_the_command_line_shares_a_limited_approval_with_itself_only(self):
        self.start()
        self.add_pair()
        self.limited(GIT, NPM)
        for arguments in (["--scope", GIT], ["--credential", GIT, "--credential", NPM]):
            for asks in (True, False):
                process = self.cli("exec", *arguments, "--", "/usr/bin/true")
                if asks:
                    self.app.decide(self.app.prompt(), choice="window")
                self.assertEqual(process.wait(timeout=20), 0)
                process.communicate()
            server = MCP(self)
            server.send("sb_exec", command=["/usr/bin/true"], **(
                {"scope": GIT} if arguments[0] == "--scope"
                else {"credentials": [{"scope": GIT}, {"scope": NPM}]}))
            self.app.decide(self.app.prompt())
            server.result()
        self.assertTrue(self.app.is_quiet())

    # Records of earlier versions

    def test_earlier_session_records_stay_readable_and_valid(self):
        client = {"declaredLabel": "agent", "uid": 501, "pid": 7, "exePath": "/x",
                  "codeSignature": "team:T;id:com.secretbroker.mcp;cdhash:c", "trusted": True,
                  "codeIdentifier": "com.secretbroker.mcp", "sessionID": "s", "role": "mcp"}
        previous, lines = "genesis", []
        for number, (mode, scope, via) in enumerate([
            ("policy-set", f"{GIT} [*]: each-time to session", "policy-relax"),
            ("proxy", GIT, "session"), ("proxy", GIT, "auto"),
        ]):
            event = {"ts": f"2026-12-01T00:00:0{number}Z", "requestID": f"r{number}",
                     "client": client, "scope": scope, "mode": mode, "decision": "approved",
                     "issuedVia": via, "rawExposure": False, "result": "OK",
                     "prevHash": previous, "hash": ""}
            body = json.dumps(event, separators=(",", ":"), sort_keys=True)
            body = body.replace("/", "\\/").encode()
            previous = event["hash"] = activity.sha(previous.encode(), body)
            lines.append(json.dumps(event, separators=(",", ":")).replace("/", "\\/"))
        self.log.write_text("\n".join(lines) + "\n")
        self.start()
        chain = self.ok(op="audit", verify=True)["auditChain"]
        self.assertEqual((chain["intact"], chain["verifiedEvents"]), (True, 3))
        self.assertEqual([e["issuedVia"] for e in self.events()],
                         ["auto", "session", "policy-relax"])
        self.add_pair()
        self.assertTrue(self.ok(op="audit", verify=True)["auditChain"]["intact"])
        self.assertIn("each-time to session", self.cli("audit").communicate(timeout=10)[0])


# Keep the helpers, not the tests, of the parent.
for name in dir(multiple.MultipleCredentialsTest):
    if name.startswith("test_"):
        setattr(ApprovalReuseTest, name, None)

if __name__ == "__main__":
    if len(sys.argv) > 1:
        unittest.main()
    sys.exit(multiple.run_side_by_side(__file__, ApprovalReuseTest))
