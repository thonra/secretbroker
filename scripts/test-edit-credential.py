#!/usr/bin/env python3
"""Exercise App-only edits to a stored Secret with synthetic data."""

import hashlib
import importlib.util
import json
import os
import subprocess
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("lifecycle", ROOT / "test-broker-lifecycle.py")
lifecycle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lifecycle)
Channel, succeeds, fails_with, wait_for = (
    lifecycle.Channel, lifecycle.succeeds, lifecycle.fails_with, lifecycle.wait_for
)

# Debug daemons derive the App role from the peer's executable name.
RELAY = r"""
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
int main(int argc, char **argv) {
  struct sockaddr_un address = {.sun_family = AF_UNIX};
  char line[65536];
  if (argc != 2 || strlen(argv[1]) >= sizeof(address.sun_path)) return 2;
  strcpy(address.sun_path, argv[1]);
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) return 3;
  FILE *peer = fdopen(fd, "r+");
  while (fgets(line, sizeof(line), stdin)) {
    write(fd, line, strlen(line));
    if (!fgets(line, sizeof(line), peer)) return 4;
    fputs(line, stdout);
  }
  return 0;
}
"""

# Older versions could store two credentials with one name. The daemon no longer
# creates them, so rename one directly in the isolated development vault.
RENAME_IN_VAULT = r"""
import CryptoKit
import Foundation
let arguments = CommandLine.arguments
let vault = URL(fileURLWithPath: arguments[1] + "/vault.enc")
let keyFile = URL(fileURLWithPath: arguments[1] + "/dev-master.key")
let key = SymmetricKey(data: try Data(contentsOf: keyFile))
let plain = try AES.GCM.open(.init(combined: Data(contentsOf: vault)), using: key)
var blob = try JSONSerialization.jsonObject(with: plain) as! [String: Any]
var sets = blob["sets"] as! [[String: Any]]
sets[sets.firstIndex { $0["id"] as? String == arguments[2] }!]["name"] = arguments[3]
blob["sets"] = sets
let edited = try JSONSerialization.data(withJSONObject: blob)
try AES.GCM.seal(edited, using: key).combined!.write(to: vault)
"""


def run(directory):
    path = directory / "broker.sock"
    home = directory / "data"
    binaries = Path(os.environ.get("BIN", ".build/debug")).resolve()
    source = directory / "relay.c"
    source.write_text(RELAY)
    app = directory / "SecretBrokerApp"
    subprocess.run(["xcrun", "clang", source, "-o", app], check=True)
    environment = {
        key: value for key, value in os.environ.items()
        if not key.startswith(("SECRETBROKER_", "KEYBROKER_"))
    }
    environment.update(
        SECRETBROKER_HOME=str(home), SECRETBROKER_SOCK=str(path),
        SECRETBROKER_DEV_FILEKEY="1", SECRETBROKER_DEV_ALLOW_UNSIGNED="1",
        SECRETBROKER_DEV_NO_PROMPT="1",
        SECRETBROKER_APPROVAL_TIMEOUT="8",
    )

    def launch(log):
        path.unlink(missing_ok=True)
        return subprocess.Popen(
            [binaries / "secretbrokerd"], env=environment, stdin=subprocess.DEVNULL,
            stdout=log, stderr=log,
        )

    with (directory / "daemon.log").open("ab") as log, launch(log) as daemon:
        try:
            wait_for(path.exists, 5)

            def rpc(**request):
                channel = Channel(path)
                try:
                    channel.send(**request)
                    return channel.read()
                finally:
                    channel.close()

            def edit(**fields):
                hello = {"op": "hello", "contract": "0.1", "clientLabel": "SecretBroker.app"}
                request = {"op": "update_credential", "credentialSetID": identifier, **fields}
                output = subprocess.run(
                    [app, path], check=True, capture_output=True, text=True,
                    input="".join(json.dumps(frame) + "\n" for frame in (hello, request)),
                ).stdout
                assert "original-value" not in output and "replacement-value" not in output
                assert "rotated-value" not in output
                return json.loads(output.splitlines()[1])

            def prompted(choice, **request):
                """Send a request that must open an approval prompt."""
                channel = Channel(path)
                channel.send(**request)
                prompt = approver.read()
                assert prompt["op"] == "approval_request", prompt
                approver.send(
                    op="approval_decision", id=prompt["id"], approved=True, grantScope=choice
                )
                response = succeeds(channel.read())
                channel.close()
                return response

            def stored():
                return next(
                    c for c in succeeds(rpc(op="list"))["credentials"] if c["id"] == identifier
                )

            def injects(response, name, value):
                return response["injectEnv"].get(name) == value

            approver = Channel(path, approver=True)
            scope = "edit.example.test"
            identifier = succeeds(rpc(
                op="add", name="before", value="original-value", scopes=[scope],
                envNames=["OLD_TOKEN"],
            ))["credentials"][0]["id"]
            prompted("once", op="policy_set", scope=scope, policyMode="window", window="1h")
            # Reusable approvals require the client to bind the program and directory.
            program = "/usr/bin/true"
            digest = hashlib.sha256(Path(program).read_bytes()).hexdigest()
            target = {
                "workingDirectory": "/", "environmentDigest": hashlib.sha256().hexdigest(),
                "files": [{
                    "role": "Program", "path": program, "resolvedPath": program, "digest": digest,
                }],
            }
            execute = {
                "op": "exec", "scope": scope, "command": [program], "commandTarget": target
            }
            grant = {"op": "grant", "scope": scope, "maxUses": 5}

            fails_with(
                rpc(op="update_credential", credentialSetID=identifier, name="hijacked"),
                "POLICY_FORBIDDEN",
            )
            assert stored()["name"] == "before"
            print("PASS: only the App can edit a stored Secret")

            assert injects(prompted("window", **execute), "OLD_TOKEN", "original-value")
            assert succeeds(rpc(**execute))["grant"]["issuedVia"] == "window"
            prompted("once", **grant)

            succeeds(edit(name="after"))
            assert stored()["name"] == "after"
            assert rpc(op="status")["status"]["activeGrants"] > 0
            active = succeeds(rpc(op="list_grants"))["activeGrants"]["grants"]
            assert active and {item["credentialName"] for item in active} == {"after"}, active
            prompted("window", **execute)
            print("PASS: a rename keeps grants and asks again under the new name")

            proxy = prompted("once", **grant)
            state = prompted("once", op="state", scope=scope)
            assert Path(state["stateFile"]["path"]).exists()
            assert succeeds(rpc(**execute))["grant"]["issuedVia"] == "window"
            waiting = Channel(path)
            waiting.send(**(grant | {"maxUses": 6}))
            pending = approver.read()

            succeeds(edit(value="replacement-value"))
            approver.send(
                op="approval_decision", id=pending["id"], approved=True, grantScope="once"
            )
            fails_with(waiting.read(), "APPROVAL_DENIED")
            waiting.close()
            assert rpc(op="status")["status"]["activeGrants"] == 0
            assert not Path(state["stateFile"]["path"]).exists()
            try:
                urllib.request.urlopen(urllib.request.Request(
                    proxy["proxyEndpoint"],
                    headers={"X-SecretBroker-Token": proxy["proxyToken"]},
                ), timeout=5)
            except urllib.error.HTTPError as error:
                assert error.code == 404 and b"unknown grant" in error.read()
            else:
                raise AssertionError("a revoked proxy grant still worked")
            assert injects(prompted("window", **execute), "OLD_TOKEN", "replacement-value")
            print("PASS: a new value ends cached approvals, pending prompts and active grants")

            for change in ({"envNames": ["NEW_TOKEN"]}, {"header": "X-API-Key"}):
                prompted("once", **grant)
                succeeds(edit(**change))
                assert rpc(op="status")["status"]["activeGrants"] == 0
                assert injects(prompted("window", **execute), "NEW_TOKEN", "replacement-value")
            meta = stored()
            assert meta["injectEnv"] == ["NEW_TOKEN"] and meta["injectHeader"] == "X-API-Key"
            succeeds(edit(envNames=[], header=""))
            meta = stored()
            assert "injectEnv" not in meta and "injectHeader" not in meta

            prompted("window", **execute)
            succeeds(edit(name="after", envNames=[], header=""))
            assert succeeds(rpc(**execute))["grant"]["issuedVia"] == "window"
            print("PASS: delivery changes revoke; saving without a change does not")

            for change in (
                {"name": ""}, {"value": ""}, {"envNames": ["1BAD"]}, {"header": "bad header"},
                {"name": "valid", "header": "bad header"},
            ):
                fails_with(edit(**change), "INVALID_ARGS")
            assert stored()["name"] == "after"

            other = succeeds(rpc(op="add", name="Other", value="other-value"))
            other = other["credentials"][0]["id"]
            before = stored()
            for name in ("Other", "oTHER", " other ", "Ot\u200bher", "\uff2fther"):
                response = edit(name=name, value="another-value")
                fails_with(response, "INVALID_ARGS")
                assert "already exists" in response["error"]["message"], response
                assert stored() == before
            response = succeeds(rpc(**execute))
            assert response["grant"]["issuedVia"] == "window"
            assert injects(response, "SECRETBROKER_TOKEN", "replacement-value")
            print("PASS: a rename cannot take a name that another credential uses")

            home.chmod(0o500)
            try:
                response = edit(name="unsaved", value="another-value")
                assert not response["ok"]
                assert stored()["name"] == "after"
                assert injects(rpc(**execute), "SECRETBROKER_TOKEN", "replacement-value")
            finally:
                home.chmod(0o700)
            print("PASS: a rejected or failed save changes nothing")

            events = [e for e in succeeds(rpc(op="audit"))["audit"]
                      if e.get("credentialSetID") == identifier and e["mode"].startswith("credential-")]
            assert [e["result"] for e in events].count("OK") == 5, events
            assert events[0]["mode"] == "credential-rename"
            assert events[1]["mode"] == "credential-update"
            assert events[-1]["result"] == "INTERNAL", events[-1]
            assert events[0]["scope"] == f"credential “before” ({scope}) rename to “after”"
            assert events[1]["scope"] == f"credential “after” ({scope}) replace value"
            assert all((e["decision"], e["issuedVia"]) == ("approved", "app") for e in events)
            history = succeeds(rpc(op="audit", limit=200))["auditPage"]["events"]
            edits = [e for e in history if e["mode"].startswith("credential-")]
            assert len(edits) == len(events) and "-value" not in json.dumps(edits)
            assert json.loads(edits[-1]["detail"]) == {"credentialName": "before"}, edits[-1]
            for name in ("audit.log", "daemon.log"):
                for file in (home / name, directory / name):
                    if file.exists():
                        assert b"-value" not in file.read_bytes()
            print("PASS: edits are audited without values")
            approver.close()
        finally:
            daemon.terminate()
            daemon.wait(timeout=5)

    source = directory / "rename.swift"
    source.write_text(RENAME_IN_VAULT)
    rename = directory / "rename-in-vault"
    subprocess.run(["xcrun", "swiftc", source, "-o", rename], check=True)
    subprocess.run([rename, home, other, "after"], check=True)
    with (directory / "daemon.log").open("ab") as log, launch(log) as daemon:
        try:
            wait_for(path.exists, 5)
            names = [c["name"] for c in succeeds(rpc(op="list"))["credentials"]]
            assert names == ["after", "after"], names
            succeeds(edit(name="after", value="rotated-value"))
            approver = Channel(path, approver=True)
            assert injects(prompted("once", **execute), "SECRETBROKER_TOKEN", "rotated-value")
            fails_with(edit(name="AFTER"), "INVALID_ARGS")
            succeeds(edit(name="distinct"))
            succeeds(edit(name="Distinct"))
            assert stored()["name"] == "Distinct"
            print("PASS: an existing duplicate can change its value or take an unused name")

            audit = home / "audit.log"
            audit.chmod(0o400)
            response = succeeds(edit(value="unrecorded-value"))
            assert "audit log could not be written" in response["warnings"][0], response
            notice = approver.read()
            assert notice["op"] == "audit_notice" and "not recorded" in notice["notices"][0], notice
            audit.chmod(0o600)
            edit(header="X-Recorded")
            assert "warnings" not in succeeds(edit(header=""))
            modes = [e["mode"] for e in succeeds(rpc(op="audit"))["audit"]]
            assert modes[-3:] == ["audit-gap", "credential-update", "credential-update"], modes
            approver.close()
            print("PASS: an edit that cannot be audited warns the caller and the App")
        finally:
            daemon.terminate()
            daemon.wait(timeout=5)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="sb-edit-", dir="/tmp") as temporary:
        run(Path(temporary))
