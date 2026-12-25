#!/usr/bin/env python3
"""Exercise the daemon's approval and grant lifecycle with synthetic data."""

import datetime
import json
import os
import select
import socket
import stat
import subprocess
import tempfile
import time
from pathlib import Path


class Channel:
    def __init__(self, path, approver=False):
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socket.connect(str(path))
        self.buffer = b""
        self.send(
            op="hello_approver" if approver else "hello",
            contract="0.1",
            capabilities=[
                "command-provider-v1", "external-secret-v1", "management-approval-v1"
            ],
        )
        assert self.read()["op"] == "hello_ok"

    def send(self, **frame):
        self.socket.sendall(json.dumps(frame).encode() + b"\n")

    def read(self, timeout=10):
        deadline = time.monotonic() + timeout
        while b"\n" not in self.buffer:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([self.socket], [], [], remaining)[0]:
                raise TimeoutError("no wire frame arrived")
            data = self.socket.recv(8192)
            assert data, "unexpected disconnect"
            self.buffer += data
        frame, self.buffer = self.buffer.split(b"\n", 1)
        return json.loads(frame)

    def close(self):
        self.socket.close()


def succeeds(response):
    assert response["ok"], response.get("error")
    return response


def fails_with(response, code):
    assert not response["ok"] and response["error"]["code"] == code, response.get(
        "error", "unexpected success"
    )


def wait_for(condition, seconds):
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline, "condition timed out"
        time.sleep(0.05)


def run(directory):
    path = directory / "broker.sock"
    home = directory / "data"
    binary_directory = Path(os.environ.get("BIN", ".build/debug")).resolve()
    environment = {
        key: value for key, value in os.environ.items()
        if not key.startswith(("SECRETBROKER_", "KEYBROKER_"))
    }
    environment.update(
        SECRETBROKER_HOME=str(home),
        SECRETBROKER_SOCK=str(path),
        SECRETBROKER_DEV_FILEKEY="1",
        SECRETBROKER_DEV_ALLOW_UNSIGNED="1",
        SECRETBROKER_DEV_NO_PROMPT="1",
        SECRETBROKER_APPROVAL_TIMEOUT="8",
        SECRETBROKER_REAP_INTERVAL="5",
        SECRETBROKER_APP_BOUND="1",
    )
    with (directory / "daemon.log").open("wb") as log, subprocess.Popen(
        [binary_directory / "secretbrokerd"], env=environment, stdin=subprocess.PIPE,
        stdout=log, stderr=log,
    ) as daemon:
        try:
            wait_for(path.exists, 5)

            def start(**request):
                channel = Channel(path)
                channel.send(**request)
                return channel

            def rpc(**request):
                channel = start(**request)
                try:
                    return channel.read()
                finally:
                    channel.close()

            def decision(prompt, choice="once"):
                approver.send(
                    op="approval_decision", id=prompt["id"], approved=True,
                    grantScope=choice,
                )

            def approve(**request):
                channel = start(**request)
                try:
                    prompt = approver.read()
                    assert prompt["op"] == "approval_request"
                    if request["op"] == "state":
                        assert "grantTTLSeconds" in prompt and "grantMaxUses" not in prompt
                    decision(prompt)
                    return channel.read()
                finally:
                    channel.close()

            approver = Channel(path, approver=True)
            scope = "local.lifecycle.test"
            credential = succeeds(rpc(
                op="add", name="local", value="test-only", scopes=[scope]
            ))["credentials"][0]

            state_request = {"op": "state", "scope": scope, "ttl": "1s"}
            state = succeeds(approve(**state_request))
            material = Path(state["stateFile"]["path"])
            assert stat.S_IMODE(material.stat().st_mode) == 0o600
            assert stat.S_IMODE(material.parent.stat().st_mode) == 0o700
            wait_for(lambda: rpc(op="status")["status"]["activeGrants"] == 0, 3)
            assert material.exists(), "the status read must precede the next reap"
            wait_for(lambda: not material.exists(), 6)
            assert not material.parent.exists()

            material_root = home / "material"
            material_root.rmdir()
            material_root.touch()
            failed_state = approve(**state_request)
            fails_with(failed_state, "INTERNAL")
            assert rpc(op="status")["status"]["activeGrants"] == 0
            audit = succeeds(rpc(op="audit"))["audit"]
            events = [event for event in audit if event["requestID"] == failed_state["requestID"]]
            assert len(events) == 1 and events[0]["result"] == "INTERNAL"
            assert "grantID" not in events[0]
            material_root.unlink()
            material_root.mkdir(mode=0o700)
            print("PASS: status leaves expiry cleanup intact; failed state writes commit no grant")

            grant = {"op": "grant", "scope": scope.upper(), "ttl": "31s", "maxUses": 3}
            request = start(**grant)
            prompt = approver.read()
            assert prompt["scope"] == scope
            assert prompt["grantTTLSeconds"] == 31 and prompt["grantMaxUses"] == 3
            assert prompt["allowedGrants"] == ["once"]
            assert prompt["defaultWindowSecs"] == 0
            assert datetime.datetime.fromisoformat(
                prompt["deadline"].replace("Z", "+00:00")
            ).timestamp() > time.time()
            decision(prompt, "session")
            granted = succeeds(request.read())["grant"]
            assert granted["maxUses"] == 3 and granted["issuedVia"] == "each-time"
            request.close()

            succeeds(approve(op="policy_set", scope=scope, policyMode="session"))
            request = start(**grant)
            prompt = approver.read()
            assert prompt["allowedGrants"] == ["once", "session"]
            decision(prompt, "session")
            succeeds(request.read())
            request.close()
            assert succeeds(rpc(**grant))["grant"]["issuedVia"] == "session"
            succeeds(approve(**(grant | {"maxUses": 4})))
            succeeds(rpc(op="policy_set", scope=scope, policyMode="window", window="2m"))
            request = start(**grant)
            request.socket.shutdown(socket.SHUT_WR)
            prompt = approver.read()
            assert prompt["allowedGrants"] == ["once", "window"]
            assert prompt["defaultWindowSecs"] == 120
            decision(prompt, "window")
            assert succeeds(request.read())["grant"]["issuedVia"] == "window"
            request.close()
            assert succeeds(rpc(**grant))["grant"]["issuedVia"] == "window"
            print("PASS: approval displays effective scope, TTL, uses and policy-bound reuse")

            request = start(**(grant | {"maxUses": 9}))
            prompt = approver.read()
            succeeds(rpc(op="scope_rm", credentialSetID=credential["id"], scopes=[scope]))
            decision(prompt)
            fails_with(request.read(), "APPROVAL_DENIED")
            request.close()
            assert rpc(op="status")["status"]["activeGrants"] == 0
            succeeds(approve(op="scope_add", credentialSetID=credential["id"], scopes=[scope]))
            succeeds(approve(**grant))
            print("PASS: scope revision changes invalidate an outstanding release")

            provider_scope = "provider.lifecycle.test"
            marker = directory / "provider-ran"
            provider = {
                "capture": {
                    "executable": "/bin/sh",
                    "arguments": ["-c", 'touch "$1"; sleep 6; printf "synthetic"'],
                },
                "interactive": [],
                "timeoutSeconds": 30,
            }
            provider["capture"]["arguments"] += ["sh", str(marker)]
            succeeds(approve(
                op="add_command", name="provider", scopes=[provider_scope],
                commandSource=provider,
            ))
            release = {"op": "grant", "scope": provider_scope}
            fails_with(rpc(**release, ttl="invalid"), "INVALID_ARGS")
            fails_with(rpc(**release, maxUses=0), "INVALID_ARGS")
            assert not marker.exists()
            try:
                approver.read(timeout=0.15)
            except TimeoutError:
                pass
            else:
                raise AssertionError("invalid requests opened an approval")

            active = succeeds(approve(**release))
            acquisition_id = active["acquisition"]["id"]
            wait_for(marker.exists, 2)
            pending = start(**(grant | {"maxUses": 5}))
            pending_prompt = approver.read()
            assert pending_prompt["op"] == "approval_request"

            def ready():
                info = succeeds(rpc(
                    op="acquisition_status", acquisitionID=acquisition_id
                ))["acquisition"]
                assert info["state"] not in {"cancelled", "timed-out", "failed"}, info
                return info["state"] == "ready"

            def polled_ready():
                time.sleep(0.20)
                return ready()

            wait_for(polled_ready, 7)
            fails_with(rpc(**release, ttl="30s", acquisitionID=acquisition_id), "POLICY_FORBIDDEN")
            succeeds(rpc(**release, acquisitionID=acquisition_id))
            started = time.monotonic()
            panic = succeeds(rpc(op="panic"))["panic"]
            assert time.monotonic() - started < 2
            assert panic["revokedGrants"] >= 2 and panic["revokedProxyGrants"] >= 2
            assert approver.read(timeout=2) == {
                "op": "approval_cancelled", "id": pending_prompt["id"], "reason": "cancelled"
            }
            decision(pending_prompt, "session")
            fails_with(pending.read(), "APPROVAL_DENIED")
            pending.close()
            assert rpc(op="status")["status"]["activeGrants"] == 0
            print("PASS: slow approval leaves polling live; panic revokes before late approval")

            marker.unlink()
            active = succeeds(approve(**release))
            acquisition_id = active["acquisition"]["id"]
            wait_for(marker.exists, 2)
            assert succeeds(rpc(op="panic"))["panic"]["cancelledAcquisitions"] == 1
            assert succeeds(rpc(
                op="acquisition_status", acquisitionID=acquisition_id
            ))["acquisition"]["state"] == "cancelled"
            fails_with(rpc(**release, acquisitionID=acquisition_id), "APPROVAL_DENIED")
            assert rpc(op="status")["status"]["activeGrants"] == 0
            print("PASS: a revoked provider acquisition cannot be resumed")

            with subprocess.Popen(
                [binary_directory / "secretbroker-mcp"], env=environment,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log,
            ) as mcp:
                try:
                    invalid = {
                        "jsonrpc": "2.0", "id": 41, "method": "tools/call",
                        "params": {
                            "name": "sb_grant",
                            "arguments": {"scope": scope, "max_uses": True},
                        },
                    }
                    mcp.stdin.write(json.dumps(invalid).encode() + b"\n")
                    mcp.stdin.flush()
                    assert select.select([mcp.stdout], [], [], 2)[0]
                    bad_input = json.loads(mcp.stdout.readline())
                    assert bad_input["result"]["isError"], bad_input
                    assert "INVALID_ARGS" in bad_input["result"]["content"][0]["text"]
                    call = {
                        "jsonrpc": "2.0", "id": 42, "method": "tools/call",
                        "params": {"name": "sb_grant", "arguments": {"scope": scope}},
                    }
                    mcp.stdin.write(json.dumps(call).encode() + b"\n")
                    mcp.stdin.flush()
                    mcp_prompt = approver.read()
                    assert mcp_prompt["op"] == "approval_request"
                    cancel = {
                        "jsonrpc": "2.0", "method": "notifications/cancelled",
                        "params": {"requestId": 42},
                    }
                    mcp.stdin.write(json.dumps(cancel).encode() + b"\n")
                    mcp.stdin.flush()
                    assert approver.read(timeout=2) == {
                        "op": "approval_cancelled", "id": mcp_prompt["id"], "reason": "cancelled"
                    }
                    assert select.select([mcp.stdout], [], [], 2)[0]
                    cancelled = json.loads(mcp.stdout.readline())
                    assert cancelled["result"]["isError"], cancelled
                    assert "request cancelled" in cancelled["result"]["content"][0]["text"]
                finally:
                    mcp.stdin.close()
                    mcp.wait(timeout=5)

            timed = start(**grant)
            expiring = approver.read()
            assert expiring["op"] == "approval_request"
            assert approver.read() == {
                "op": "approval_cancelled", "id": expiring["id"], "reason": "timeout"
            }
            fails_with(timed.read(), "APPROVAL_TIMEOUT")
            timed.close()
            decision(expiring, "session")
            succeeds(approve(**grant))
            print("PASS: MCP cancellation and timeout retire the matching App prompt")

            state = succeeds(approve(op="state", scope=scope))
            material = Path(state["stateFile"]["path"])
            daemon.stdin.close()
            assert daemon.wait(timeout=5) == 0
            assert not path.exists() and not material.exists()
            approver.close()
            print("PASS: owner EOF revokes material and exits the isolated daemon")
        finally:
            if daemon.poll() is None:
                daemon.terminate()
                daemon.wait(timeout=5)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="sb-lifecycle-", dir="/tmp") as temporary:
        run(Path(temporary))
