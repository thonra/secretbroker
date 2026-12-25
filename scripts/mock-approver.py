#!/usr/bin/env python3
"""Headless stand-in for SecretBroker.app's approver channel.
Usage: mock-approver.py <approve|deny|ignore> [once|window|session]
(reads $SECRETBROKER_SOCK; runs $SECRETBROKER_TEST_APPROVER_HOOK, if it exists,
before each decision so a test can change files while a prompt is open)"""
import json, os, socket, subprocess, sys

mode = sys.argv[1] if len(sys.argv) > 1 else "approve"
grant_scope = sys.argv[2] if len(sys.argv) > 2 else "once"
sock_path = os.environ["SECRETBROKER_SOCK"]

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sock_path)
f = s.makefile("rwb")

if os.environ.get("SECRETBROKER_TEST_LEGACY_APPROVER") == "1":
    capabilities = []
elif "SECRETBROKER_TEST_APPROVER_CAPABILITIES" in os.environ:
    capabilities = [
        value for value in
        os.environ["SECRETBROKER_TEST_APPROVER_CAPABILITIES"].split(",") if value
    ]
else:
    capabilities = [
        "command-provider-v1", "external-secret-v1", "external-loader-library-v1",
        "management-approval-v1"
    ]
f.write((json.dumps({
    "op": "hello_approver", "contract": "0.1", "capabilities": capabilities
}) + "\n").encode())
f.flush()
f.readline()  # hello_ok
sys.stderr.write(f"[mock-approver:{mode}] connected\n"); sys.stderr.flush()

while True:
    line = f.readline()
    if not line:
        break
    req = json.loads(line)
    if req.get("op") == "provider_launch":
        helper = os.environ.get("SECRETBROKER_TEST_PROVIDER_HELPER")
        sys.stderr.write(
            f"[mock-approver:{mode}] provider launch id={req.get('acquisitionID')}\n"
        )
        sys.stderr.flush()
        if helper:
            subprocess.Popen([
                helper, "provider-session",
                "--id", req["acquisitionID"],
                "--challenge", req["challenge"],
            ])
        continue
    if req.get("op") == "audit_notice":
        sys.stderr.write(f"[mock-approver:{mode}] audit notices: {json.dumps(req['notices'])}\n")
        sys.stderr.flush()
        continue
    if req.get("op") != "approval_request":
        continue
    sys.stderr.write(f"[mock-approver:{mode}] request kind={req.get('kind','release')} scope={req['scope']} client={req.get('clientLabel')}\n")
    if req.get("summary"):
        sys.stderr.write(f"[mock-approver:{mode}] summary: {req['summary']}\n")
    sys.stderr.flush()
    if mode == "ignore":
        continue  # never reply -> daemon should time out
    hook = os.environ.get("SECRETBROKER_TEST_APPROVER_HOOK")
    if hook and os.path.exists(hook):
        subprocess.run(["/bin/sh", hook], check=True)
    dec = {"op": "approval_decision", "id": req["id"],
           "approved": mode == "approve", "grantScope": grant_scope}
    f.write((json.dumps(dec) + "\n").encode())
    f.flush()
