#!/usr/bin/env python3
"""Headless stand-in for SecretBroker.app's approver channel.
Usage: mock-approver.py <approve|deny|ignore> [once|window|session]
(reads $SECRETBROKER_SOCK)"""
import json, os, socket, sys

mode = sys.argv[1] if len(sys.argv) > 1 else "approve"
grant_scope = sys.argv[2] if len(sys.argv) > 2 else "once"
sock_path = os.environ["SECRETBROKER_SOCK"]

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sock_path)
f = s.makefile("rwb")

f.write((json.dumps({"op": "hello_approver", "contract": "0.1"}) + "\n").encode())
f.flush()
f.readline()  # hello_ok
sys.stderr.write(f"[mock-approver:{mode}] connected\n"); sys.stderr.flush()

while True:
    line = f.readline()
    if not line:
        break
    req = json.loads(line)
    if req.get("op") != "approval_request":
        continue
    sys.stderr.write(f"[mock-approver:{mode}] request kind={req.get('kind','release')} scope={req['scope']} client={req.get('clientLabel')}\n")
    if req.get("summary"):
        sys.stderr.write(f"[mock-approver:{mode}] summary: {req['summary']}\n")
    sys.stderr.flush()
    if mode == "ignore":
        continue  # never reply -> daemon should time out
    dec = {"op": "approval_decision", "id": req["id"],
           "approved": mode == "approve", "grantScope": grant_scope}
    f.write((json.dumps(dec) + "\n").encode())
    f.flush()
