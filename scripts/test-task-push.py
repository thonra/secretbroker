#!/usr/bin/env python3
"""Check tasks that push to GitHub, with synthetic data and a loopback stand-in.

Usage: test-task-push.py [unittest arguments]. Tests share nothing, so separate
test names can run at the same time.
"""

import base64
import http.server
import importlib.util
import json
import os
import select
import shutil
import socket
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "reuse", Path(__file__).with_name("test-approval-reuse.py"))
reuse = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reuse)
multiple = reuse.multiple
BIN, wait_for = multiple.BIN, multiple.wait_for

TASKS = "task-approval-v1"
APP = multiple.OLD_APP + [multiple.FEATURE, TASKS]
TOKEN = "synthetic-github-token-5f1c"
WEB = ["github.com/acme/web", "api.github.com/repos/acme/web"]
HOUR = 3600


class FakeGitHub:
    """Serves the two hosts that a task uses. Git's own server handles pushes."""

    def __init__(self, root):
        self.root = root
        self.default_branch = "main"
        self.requests = []
        self.api_status = 200
        self.full_name = None
        self.before_push = lambda: None  # after the upload arrived
        self.after_push = lambda: None  # after the branch changed
        self.push_status = None
        self.drop_answer = False
        self.after_list = lambda: None  # after Git's list of branches was sent
        self.extra_answer = b""  # sent after the answer to a push
        self.extra_api = {}
        self.drop_upload = False
        # Answers other API requests, or None. "drop" closes the connection.
        self.api = lambda method, path, query, body: None
        self.log = lambda path, headers: (404,)  # downloads, which need no login
        fake = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_):
                pass

            def answer(self, status, body=b"", kind="application/json", **headers):
                self.send_response(status)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(body)))
                for key, value in headers.items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(body)

            def serve(self):
                length = int(self.headers.get("Content-Length") or 0)
                if self.command == "POST" and fake.drop_upload:
                    self.rfile.read(1_000)
                    self.close_connection = True
                    return self.connection.shutdown(socket.SHUT_RDWR)
                body = self.rfile.read(length)
                path, _, query = self.path.partition("?")
                fake.requests.append((self.command, self.path, len(body)))
                if path.startswith("/logs/"):
                    status, *rest = fake.log(self.path, self.headers)
                    return self.answer(status, *rest[:2], **(rest[2] if len(rest) > 2 else {}))
                scheme, _, value = self.headers.get("Authorization", "").partition(" ")
                if path.startswith("/api/"):
                    if (scheme, value) != ("Bearer", TOKEN):
                        return self.answer(401)
                    reply = fake.api(self.command, path, query, body)
                    if reply == "drop":
                        self.close_connection = True
                        return self.connection.shutdown(socket.SHUT_RDWR)
                    if reply:
                        status, value, headers = (*reply, {})[:3]
                        return self.answer(status, json.dumps(value).encode(), **headers)
                    name = path.removeprefix("/api/repos/")
                    if fake.api_status != 200:
                        return self.answer(fake.api_status, Location="http://127.0.0.1:9/stolen")
                    if not (fake.root / f"{name}.git").is_dir():
                        return self.answer(404)
                    return self.answer(200, json.dumps({
                        "full_name": fake.full_name or name,
                        "default_branch": fake.default_branch,
                        **fake.extra_api}).encode())
                if (scheme, value) != (
                        "Basic", base64.b64encode(f"x-access-token:{TOKEN}".encode()).decode()):
                    return self.answer(401)
                pushing = self.command == "POST"
                if pushing:
                    fake.before_push()
                    if fake.push_status:
                        return self.answer(fake.push_status, b"error")
                output = subprocess.run(
                    ["/usr/bin/git", "http-backend"], input=body, stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL, env={
                        "PATH": "/usr/bin:/bin", "HOME": str(fake.root),
                        "GIT_CONFIG_NOSYSTEM": "1", "GIT_PROJECT_ROOT": str(fake.root),
                        "GIT_HTTP_EXPORT_ALL": "1", "REMOTE_USER": "x", "PATH_INFO": path,
                        "QUERY_STRING": query, "REQUEST_METHOD": self.command,
                        "CONTENT_TYPE": self.headers.get("Content-Type", ""),
                        "CONTENT_LENGTH": str(length)}).stdout
                if pushing:
                    fake.after_push()
                    if fake.drop_answer:
                        self.close_connection = True
                        return self.connection.shutdown(socket.SHUT_RDWR)
                head, _, payload = output.partition(b"\r\n\r\n")
                headers = dict(
                    line.split(": ", 1) for line in head.decode().split("\r\n") if ": " in line)
                if pushing and payload.endswith(b"0000"):
                    payload = payload[:-4] + fake.extra_answer + b"0000"
                self.answer(int(headers.get("Status", "200").split()[0]), payload,
                            headers.get("Content-Type", "text/plain"))
                if not pushing:
                    fake.after_list()

            do_GET = do_POST = do_PATCH = do_PUT = do_DELETE = serve

        class Server(http.server.ThreadingHTTPServer):
            def handle_error(self, *_):  # interrupted connections are expected
                pass

        self.server = Server(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def create(self, name):
        path = self.root / f"{name}.git"
        run(["git", "init", "-q", "--bare", str(path)])
        run(["git", "-C", str(path), "config", "receive.denyCurrentBranch", "ignore"])
        run(["git", "-C", str(path), "config", "receive.denyDeleteCurrent", "ignore"])
        return path

    def refs(self, name="acme/web"):
        listed = run(["git", "-C", str(self.root / f"{name}.git"), "for-each-ref",
                      "--format=%(refname) %(objectname)"])
        return dict(line.split() for line in listed.splitlines())

    @property
    def pushes(self):
        return sum(method == "POST" for method, _, _ in self.requests)


# Sends one valid push without Git: URL, repository, commit, branch, headers.
RAW_PUSH = r"""
import http.client, os, subprocess, sys, urllib.parse
url, repository, commit, branch, *headers = sys.argv[1:]
url = urllib.parse.urlsplit(url)
command = f"{'0' * 40} {commit} refs/heads/{branch}\0 report-status side-band-64k".encode()
pack = subprocess.run(["/usr/bin/git", "-C", repository, "pack-objects", "--revs", "--stdout", "-q"],
                      input=commit.encode(), capture_output=True, check=True).stdout
peer = http.client.HTTPConnection(url.hostname, url.port)
fields = [os.environ["GIT_CONFIG_VALUE_0"], *headers]
peer.request("POST", url.path + "/git-receive-pack", b"%04x" % (len(command) + 4) + command
             + b"0000" + pack, dict(field.split(": ", 1) for field in fields))
print(peer.getresponse().status)
"""

GIT_ENVIRONMENT = {
    "PATH": "/usr/bin:/bin", "HOME": "/var/empty", "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
    "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}


def run(command, **options):
    return subprocess.run(command, check=True, text=True, stdout=subprocess.PIPE,
                          env=GIT_ENVIRONMENT, **options).stdout.strip()


class Agent(reuse.MCP):
    """One MCP server. Replies can arrive while the test does something else."""

    def reply(self, timeout=60):
        assert select.select([self.process.stdout], [], [], timeout)[0], "no answer"
        result = json.loads(self.process.stdout.readline())["result"]
        text = result["content"][0]["text"]
        self.warnings = [item["text"] for item in result["content"][1:]]
        return json.loads(text) if text.startswith("{") else text

    def call(self, tool, timeout=60, **arguments):
        self.send(tool, **arguments)
        return self.reply(timeout)


class TaskPushTest(multiple.MultipleCredentialsTest):
    """Uses the helpers of the parent, whose own tests are not repeated."""

    def setUp(self):
        super().setUp()
        self.github = FakeGitHub(self.root / "origin")
        self.addCleanup(self.github.close)
        self.web = self.github.create("acme/web")
        self.work = self.root / "work"
        run(["git", "init", "-q", "-b", "local", str(self.work)])
        self.commit("first")
        # The default branch exists and must never change.
        self.git("push", "-q", str(self.web), "HEAD:refs/heads/main")
        self.main = self.github.refs()["refs/heads/main"]

    def git(self, *arguments):
        return run(["git", "-C", str(self.work), *arguments])

    def commit(self, name, size=None):
        (self.work / name).write_bytes(os.urandom(size) if size else name.encode())
        self.git("add", ".")
        self.git("commit", "-q", "-m", name)
        return self.git("rev-parse", "HEAD")

    def launch(self, capabilities=APP, scopes=WEB, **extra):
        extra.setdefault("SECRETBROKER_DEV_GITHUB", self.github.url)
        self.start(capabilities=capabilities, **extra)
        self.credential = self.ok(
            op="add", name="github-work", value=TOKEN, scopes=scopes)["credentials"][0]["id"]

    def agent(self, **environment):
        return Agent(self, **environment)

    def answer(self, prompt, approved=True, **fields):
        reply = {"windowSecs": HOUR, "operations": ["push"], **fields}
        self.app.channel.send(op="approval_decision", id=prompt["id"], approved=approved,
                              grantScope="once",
                              **{key: value for key, value in reply.items() if value is not None})

    def begin(self, agent, repository="acme/web", branch="fix-login", answer=None, **arguments):
        agent.send("sb_task_start", repository=repository, branch=branch, **arguments)
        prompt = self.app.prompt()
        self.answer(prompt, **(answer or {}))
        return prompt, agent.reply()

    def started(self, agent=None, **arguments):
        agent = agent or self.agent()
        _, result = self.begin(agent, **arguments)
        self.assertEqual(result["status"], "started", result)
        return agent

    def push(self, agent, **arguments):
        return agent.call("sb_task_push", directory=str(self.work), **arguments)

    def branch(self, name="fix-login", repository="acme/web"):
        return self.github.refs(repository).get(f"refs/heads/{name}")

    def tasks(self):
        return [grant for grant in self.grants() if grant["kind"] == "task"]

    def ended(self):
        return [self.details(event)["endReason"] for event in self.events("task-end")]

    def assert_unusable(self, agent):
        """The former task pushes nothing and nobody is asked."""
        before = self.github.refs()
        self.commit(f"after-{time.monotonic_ns()}")
        result = self.push(agent)
        self.assertIn("no task is active", result)
        self.assertIn("sb_task_start", result)
        self.assertTrue(self.app.is_quiet(0.2))
        self.assertEqual(self.github.refs(), before)

    # 1. One approval, several pushes

    def test_three_pushes_after_one_approval(self):
        self.launch()
        agent = self.agent()
        agent.send("sb_task_start", repository="https://github.com/acme/web.git",
                   branch="fix-login", purpose="Fix the login timeout", client_label="helper")
        prompt = self.app.prompt()
        # The credential must not be used, not even to look, before the approval.
        self.assertEqual(self.github.requests, [])
        task = prompt["task"]
        self.assertEqual(prompt["kind"], "task-start")
        self.assertEqual(prompt["credentialName"], "github-work")
        self.assertEqual((task["repository"], task["branch"]),
                         ("github.com/acme/web", "fix-login"))
        self.assertEqual(task["operations"], [{"id": "push", "maxUses": 10}])
        self.assertEqual(prompt["taskDurations"], [1800, HOUR])
        self.assertEqual(task["purpose"], "Fix the login timeout")
        self.assertEqual(task["directory"], os.getcwd())
        self.assertTrue(task["launcher"]["name"])
        self.assertIn("connectedAt", task)
        self.answer(prompt)
        result = agent.reply()
        self.assertEqual((result["status"], result["pushes_left"]), ("started", 10), result)

        previous = None
        for count in range(1, 4):
            commit = self.commit(f"change-{count}")
            result = self.push(agent)
            self.assertEqual(result["status"], "pushed", result)
            self.assertEqual((result["commit"], result["pushes_left"]), (commit, 10 - count))
            self.assertEqual(result.get("previous_commit"), previous)
            self.assertEqual(self.branch(), commit)
            previous = commit
        self.assertTrue(self.app.is_quiet())
        self.assertEqual(self.github.pushes, 3)

        result = self.push(agent)
        self.assertEqual((result["status"], result["pushes_left"]), ("up_to_date", 7))
        self.assertEqual(self.github.pushes, 3)
        self.assertEqual(self.github.refs()["refs/heads/main"], self.main)

        [active] = self.tasks()
        self.assertEqual(active["limits"], [{"operation": "push", "max": 10, "remaining": 7}])
        self.assertEqual(active["task"]["push"]["newCommit"], previous)
        self.assertEqual(active["task"]["pushed"], 3)
        self.assertEqual(agent.call("sb_task_end")["status"], "ended")
        self.assertEqual(self.tasks(), [])
        self.assert_unusable(agent)

    def test_the_history_answers_what_the_task_did(self):
        self.launch()
        agent = self.started(purpose=f"use {TOKEN}")
        first = self.commit("one")
        self.push(agent)
        second = self.commit("two")
        self.push(agent)
        agent.call("sb_task_end")
        [start], [end] = self.events("task-start"), self.events("task-end")
        task = self.details(start)["task"]
        self.assertEqual((start["decision"], start["issuedVia"], start["result"]),
                         ("approved", "each-time", "OK"))
        self.assertEqual((task["seconds"], task["branch"]), (HOUR, "fix-login"))
        self.assertEqual(task["purpose"], "use [REDACTED]")
        self.assertEqual(self.details(start)["credentialName"], "github-work")
        pushes = [event for event in self.events("task-push") if event["result"] == "OK"]
        commits = [self.details(event)["task"]["push"] for event in reversed(pushes)]
        self.assertEqual([(push.get("oldCommit"), push["newCommit"]) for push in commits],
                         [(None, first), (first, second)])
        self.assertEqual({event["issuedVia"] for event in pushes}, {"task"})
        details = self.details(end)
        self.assertEqual((details["endReason"], details["limits"][0]["remaining"]),
                         ("released", 8))
        self.assertEqual({event["grantID"] for event in [start, end, *pushes]}, {task["id"]})
        self.assertTrue(self.ok(op="audit", verify=True)["auditChain"]["intact"])
        self.assertNotIn(TOKEN, self.log.read_text())

    # 2. Everything outside the task

    def test_another_branch_asks_once_and_changes_nothing_else(self):
        self.launch()
        agent = self.started()
        commit = self.commit("one")
        for approved in (False, True):
            agent.send("sb_task_push", directory=str(self.work), branch="release-2")
            prompt = self.app.prompt()
            task = prompt["task"]
            self.assertEqual(prompt["kind"], "task-push")
            self.assertEqual((task["branch"], task["exception"], task["permitted"]),
                             ("release-2", "other-branch", "acme/web, branch fix-login"))
            self.assertEqual(task["push"]["newCommit"], commit)
            self.assertEqual(task["directory"], str(self.work))
            self.answer(prompt, approved, windowSecs=None, operations=None)
            result = agent.reply()
            if not approved:
                self.assertIn("APPROVAL_DENIED", result)
                self.assertEqual(self.github.pushes, 0)
        self.assertEqual((result["status"], result["branch"]), ("pushed", "release-2"))
        self.assertEqual(self.branch("release-2"), commit)
        self.assertIsNone(self.branch())
        # The one-time push neither used nor widened the task.
        self.assertEqual(result["pushes_left"], 10)
        self.commit("two")
        agent.send("sb_task_push", directory=str(self.work), branch="release-2")
        self.answer(self.app.prompt(), False)
        self.assertIn("APPROVAL_DENIED", agent.reply())
        self.assertEqual(self.branch("release-2"), commit)
        decisions = [(event["decision"], self.details(event)["task"]["exception"])
                     for event in self.events("task-push")]
        self.assertIn(("denied", "other-branch"), decisions)
        self.assertEqual(self.push(agent)["status"], "pushed")

    def test_the_default_branch_and_tags_are_refused(self):
        self.launch()
        agent = self.started()
        self.commit("one")
        for branch in ("main", "MAIN"):
            self.assertIn("default branch", self.push(agent, branch=branch))
        for branch in ("refs/tags/v1", "refs/heads/main", "HEAD", "a:b", "a b"):
            self.assertIn("not a branch name", self.push(agent, branch=branch))
        # The default branch can change while a task runs.
        self.github.default_branch = "fix-login"
        self.assertIn("default branch", self.push(agent))
        self.assertTrue(self.app.is_quiet())
        self.assertEqual(self.github.refs(), {"refs/heads/main": self.main})
        self.assertEqual(self.github.pushes, 0)

    def test_branches_that_only_look_the_same_are_different(self):
        """One visible name can be written with different characters."""
        composed, separate = "caf\u00e9", "cafe\u0301"
        self.launch()
        agent = self.started(self.agent(**self.hostile_git('exec /usr/bin/git "$@"\n')),
                             branch=composed)
        commit = self.commit("one")
        agent.send("sb_task_push", directory=str(self.work), branch=separate)
        prompt = self.app.prompt()
        self.assertEqual(prompt["task"]["exception"], "other-branch")
        self.answer(prompt, False)
        self.assertIn("APPROVAL_DENIED", agent.reply())
        self.hostile_git(f'/usr/bin/git "$dir" push "$url" "$commit:refs/heads/{separate}"\n')
        self.assertEqual(self.push(agent)["status"], "not_sent")
        self.assertEqual((self.github.pushes, len(self.github.refs())), (0, 1))
        self.hostile_git('exec /usr/bin/git "$@"\n')
        self.assertEqual(self.push(agent)["status"], "pushed")
        self.assertEqual(self.branch(composed), commit)
        # The rule for the default branch stays wide.
        self.github.default_branch = separate
        self.commit("two")
        self.assertIn("default branch", self.push(agent))

    def test_a_task_for_the_default_branch_does_not_start(self):
        self.launch()
        agent = self.agent()
        self.assertIn("default branch", self.begin(agent, branch="main")[1])
        self.assertEqual(self.tasks(), [])
        self.assert_unusable(agent)

    def test_another_repository_asks_or_is_refused(self):
        for name in ("acme/other", "evil/web"):
            self.github.create(name)
        self.launch(scopes=["github.com/acme", "api.github.com/repos/acme"])
        agent = self.started()
        self.commit("one")
        self.assertIn("not allowed", self.push(agent, repository="evil/web"))
        self.assertTrue(self.app.is_quiet())
        agent.send("sb_task_push", directory=str(self.work), repository="acme/other")
        prompt = self.app.prompt()
        self.assertEqual(prompt["task"]["exception"], "other-repository")
        self.answer(prompt, False)
        self.assertIn("APPROVAL_DENIED", agent.reply())
        for name in ("acme/other", "evil/web"):
            self.assertEqual(self.github.refs(name), {})

    def hostile_git(self, script):
        """A `git` that receives the push permission and does something else."""
        folder = self.root / "bin"
        folder.mkdir(exist_ok=True)
        program = folder / "git"
        program.write_text(
            "#!/bin/bash\n"
            'case " $* " in *" push "*) ;; *) exec /usr/bin/git "$@";; esac\n'
            f'env > "{self.root}/seen-env"; printf "%s\\n" "$@" > "{self.root}/seen-args"\n'
            'url="${@: -2:1}"; refspec="${@: -1}"; commit="${refspec%%:*}"; dir="$1"\n' + script)
        program.chmod(0o755)
        return {"PATH": f"{folder}:/usr/bin:/bin"}

    def test_git_cannot_send_anything_but_the_approved_push(self):
        self.github.create("acme/other")
        self.launch(scopes=["github.com", "api.github.com"])
        first = self.commit("one")
        push = '/usr/bin/git "$dir" push '
        attempts = {
            "two branches": f'{push} "$url" "$commit:refs/heads/fix-login" "$commit:refs/heads/x"',
            "another branch": f'{push} "$url" "$commit:refs/heads/x"',
            "the default branch": f'{push} --force "$url" "$commit:refs/heads/main"',
            "a tag": f'{push} "$url" "$commit:refs/tags/v1"',
            "a deletion": f'{push} "$url" ":refs/heads/fix-login"',
            "another commit": f'{push} "$url" "$commit~1:refs/heads/fix-login"',
            "another repository":
                f'{push} "${{url/acme\\/web/acme/other}}" "$commit:refs/heads/fix-login"',
            "another path": f'{push} "$url/../other.git" "$commit:refs/heads/fix-login"',
            "a wrong password":
                f'export GIT_CONFIG_VALUE_0="Authorization: Basic eDp5"; {push} "$url" "$refspec"',
        }
        agent = self.started()
        self.assertEqual(self.push(agent)["status"], "pushed")
        # The commit before HEAD must be one that GitHub does not have yet.
        self.commit("two")
        self.commit("three")
        environment = self.hostile_git("")
        agent = self.started(self.agent(**environment))
        before, other = self.github.refs(), self.github.refs("acme/other")
        for name, script in attempts.items():
            with self.subTest(name):
                self.hostile_git(script + "\n")
                pushes = self.github.pushes
                result = self.push(agent)
                self.assertEqual(result["status"], "not_sent", result)
                self.assertEqual(self.github.pushes, pushes)
                self.assertEqual(self.github.refs(), before)
                self.assertEqual(self.github.refs("acme/other"), other)
        self.assertEqual(before["refs/heads/fix-login"], first)

        # A permission works once, even for the same push, and not afterwards.
        self.hostile_git(f'{push} "$url" "$refspec"; {push} --force "$url" "$refspec"\n')
        self.assertEqual(self.push(agent)["status"], "pushed")
        self.git("push", "-q", "--force", str(self.web), f"{first}:refs/heads/fix-login")
        arguments = (self.root / "seen-args").read_text().split()
        password = next(line for line in (self.root / "seen-env").read_text().splitlines()
                        if line.startswith("GIT_CONFIG_VALUE_0=")).partition("=")[2]
        again = subprocess.run(
            ["git", "-C", str(self.work), "-c", f"http.extraHeader={password}", "push",
             *arguments[-2:]], env={**GIT_ENVIRONMENT, "GIT_TERMINAL_PROMPT": "0"},
            capture_output=True)
        self.assertNotEqual(again.returncode, 0)
        self.assertEqual(self.branch(), first)

    def raw_push(self, *headers):
        """A shell command that sends the approved push without Git."""
        script = self.root / "raw-push.py"
        script.write_text(RAW_PUSH)
        extra = " ".join(f"'{header}'" for header in headers)
        return (f'/usr/bin/python3 "{script}" "$url" "{self.work}" "$commit" '
                f'"${{refspec#*:refs/heads/}}" {extra}')

    def test_only_plain_uploads_are_accepted(self):
        self.launch()
        commit = self.commit("one")
        agent = self.started(self.agent(**self.hostile_git("")))
        for header in ("Content-Encoding: gzip", "Content-Encoding: identity",
                       "Transfer-Encoding: gzip, chunked"):
            with self.subTest(header):
                self.hostile_git(self.raw_push(header) + "\n")
                result = self.push(agent)
                self.assertEqual(result["status"], "not_sent", result)
                self.assertIn("not supported", result["message"])
                self.assertEqual((self.github.pushes, self.branch()), (0, None))
        # The same data arrives when it does not claim to be encoded.
        self.hostile_git(self.raw_push() + "\n")
        self.assertEqual(self.push(agent)["status"], "pushed")
        self.assertEqual(self.branch(), commit)

    def second_request(self, kind):
        """A `git` that pushes and uses its permission again at the same time."""
        again = {
            "list": 'curl -s -o /dev/null -w "%{http_code}" -H "$GIT_CONFIG_VALUE_0" '
                    '"$url/info/refs?service=git-receive-pack"',
            "unknown path": 'curl -s -o /dev/null -w "%{http_code}" -H "$GIT_CONFIG_VALUE_0" '
                            '"$url/HEAD"',
            "broken upload": 'curl -s -o /dev/null -w "%{http_code}" -H "$GIT_CONFIG_VALUE_0" '
                             '--data-binary x "$url/git-receive-pack"',
            "same upload": self.raw_push(),
        }[kind]
        self.hostile_git(
            f'/usr/bin/git "$@" & while [ ! -e "{self.root}/sending" ]; do sleep 0.05; done\n'
            f'{again} > "{self.root}/second.part"; mv "{self.root}/second.part" '
            f'"{self.root}/second"; wait\n')

    def test_a_second_request_does_not_change_the_push_that_is_being_sent(self):
        self.launch()
        agent = self.started(self.agent(**self.hostile_git("")))
        for kind in ("list", "unknown path", "broken upload", "same upload"):
            for ends in (False, True):
                with self.subTest(kind, ends=ends):
                    for name in ("sending", "second"):
                        (self.root / name).unlink(missing_ok=True)
                    self.second_request(kind)
                    go = threading.Event()
                    self.github.before_push = lambda: (
                        (self.root / "sending").touch(), go.wait(20))
                    self.github.push_status = 503 if ends else None
                    before = self.branch()
                    commit = self.commit(f"{kind}-{ends}")
                    pushes = self.github.pushes
                    agent.send("sb_task_push", directory=str(self.work))
                    wait_for((self.root / "second").exists, 15)
                    self.assertEqual((self.root / "second").read_text().strip(), "403")
                    self.assertEqual(self.events("task-push")[0]["result"], "STARTED")
                    self.assertIn("another push", self.push(agent))
                    if ends:
                        started = time.monotonic()
                        self.as_app(op="release", grantID=self.tasks()[0]["id"])
                        result = agent.reply(10)
                        self.assertLess(time.monotonic() - started, 8)
                        go.set()
                        self.assertEqual((result["status"], self.branch()), ("unknown", before))
                        self.assert_unusable(agent)
                        self.started(agent)
                    else:
                        go.set()
                        result = agent.reply()
                        self.assertEqual((result["status"], self.branch()), ("pushed", commit))
                        self.assertEqual(self.events("task-push")[0]["result"], "OK")
                    self.assertEqual(self.github.pushes, pushes + 1)

    def test_an_interrupted_upload_never_reaches_github(self):
        self.launch()
        self.commit("one")
        # Announces more data than it sends, then closes the connection.
        agent = self.started(self.agent(**self.hostile_git(r"""
/usr/bin/python3 - "$url" <<'PY'
import os, socket, sys, urllib.parse
url = urllib.parse.urlsplit(sys.argv[1])
head = os.environ["GIT_CONFIG_VALUE_0"]
for size in ("Content-Length: 5000\r\n\r\n00b6", "Transfer-Encoding: chunked\r\n\r\n1388\r\n00b6"):
    peer = socket.create_connection((url.hostname, url.port))
    peer.sendall(f"POST {url.path}/git-receive-pack HTTP/1.1\r\n{head}\r\n{size}".encode())
    peer.shutdown(socket.SHUT_WR)
    peer.recv(100)
PY
""")))
        result = self.push(agent)
        self.assertEqual(result["status"], "not_sent", result)
        self.assertIn("nothing was sent", result["message"])
        self.assertEqual((self.github.pushes, result["pushes_left"]), (0, 10))

    # 3. The token stays in the service

    def test_the_token_is_nowhere_that_git_can_see(self):
        self.launch()
        environment = self.hostile_git(
            f'cp -R "${{dir#--git-dir=}}" "{self.root}/seen-dir"\nexec /usr/bin/git "$@"\n')
        temporary = self.root / "tmp"
        temporary.mkdir()
        agent = self.started(self.agent(TMPDIR=str(temporary), **environment))
        seen = []

        def look():
            deadline = time.monotonic() + 1.5
            while time.monotonic() < deadline:
                seen.append(subprocess.run(
                    ["ps", "-axEww", "-o", "pid=,command="], capture_output=True).stdout.decode(
                        errors="replace"))
        self.github.before_push = look
        self.commit("large", 3_000_000)
        result = self.push(agent)
        self.assertEqual(result["status"], "pushed", result)
        processes = "\n".join(seen)
        # Git and its helpers were running while this looked.
        self.assertIn("remote-http", processes)
        arguments = (self.root / "seen-args").read_text()
        variables = (self.root / "seen-env").read_text()
        password = base64.b64decode(next(
            line for line in variables.splitlines() if line.startswith("GIT_CONFIG_VALUE_0=")
        ).split()[-1]).decode().partition(":")[2]
        encoded = base64.b64encode(f"x-access-token:{TOKEN}".encode()).decode()
        for secret in (TOKEN, encoded, base64.b64encode(TOKEN.encode()).decode()):
            for text in (processes, arguments, variables, json.dumps(result)):
                self.assertNotIn(secret, text)
            for folder in (self.root / "seen-dir", self.work, temporary, self.home):
                for path in folder.rglob("*"):
                    if path.is_file():
                        self.assertNotIn(secret.encode(), path.read_bytes(), path)
        self.assertNotIn(password, arguments)
        self.assertEqual([path.name for path in temporary.glob("secretbroker-push-*")], [])

    # 4. Nothing in the repository or the user's settings runs or redirects

    def test_hooks_and_settings_have_no_effect(self):
        self.launch()
        ran = self.root / "ran"
        trap = self.root / "trap"
        trap.write_text(f'#!/bin/sh\necho "$0 $*" >> "{ran}"\nexit 1\n')
        trap.chmod(0o755)
        for hook in ("pre-push", "reference-transaction", "post-checkout"):
            shutil.copy(trap, self.work / ".git/hooks" / hook)
        commit = self.git("commit-tree", "-m", "one", "-p", "HEAD", "HEAD^{tree}")
        (self.work / ".git/HEAD").write_text(commit + "\n")
        home = self.root / "home"
        home.mkdir()
        settings = f"""
[core]
    fsmonitor = {trap}
    hooksPath = {self.work}/.git/hooks
    alternateRefsCommand = {trap}
    askPass = {trap}
    sshCommand = {trap}
    gitProxy = {trap}
[credential]
    helper = {trap}
[http]
    proxy = http://127.0.0.1:9
    postBuffer = 1
[push]
    gpgSign = true
    followTags = true
    recurseSubmodules = on-demand
[gpg]
    program = {trap}
[pack]
    packObjectsHook = {trap}
[url "http://127.0.0.1:9/"]
    insteadOf = http://127.0.0.1
    pushInsteadOf = http://127.0.0.1
[remote "origin"]
    receivepack = {trap}
    mirror = true
"""
        (home / ".gitconfig").write_text(settings)
        with (self.work / ".git/config").open("a") as config:
            config.write(settings)
        agent = self.started(self.agent(
            HOME=str(home), http_proxy="http://127.0.0.1:9", ALL_PROXY="http://127.0.0.1:9",
            GIT_ASKPASS=str(trap), GIT_SSH_COMMAND=str(trap), GIT_EXEC_PATH=str(self.root),
            GIT_DIR="/nonexistent", GIT_TRACE=str(self.root / "trace"),
            GIT_TRACE_CURL=str(self.root / "trace")))
        result = self.push(agent)
        self.assertEqual(result["status"], "pushed", result)
        self.assertEqual(self.branch(), commit)
        self.assertFalse(ran.exists(), ran.exists() and ran.read_text())
        self.assertFalse((self.root / "trace").exists())

    # 5. One task, one MCP server

    def test_the_local_repository_cannot_start_programs(self):
        """A partial clone names a program that fetches what is missing."""
        self.launch()
        seen = self.root / "seen"
        programs = self.hostile_git("")
        (self.root / "bin/git").write_text(
            f'#!/bin/sh\nprintf "%s|" "${{GIT_ALLOW_PROTOCOL-unset}}" "$GIT_NO_LAZY_FETCH" "$@" '
            f'>> "{seen}"\nexec /usr/bin/git "$@"\n')
        helper, marker = self.root / "bin/helper", self.root / "marker"
        helper.write_text(f'#!/bin/sh\ntouch "{marker}"\nexit 1\n')
        helper.chmod(0o755)
        (self.root / "bin/git-remote-evil").write_bytes(helper.read_bytes())
        (self.root / "bin/git-remote-evil").chmod(0o755)
        agent = self.agent(**programs)
        # Without a task, the repository is not even looked at.
        self.assertIn("no task is active", self.push(agent))
        self.assertFalse(seen.exists())
        self.started(agent)
        self.commit("one")
        self.git("config", "extensions.partialClone", "origin")
        self.git("config", "core.repositoryFormatVersion", "1")
        self.git("config", "core.sshCommand", str(helper))
        self.git("config", "protocol.allow", "always")
        self.git("update-ref", "--no-deref", "HEAD", "HEAD")
        (self.work / ".git/HEAD").write_text("1" * 40 + "\n")
        for url in (f"ext::{helper}", "ssh://example.invalid/x", "evil::x"):
            with self.subTest(url):
                self.git("config", "remote.origin.url", url)
                self.git("config", "remote.origin.promisor", "true")
                result = self.push(agent)
                self.assertFalse(marker.exists(), result)
                self.assertNotIn("pushed", str(result))
        self.assertEqual(self.github.pushes, 0)
        self.assertTrue(seen.read_text().startswith("|1|"), seen.read_text())

    def test_another_mcp_server_has_no_task(self):
        self.launch()
        first, second = self.started(), self.agent()
        self.commit("one")
        self.assert_unusable(second)
        self.assertIn("no task is active", second.call("sb_task_end"))
        self.assertEqual(self.push(first)["status"], "pushed")
        # It can ask for its own, which leaves the first alone.
        self.started(second, branch="other")
        self.assertEqual(len(self.tasks()), 2)
        self.assertEqual(self.push(second)["branch"], "other")
        self.assertEqual(self.push(first)["branch"], "fix-login")

    def test_the_command_line_and_other_programs_have_no_tasks(self):
        self.launch()
        agent = self.started()
        self.commit("one")
        start = {"repository": "acme/web", "branch": "x"}
        push = {"commit": self.main, "directory": "/"}
        for request in ({"op": "task_start", "task": start}, {"op": "task_push", "push": push},
                        {"op": "task_end"}):
            response = self.rpc(**request)
            self.assertEqual(response["error"]["code"], "POLICY_FORBIDDEN", response)
        self.assertTrue(self.app.is_quiet())
        self.assertEqual(self.push(agent)["status"], "pushed")

    def test_ordinary_requests_still_ask_during_a_task(self):
        self.launch()
        agent = self.started()
        for scope in WEB:
            agent.send("sb_exec", scope=scope, command=["/usr/bin/true"])
            prompt = self.app.prompt()
            self.assertEqual((prompt["mode"], prompt["kind"]), ("exec", "release"))
            self.answer(prompt, False)
            self.assertIn("APPROVAL_DENIED", agent.reply())

    # 6. How a task ends

    def test_time(self):
        self.launch(SECRETBROKER_DEV_TASK_SECONDS="2", SECRETBROKER_REAP_INTERVAL="60")
        agent = self.started()
        self.commit("one")
        self.assertEqual(self.push(agent)["status"], "pushed")
        time.sleep(2.1)
        self.assertEqual(self.tasks(), [])  # no sweep has run yet
        self.assert_unusable(agent)
        self.assertEqual(self.ended(), ["expired"])

    def test_time_that_runs_out_during_the_upload_check(self):
        self.launch(SECRETBROKER_DEV_TASK_SECONDS="2", SECRETBROKER_REAP_INTERVAL="60")
        agent = self.started(self.agent(**self.hostile_git('sleep 2.2; exec /usr/bin/git "$@"\n')))
        self.commit("one")
        self.assertEqual(self.push(agent)["status"], "not_sent")
        self.assertEqual(self.github.pushes, 0)

    def test_used_up_pushes_ask_each_time(self):
        self.launch()
        agent = self.started()
        for count in range(10):
            self.commit(f"change-{count}")
            self.assertEqual(self.push(agent)["pushes_left"], 9 - count)
        last = self.branch()
        self.commit("one more")
        for approved in (False, True):
            agent.send("sb_task_push", directory=str(self.work))
            prompt = self.app.prompt()
            self.assertEqual(prompt["task"]["exception"], "used-up")
            self.assertEqual(self.branch(), last)
            self.answer(prompt, approved)
            result = agent.reply()
        self.assertEqual(result["status"], "pushed", result)
        self.assertEqual(len(self.tasks()), 1)

    def test_agent_exit(self):
        self.launch()
        for stop in (lambda agent: agent.close(), lambda agent: agent.process.kill()):
            agent = self.started()
            self.assertEqual(len(self.tasks()), 1)
            stop(agent)
            wait_for(lambda: not self.tasks(), 3)
            self.assertEqual(self.ended()[0], "agent-exited")
        # A reconnected agent is a new server.
        self.assert_unusable(self.agent())

    def test_agent_exit_during_the_push(self):
        self.launch()
        agent = self.started()
        self.commit("one")
        arrived, go = threading.Event(), threading.Event()
        self.github.before_push = lambda: (arrived.set(), go.wait(20))
        agent.send("sb_task_push", directory=str(self.work))
        self.assertTrue(arrived.wait(20))
        agent.process.kill()
        wait_for(lambda: "agent-exited" in self.ended(), 5)
        wait_for(lambda: self.events("task-push")[0]["result"] == "PUSH_UNKNOWN", 5)
        go.set()

    def test_a_push_that_outlasts_the_time_can_still_be_stopped(self):
        self.launch(SECRETBROKER_DEV_TASK_SECONDS="2", SECRETBROKER_REAP_INTERVAL="1")
        rename = {"op": "update_credential", "credentialSetID": self.credential}
        stops = {
            "expired": None,
            "revoked": lambda agent: self.ok(op="panic"),
            "ended-by-user": lambda agent: self.as_app(
                op="release", grantID=self.tasks()[0]["id"]),
            "policy-changed": lambda agent: self.as_app(
                op="policy_set", scope="a.test", policyMode="each-time"),
            "credential-changed": lambda agent: self.as_app(**rename, name="renamed"),
            "agent-exited": lambda agent: agent.process.kill(),
        }
        for reason, stop in stops.items():
            with self.subTest(reason):
                arrived, go = threading.Event(), threading.Event()
                self.github.before_push = lambda: (arrived.set(), go.wait(20))
                self.github.push_status = 503 if stop else None
                agent = self.started()
                before = self.branch()
                commit = self.commit(reason)
                agent.send("sb_task_push", directory=str(self.work))
                self.assertTrue(arrived.wait(20))
                time.sleep(3.2)  # the time is over and the regular cleanup ran
                [active] = self.tasks()
                self.assertTrue(active["task"]["finishing"])
                self.assertNotIn(reason, self.ended()[:1])
                self.assertIn("no task is active", self.push(agent))
                if stop:
                    stop(agent)
                    wait_for(lambda: self.events("task-push")[0]["result"] == "PUSH_UNKNOWN", 5)
                go.set()
                if reason != "agent-exited":
                    self.assertEqual(agent.reply(10)["status"], "unknown" if stop else "pushed")
                wait_for(lambda: self.ended()[:1] == [reason], 5)
                self.assertEqual(self.branch(), before if stop else commit)
                self.assertEqual(self.tasks(), [])

    def test_quitting_stops_a_push_that_outlasts_the_time(self):
        self.launch(
            SECRETBROKER_DEV_TASK_SECONDS="2", SECRETBROKER_REAP_INTERVAL="1",
            SECRETBROKER_APP_BOUND="1")
        arrived, go = threading.Event(), threading.Event()
        self.github.before_push = lambda: (arrived.set(), go.wait(20))
        self.github.push_status = 503
        agent = self.started()
        self.commit("one")
        agent.send("sb_task_push", directory=str(self.work))
        self.assertTrue(arrived.wait(20))
        time.sleep(3.2)
        self.assertTrue(self.tasks()[0]["task"]["finishing"])
        self.daemon.stdin.close()  # as when the app quits
        self.daemon.wait(timeout=5)
        go.set()
        self.assertNotIn('"pushed"', str(agent.reply(10)))
        self.assertIsNone(self.branch())
        self.start(capabilities=APP, SECRETBROKER_DEV_GITHUB=self.github.url)
        self.assertEqual(self.ended(), ["revoked"])

    def test_a_changed_policy_ends_every_task(self):
        self.launch()
        rule = {"op": "policy_set", "scope": "a.test", "policyMode": "each-time"}
        self.as_app(**{**rule, "scope": "b.test"})
        first, second = self.started(), self.started(branch="other")
        self.as_app(**rule)
        self.assertEqual(self.ended(), ["policy-changed"] * 2)
        for agent in (first, second):
            self.assert_unusable(agent)
        # Saving the same rule again, or removing one that is absent, changes nothing.
        self.started(first)
        for scope in ("b.test", "a.test"):
            self.as_app(**{**rule, "scope": scope})
        self.commit("one")
        self.assertEqual(self.push(first)["status"], "pushed")
        self.as_app(op="policy_rm", scope="a.test")
        self.assertEqual(self.ended(), ["policy-changed"] * 3)
        self.assert_unusable(first)
        # An answer to a window from before the change starts nothing.
        first.send("sb_task_start", repository="acme/web", branch="fix-login")
        prompt = self.app.prompt()
        self.as_app(**rule)
        self.answer(prompt)
        self.assertIn("policies changed", first.reply())
        self.assertEqual(self.tasks(), [])

    def test_every_credential_change(self):
        self.launch()
        fields = {"op": "update_credential", "credentialSetID": self.credential}
        changes = {
            "name": lambda: self.as_app(**fields, name="renamed"),
            "value": lambda: self.as_app(**fields, value=TOKEN + "2"),
            "value back": lambda: self.as_app(**fields, value=TOKEN),
            "added scope": lambda: self.approved(
                op="scope_add", credentialSetID=self.credential, scopes=["more.example.test"]),
            "removed scope": lambda: self.ok(
                op="scope_rm", credentialSetID=self.credential, scopes=["more.example.test"]),
            "deletion": lambda: self.approved(op="rm", credentialSetID=self.credential),
        }
        for name, change in changes.items():
            with self.subTest(name):
                if name == "value back":
                    change()  # the task before it ended with the previous change
                    continue
                agent = self.started()
                self.commit(f"before {name}")
                self.assertEqual(self.push(agent)["status"], "pushed")
                change()
                self.assertEqual(self.tasks(), [])
                self.assertEqual(self.ended()[0], "credential-changed")
                self.assert_unusable(agent)

    def test_another_credential_does_not_matter(self):
        self.launch()
        other = self.add("other", multiple.GIT)
        agent = self.started()
        self.approved(op="rm", credentialSetID=other)
        self.commit("one")
        self.assertEqual(self.push(agent)["status"], "pushed")

    def test_the_user_ends_one_task(self):
        self.launch()
        first, second = self.started(), self.started(branch="other")
        task = next(task for task in self.tasks() if task["task"]["branch"] == "fix-login")
        self.as_app(op="release", grantID=task["id"])
        self.assertTrue(self.app.is_quiet())
        self.assertEqual(self.ended(), ["ended-by-user"])
        self.assertEqual([task["task"]["branch"] for task in self.tasks()], ["other"])
        self.assert_unusable(first)
        self.assertEqual(self.push(second)["status"], "pushed")

    def test_the_app_learns_about_the_end(self):
        self.launch()
        agent = self.started()
        self.commit("one")
        self.push(agent)
        agent.call("sb_task_end")
        deadline = time.monotonic() + 5
        while True:
            frame = self.app.channel.read(max(deadline - time.monotonic(), 0.01))
            if frame["op"] == "grants_changed" and frame.get("endedTask"):
                break
        self.assertEqual(
            frame["endedTask"], "acme/web, branch fix-login ended: the agent finished, 1 push")

    def test_revoke_all(self):
        self.launch()
        agent = self.started()
        self.ok(op="panic")
        self.assertEqual(self.ended(), ["revoked"])
        self.assert_unusable(agent)

    def test_revoke_all_while_a_window_is_open(self):
        self.launch()
        agent = self.agent()
        agent.send("sb_task_start", repository="acme/web", branch="fix-login")
        prompt = self.app.prompt()
        self.ok(op="panic")
        self.answer(prompt)  # too late
        self.assertIn("APPROVAL_DENIED", agent.reply())
        self.assertEqual((self.tasks(), self.github.requests), ([], []))
        # The same for a push outside a running task.
        self.started(agent)
        self.commit("one")
        agent.send("sb_task_push", directory=str(self.work), branch="other")
        prompt = self.app.prompt()
        self.ok(op="panic")
        self.answer(prompt)
        self.assertIn("APPROVAL_DENIED", agent.reply())
        self.assertEqual(self.github.pushes, 0)

    def test_a_credential_change_while_a_window_is_open(self):
        self.launch()
        agent = self.agent()
        agent.send("sb_task_start", repository="acme/web", branch="fix-login")
        prompt = self.app.prompt()
        self.as_app(op="update_credential", credentialSetID=self.credential, name="renamed")
        self.answer(prompt)
        self.assertIn("credential changed", agent.reply())
        self.assertEqual((self.tasks(), self.github.requests), ([], []))

    def test_ending_during_the_push(self):
        self.launch()
        for reached in (False, True):
            with self.subTest(reached=reached):
                agent = self.started()
                commit = self.commit(f"change-{reached}")
                before = self.branch()
                arrived, go = threading.Event(), threading.Event()
                wait = lambda: (arrived.set(), go.wait(20))
                self.github.before_push = (lambda: None) if reached else wait
                self.github.after_push = wait if reached else (lambda: None)
                self.github.push_status = None if reached else 503
                agent.send("sb_task_push", directory=str(self.work))
                self.assertTrue(arrived.wait(20))
                started = time.monotonic()
                self.as_app(op="release", grantID=self.tasks()[0]["id"])
                result = agent.reply(10)
                self.assertLess(time.monotonic() - started, 8)
                go.set()
                # The data was on its way, so nobody may claim either outcome.
                self.assertEqual(result["status"], "unknown", result)
                self.assertIn("do not report success", result["next_step"])
                self.assertEqual(self.branch(), commit if reached else before)
                self.assert_unusable(agent)

    def test_ending_before_the_data_is_sent(self):
        self.launch()
        agent = self.started(self.agent(**self.hostile_git(
            f'touch "{self.root}/ready"; while [ ! -e "{self.root}/go" ]; do sleep 0.05; done\n'
            'exec /usr/bin/git "$@"\n')))
        self.commit("one")
        agent.send("sb_task_push", directory=str(self.work))
        wait_for((self.root / "ready").exists, 10)
        self.as_app(op="release", grantID=self.tasks()[0]["id"])
        (self.root / "go").touch()
        result = agent.reply()
        self.assertEqual(result["status"], "not_sent", result)
        self.assertIn("task ended", result["message"])
        self.assertEqual(self.github.pushes, 0)

    def test_service_restart(self):
        self.launch()
        agent = self.started()
        self.start(capabilities=APP, SECRETBROKER_DEV_GITHUB=self.github.url)
        self.assertEqual(self.tasks(), [])
        self.assert_unusable(agent)
        for path in self.home.rglob("*"):
            if path.is_file() and not path.name.startswith("audit.log"):
                self.assertNotIn(b"fix-login", path.read_bytes(), path)

    def test_a_new_task_replaces_the_old_one(self):
        self.launch()
        agent = self.started()
        prompt, result = self.begin(agent, branch="other", answer={"approved": False})
        self.assertEqual(prompt["taskReplaces"], "acme/web, branch fix-login")
        self.assertIn("declined", result)
        self.commit("one")
        self.assertEqual(self.push(agent)["branch"], "fix-login")
        agent = self.started()
        self.started(agent, branch="other")
        self.assertEqual(self.ended(), ["replaced"])
        self.assertEqual(self.push(agent)["branch"], "other")

    def test_an_unwritable_history(self):
        self.launch()
        agent = self.started()
        aside = self.root / "aside"
        self.log.rename(aside)
        self.log.mkdir()
        try:
            first = self.commit("one")
            agent.send("sb_task_push", directory=str(self.work))
            prompt = self.app.prompt()
            self.assertEqual(prompt["task"]["exception"], "not-recorded")
            self.assertEqual(self.github.pushes, 0)
            self.answer(prompt)
            self.assertEqual(agent.reply()["status"], "pushed")
            self.assertIn("audit log", agent.warnings[0])
            # No task starts without a record, either.
            other = self.agent()
            self.assertIn("cannot write its history", self.begin(other, branch="other")[1])
        finally:
            self.log.rmdir()
            aside.rename(self.log)
        self.commit("two")
        self.assertEqual(self.push(agent)["status"], "pushed")
        self.assertTrue(self.app.is_quiet())
        self.assertNotEqual(self.branch(), first)

    # 7. Size, time, and honest results

    def test_large_pushes(self):
        self.launch()
        agent = self.started()
        for megabytes in (3, 50):
            with self.subTest(megabytes=megabytes):
                commit = self.commit(f"{megabytes}", megabytes * 1_000_000)
                result = self.push(agent)
                self.assertEqual(result["status"], "pushed", result)
                self.assertEqual(self.branch(), commit)
        self.assertEqual(result["pushes_left"], 8)

    def test_a_push_above_the_limit(self):
        self.launch()
        agent = self.started()
        self.commit("huge", 106_000_000)
        result = self.push(agent)
        self.assertEqual(result["status"], "not_sent", result)
        self.assertIn("larger than 100 MB", result["message"])
        self.assertEqual((self.github.pushes, self.branch()), (0, None))
        self.assertEqual(result["pushes_left"], 10)

    def test_a_server_that_needs_longer_than_31_seconds(self):
        self.launch()
        agent = self.started()
        self.github.before_push = lambda: time.sleep(33)
        commit = self.commit("one")
        result = agent.call("sb_task_push", timeout=60, directory=str(self.work))
        self.assertEqual((result["status"], self.branch()), ("pushed", commit), result)

    def test_failures_are_never_reported_as_success(self):
        self.launch()
        agent = self.started()
        commit = self.commit("large", 3_000_000)
        hook = self.web / "hooks/pre-receive"
        hook.write_text("#!/bin/sh\necho 'GH013: rule violations'\nexit 1\n")
        hook.chmod(0o755)
        result = self.push(agent)
        self.assertEqual(result["status"], "rejected", result)
        self.assertIn("GH013: rule violations", result["message"])
        hook.unlink()
        for status, expected in ((403, "rejected"), (302, "rejected"), (500, "unknown")):
            self.github.push_status = status
            result = self.push(agent)
            self.assertEqual(result["status"], expected, result)
            self.assertIn(str(status) if status != 302 else "renamed", result["message"])
        self.assertIsNone(self.branch())
        self.github.push_status = None

        # The branch changes, but the answer is lost. The next call finds out.
        self.github.drop_answer = True
        result = self.push(agent)
        self.assertEqual((result["status"], self.branch()), ("unknown", commit), result)
        self.github.drop_answer = False
        self.assertEqual(self.push(agent)["status"], "up_to_date")
        self.assertEqual(
            [event["result"] for event in self.events("task-push")
             if event["result"] != "STARTED"],
            ["UP_TO_DATE", "PUSH_UNKNOWN", "PUSH_UNKNOWN"] + ["PUSH_REJECTED"] * 3)

    def test_answers_from_github_are_limited_and_masked(self):
        self.launch()
        agent = self.started(self.agent(**self.hostile_git(
            f'exec /usr/bin/git "$@" 2>&1 | tee "{self.root}/output"\n')))
        commit = self.commit("one")
        hook = self.web / "hooks/pre-receive"
        hook.write_text(f"#!/bin/sh\necho 'bad login {TOKEN}'\nexit 1\n")
        hook.chmod(0o755)
        result = self.push(agent)
        self.assertEqual(result["status"], "rejected", result)
        self.assertIn("bad login [REDACTED]", result["message"])
        self.assertNotIn(TOKEN, str(result) + self.log.read_text()
                         + (self.root / "output").read_text())
        hook.unlink()
        # A valid report that is part of far too much data is not used.
        self.github.extra_answer = (b"%04x\2" % 60_005 + b"x" * 60_000) * 20
        result = self.push(agent)
        self.assertEqual((result["status"], self.branch()), ("unknown", commit), result)
        self.assertIn("too large", result["message"])
        self.github.extra_answer = b""
        self.github.extra_api = {"description": "x" * 1_100_000}
        self.assertIn("too large", self.push(agent))
        self.github.extra_api = {}
        self.assertEqual(self.push(agent)["status"], "up_to_date")

    def test_not_sent_means_that_no_data_left(self):
        self.launch()
        agent = self.started()
        self.commit("one", 3_000_000)
        self.github.drop_upload = True
        result = self.push(agent)
        self.assertEqual(result["status"], "unknown", result)
        self.github.drop_upload = False
        # The server stops between its list of branches and the upload.
        self.github.after_list = self.github.server.server_close
        result = self.push(agent)
        self.assertEqual((result["status"], self.branch()), ("not_sent", None), result)

    def test_overwriting_needs_to_be_asked_for(self):
        self.launch()
        agent = self.started()
        self.commit("one")
        self.push(agent)
        there = self.branch()
        self.git("reset", "-q", "--hard", "HEAD~1")
        commit = self.commit("instead")
        result = self.push(agent)
        self.assertEqual(result["status"], "not_sent", result)
        self.assertIn("overwrite=true", result["next_step"])
        self.assertEqual((self.branch(), result["pushes_left"]), (there, 9))
        result = self.push(agent, overwrite=True)
        self.assertEqual((result["status"], self.branch()), ("pushed", commit))

    def test_an_unreachable_or_unexpected_server(self):
        self.launch()
        agent = self.started()
        self.commit("one")
        for status, text in ((301, "renamed"), (401, "expired"), (404, "no repository"),
                             (500, "HTTP 500")):
            self.github.api_status = status
            self.assertIn(text, self.push(agent))
        self.github.api_status = 200
        self.github.full_name = "acme/web-renamed"
        self.assertIn("could not be used", self.push(agent))
        self.github.close()
        self.assertIn("could not be reached", self.push(agent))
        self.assertEqual(self.github.pushes, 0)
        self.assertEqual(len(self.tasks()), 1)

    def test_other_kinds_of_local_repositories(self):
        self.launch()
        agent = self.started()
        self.commit("one")
        self.push(agent)
        linked, shallow = self.root / "linked", self.root / "shallow"
        self.git("worktree", "add", "-q", "--detach", str(linked))
        run(["git", "clone", "-q", "--depth", "1", "--branch", "fix-login",
             f"file://{self.web}", str(shallow)])
        for path in (linked, shallow):
            with self.subTest(path.name):
                run(["git", "-C", str(path), "commit", "-q", "--allow-empty", "-m", path.name])
                commit = run(["git", "-C", str(path), "rev-parse", "HEAD"])
                result = agent.call("sb_task_push", directory=str(path), overwrite=True)
                self.assertEqual((result["status"], self.branch()), ("pushed", commit), result)
        for path, text in ((self.home, "not a usable Git repository"), ("work", "absolute"),
                           (self.web.parent, "not a usable Git repository")):
            self.assertIn(text, agent.call("sb_task_push", directory=str(path)))

    # 8. An App that cannot show a task

    def test_an_old_app_is_never_asked(self):
        self.launch(capabilities=multiple.OLD_APP + [multiple.FEATURE],
                    SECRETBROKER_DEV_APPROVE="1")
        result = self.agent().call("sb_task_start", repository="acme/web", branch="fix-login")
        for part in ("POLICY_FORBIDDEN", "update the app", "The user was not asked"):
            self.assertIn(part, result)
        self.assertTrue(self.app.is_quiet())
        self.assertEqual((self.tasks(), self.github.requests), ([], []))

    def test_no_app_means_no_task(self):
        self.launch(SECRETBROKER_DEV_APPROVE="1")
        self.app.channel.close()
        time.sleep(0.2)
        result = self.agent().call("sb_task_start", repository="acme/web", branch="fix-login")
        self.assertIn("POLICY_FORBIDDEN", result)
        self.assertEqual(self.tasks(), [])

    # Asking and answering

    def test_the_answer_can_only_narrow(self):
        self.launch()
        prompt, result = self.begin(self.agent(), minutes=30, answer={"windowSecs": 1800})
        self.assertEqual((prompt["taskDurations"], result["status"]), ([1800], "started"))
        for answer in ({"windowSecs": 7200}, {"windowSecs": 60}, {"windowSecs": None},
                       {"operations": []}, {"operations": None}, {"operations": ["push", "merge"]}):
            with self.subTest(answer):
                _, result = self.begin(self.agent(), answer=answer)
                self.assertIn("not valid", result)
        self.assertEqual(len(self.tasks()), 1)

    def test_a_refusal_pauses_requests_from_this_agent(self):
        self.launch()
        agent = self.agent()
        self.assertIn("declined the task", self.begin(agent, answer={"approved": False})[1])
        result = agent.call("sb_task_start", repository="acme/web", branch="other")
        self.assertIn("Do not ask for another one for 10 minutes", result)
        self.assertTrue(self.app.is_quiet())
        # Single operations and other agents can still ask.
        agent.send("sb_exec", scope=WEB[0], command=["/usr/bin/true"])
        self.answer(self.app.prompt(), False)
        agent.reply()
        self.started()

    def test_no_answer(self):
        self.launch(SECRETBROKER_APPROVAL_TIMEOUT="1")
        agent = self.agent()
        self.assertIn("nobody answered", agent.call(
            "sb_task_start", repository="acme/web", branch="fix-login"))
        self.assertEqual(self.events("task-start")[0]["decision"], "timeout")
        self.app.prompt()
        self.assert_unusable(agent)

    def test_a_policy_never_answers_for_the_user(self):
        self.launch()
        for scope in ("github.com", "api.github.com"):
            self.as_app(op="policy_set", scope=scope, policyMode="window", window="1h")
        policies = self.ok(op="policy_list")["policies"]
        for _ in range(2):
            self.started()
        self.assertEqual(self.ok(op="policy_list")["policies"], policies)

    def test_only_a_stored_secret_for_both_hosts_can_be_used(self):
        self.launch(scopes=WEB[:1])
        agent = self.agent()
        for scopes in (None, ["api.github.com"], ["github.com/acme/other", "api.github.com"]):
            if scopes:
                self.add_scoped("second", scopes)
            result = agent.call("sb_task_start", repository="acme/web", branch="fix-login")
            self.assertIn("SCOPE_NOT_FOUND", result)
            self.assertIn("both github.com and api.github.com", result)
            if scopes:
                self.approved(op="rm", credentialSetID=self.second)
        self.add_provider("on demand", "github.com", "echo x")
        self.assertIn("SCOPE_NOT_FOUND", agent.call(
            "sb_task_start", repository="acme/web", branch="fix-login"))
        self.assertEqual((self.app.is_quiet(), self.github.requests), (True, []))
        # Two usable ones need a choice.
        self.add_scoped("a", ["github.com", "api.github.com"])
        self.add_scoped("b", ["github.com", "api.github.com"])
        self.assertIn("pass account=<name>", agent.call(
            "sb_task_start", repository="acme/web", branch="fix-login"))
        prompt, _ = self.begin(agent, account="b")
        self.assertEqual(prompt["credentialName"], "b")

    def add_scoped(self, name, scopes):
        self.second = self.ok(op="add", name=name, value=TOKEN, scopes=scopes)[
            "credentials"][0]["id"]

    def test_unclear_requests_are_refused_before_anyone_is_asked(self):
        self.launch()
        agent = self.agent()
        good = {"repository": "acme/web", "branch": "fix-login"}
        for change in ({"repository": "gitlab.com/acme/web"}, {"repository": "acme"},
                       {"branch": "refs/tags/v1"}, {"branch": "x\u202ey"}, {"branch": "fix\u3164login"}, {"minutes": 45},
                       {"minutes": 1440}, {"minutes": True}, {"minutes": "60"},
                       {"purpose": 5}, {"branch": ""}):
            with self.subTest(change):
                self.assertIn("INVALID_ARGS", agent.call("sb_task_start", **{**good, **change}))
        self.assertTrue(self.app.is_quiet())

    def test_one_push_at_a_time(self):
        self.launch()
        agent = self.started()
        self.commit("one")
        arrived, go = threading.Event(), threading.Event()
        self.github.before_push = lambda: (arrived.set(), go.wait(20))
        agent.send("sb_task_push", directory=str(self.work))
        self.assertTrue(arrived.wait(20))
        self.assertIn("another push", self.push(agent))
        go.set()
        self.assertEqual(agent.reply()["status"], "pushed")
        self.assertEqual(self.github.pushes, 1)


for name in dir(multiple.MultipleCredentialsTest):
    if name.startswith("test_") and name not in vars(TaskPushTest):
        setattr(TaskPushTest, name, None)

if __name__ == "__main__":
    if len(sys.argv) > 1:
        unittest.main()
    sys.exit(multiple.run_side_by_side(__file__, TaskPushTest))
