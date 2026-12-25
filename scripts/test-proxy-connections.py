#!/usr/bin/env python3
"""Check that connections to the service are independent, with synthetic data.

Usage: test-proxy-connections.py [unittest arguments]. Tests share nothing, so
separate test names can run at the same time.
"""

import http.client
import http.server
import importlib.util
import socket
import struct
import sys
import threading
import unittest
import urllib.parse
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "multiple", Path(__file__).with_name("test-multiple-credentials.py"))
multiple = importlib.util.module_from_spec(spec)
spec.loader.exec_module(multiple)

LARGE = 8 * 1024 * 1024  # More than the socket buffers hold.
ROUNDS = 5
HELD_ROUNDS = 2  # The service opens at most six connections to one origin.


class Origin(http.server.ThreadingHTTPServer):
    """A local server that answers /held paths only when a test says so."""

    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), OriginHandler)
        self.arrived = threading.Semaphore(0)
        self.release = threading.Event()

    def server_bind(self):
        # HTTPServer looks up a host name here, which can be slow on CI.
        socket.socket.bind(self.socket, self.server_address)
        self.server_address = self.socket.getsockname()
        self.server_name, self.server_port = self.server_address


class OriginHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/held"):
            self.server.arrived.release()
            self.server.release.wait(25)
        if self.path == "/held/failure":
            self.close_connection = True
            return
        body = b"x" * LARGE if self.path == "/large" else b"answer"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class ProxyConnectionsTest(multiple.MultipleCredentialsTest):
    """Uses the helpers of the parent, whose own tests are not repeated."""

    def setUp(self):
        super().setUp()
        self.origin = Origin()
        self.addCleanup(self.origin.server_close)
        self.addCleanup(self.origin.shutdown)
        self.addCleanup(self.origin.release.set)
        threading.Thread(target=self.origin.serve_forever, daemon=True).start()
        self.scope = f"127.0.0.1:{self.origin.server_port}"
        self.start()
        self.add("demo", self.scope)
        self.approved(op="policy_set", scope=self.scope, policyMode="window", window="10m")
        self.request = {"op": "grant", "scope": self.scope, "maxUses": 100}
        channel = self.open(**self.request)
        self.app.decide(self.app.prompt(), choice="window")
        self.grant = multiple.succeeds(channel.read(20))
        self.endpoint = urllib.parse.urlsplit(self.grant["proxyEndpoint"])

    def connect(self):
        connection = socket.create_connection(
            (self.endpoint.hostname, self.endpoint.port), timeout=20)
        self.addCleanup(connection.close)
        return connection

    def ask(self, path, token=None):
        connection = self.connect()
        connection.sendall(
            f"GET {self.endpoint.path}{path} HTTP/1.1\r\nHost: localhost\r\n"
            f"X-SecretBroker-Token: {token or self.grant['proxyToken']}\r\n\r\n".encode())
        return connection

    def leave(self, connection, reset):
        if reset:
            connection.setsockopt(
                socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        connection.close()

    def answer(self, connection):
        response = http.client.HTTPResponse(connection)
        response.begin()
        return response.status, response.read()

    def held(self, path="/held"):
        connection = self.ask(path)
        self.assertTrue(self.origin.arrived.acquire(timeout=20))
        return connection

    def assert_undisturbed(self, waiting):
        """The service, an open request, the grant and the approval all remain."""
        self.origin.release.set()
        self.assertEqual(self.answer(waiting), (200, b"answer"))
        self.assertEqual(self.answer(self.ask("/after")), (200, b"answer"))
        self.assertEqual(self.ok(**self.request)["grant"]["issuedVia"], "window")
        self.assertTrue(self.app.is_quiet())
        self.assertIsNone(self.daemon.poll())

    def test_client_leaves_without_a_request(self):
        waiting = self.held()
        for reset in (False, True) * ROUNDS:
            self.leave(self.connect(), reset)
        self.assert_undisturbed(waiting)

    def test_client_leaves_before_the_answer(self):
        waiting = self.held()
        for reset in (False, True) * HELD_ROUNDS:
            self.leave(self.held(), reset)
        self.assert_undisturbed(waiting)

    def test_client_leaves_before_an_error_answer(self):
        waiting = self.held()
        for reset in (False, True) * HELD_ROUNDS:
            self.leave(self.held("/held/failure"), reset)
            self.leave(self.ask("/refused", token="wrong"), reset)
        self.assert_undisturbed(waiting)

    def test_client_leaves_during_the_answer(self):
        waiting = self.held()
        for reset in (False, True) * ROUNDS:
            connection = self.ask("/large")
            self.assertTrue(connection.recv(1024).startswith(b"HTTP/1.1 200"))
            self.leave(connection, reset)
        self.assert_undisturbed(waiting)

    def test_client_of_the_control_socket_leaves_before_the_answer(self):
        waiting = self.held()
        for _ in range(ROUNDS):
            self.open(op="status").close()
            channel = multiple.Channel.__new__(multiple.Channel)
            channel.socket = socket.socket(socket.AF_UNIX)
            channel.socket.connect(str(self.sock))
            channel.send(op="hello", contract="0.1")
            channel.close()
        self.assert_undisturbed(waiting)

    def test_large_answer_arrives_complete(self):
        self.assertEqual(self.answer(self.ask("/large")), (200, b"x" * LARGE))


# Keep the helpers, not the tests, of the parent.
for name in dir(multiple.MultipleCredentialsTest):
    if name.startswith("test_"):
        setattr(ProxyConnectionsTest, name, None)

if __name__ == "__main__":
    if len(sys.argv) > 1:
        unittest.main()
    sys.exit(multiple.run_side_by_side(__file__, ProxyConnectionsTest))
