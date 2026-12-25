#!/usr/bin/env python3
"""Tiny origin server for proxy tests: echoes the request path + headers as JSON.
Binds an ephemeral port and writes it to argv[1]."""
import http.server, json, socketserver, sys


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"path": self.path,
                           "headers": dict(self.headers.items())}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if self.path.startswith("/set-cookie"):
            self.send_header("Set-Cookie", "origin_session=from-origin; Path=/")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class LoopbackHTTPServer(http.server.HTTPServer):
    def server_bind(self):
        # HTTPServer performs an unnecessary FQDN lookup here, which can block
        # for tens of seconds on hosted macOS runners.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address


httpd = LoopbackHTTPServer(("127.0.0.1", 0), Handler)
with open(sys.argv[1], "w") as f:
    f.write(str(httpd.server_address[1]))
sys.stderr.write("echo-origin on 127.0.0.1:%d\n" % httpd.server_address[1])
sys.stderr.flush()
httpd.serve_forever()
