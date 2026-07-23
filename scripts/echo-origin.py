#!/usr/bin/env python3
"""Tiny origin server for proxy tests: echoes the request path + headers as JSON.
Binds an ephemeral port and writes it to argv[1]."""
import http.server, json, sys


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"path": self.path,
                           "headers": dict(self.headers.items())}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


httpd = http.server.HTTPServer(("127.0.0.1", 0), Handler)
with open(sys.argv[1], "w") as f:
    f.write(str(httpd.server_address[1]))
sys.stderr.write("echo-origin on 127.0.0.1:%d\n" % httpd.server_address[1])
sys.stderr.flush()
httpd.serve_forever()
