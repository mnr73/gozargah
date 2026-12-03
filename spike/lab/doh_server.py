#!/usr/bin/env python3
"""Plain-HTTP stand-in for a DoH endpoint (RFC 8484 POST /dns-query). NO TLS: lab only.
usage: doh_server.py <ip> <port>"""
import socket, sys, struct
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
ZONE = {"app.test": "198.51.100.6", "blocked.test": "198.51.100.7", "other.test": "198.51.100.5"}
def answer(q):
    tid = q[:2]; i = 12; labels = []
    while q[i]: l = q[i]; labels.append(q[i+1:i+1+l].decode()); i += l + 1
    name = ".".join(labels); qtype = struct.unpack("!H", q[i+1:i+3])[0]; qs = q[12:i+5]
    print(f"DOH query {name} type={qtype}", file=sys.stderr, flush=True)
    a = ZONE.get(name)
    if qtype == 1 and a:
        return tid + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + qs + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + socket.inet_aton(a)
    return tid + b"\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00" + qs
class H(BaseHTTPRequestHandler):
    def do_POST(self):
        q = self.rfile.read(int(self.headers["Content-Length"])); r = answer(q)
        self.send_response(200); self.send_header("Content-Type", "application/dns-message"); self.send_header("Content-Length", str(len(r))); self.end_headers(); self.wfile.write(r)
    def log_message(self, *a): pass
ThreadingHTTPServer((sys.argv[1], int(sys.argv[2])), H).serve_forever()
