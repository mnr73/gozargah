#!/usr/bin/env python3
"""TLS DoH server for the lab (RFC 8484 POST). Real TLS: the daemon must verify the cert against the lab CA.
usage: doh_tls_server.py <ip> <port> <cert.pem> <key.pem> [log]   -- logs each query name to stderr.
Zone: app.test -> 198.51.100.6, other.test -> 198.51.100.5, blocked.test -> 198.51.100.7, example.com -> 198.51.100.5,
      probe.test -> 198.51.100.5 ; unknown -> NXDOMAIN. AAAA -> empty NOERROR."""
import socket, ssl, struct, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
ZONE = {"app.test": "198.51.100.6", "blocked.test": "198.51.100.7", "other.test": "198.51.100.5", "example.com": "198.51.100.5", "probe.test": "198.51.100.5", "ifconfig.me": "198.51.100.5"}
def answer(q):
    tid = q[:2]; i = 12; labels = []
    while q[i]: l = q[i]; labels.append(q[i+1:i+1+l].decode()); i += l + 1
    name = ".".join(labels).lower(); qtype = struct.unpack("!H", q[i+1:i+3])[0]; qs = q[12:i+5]
    print(f"DOH-TLS query {name} type={qtype}", file=sys.stderr, flush=True)
    a = ZONE.get(name)
    if a is None:
        return tid + b"\x81\x83\x00\x01\x00\x00\x00\x00\x00\x00" + qs                      # NXDOMAIN
    if qtype == 1:
        return tid + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + qs + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + socket.inet_aton(a)
    return tid + b"\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00" + qs                          # NODATA
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_POST(self):
        q = self.rfile.read(int(self.headers["Content-Length"])); r = answer(q)
        self.send_response(200); self.send_header("Content-Type", "application/dns-message"); self.send_header("Content-Length", str(len(r))); self.end_headers(); self.wfile.write(r)
    def log_message(self, *a): pass
srv = ThreadingHTTPServer((sys.argv[1], int(sys.argv[2])), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(sys.argv[3], sys.argv[4])
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
