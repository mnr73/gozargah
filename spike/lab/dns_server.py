#!/usr/bin/env python3
"""Tiny authoritative DNS (A records) over UDP+TCP. usage: dns_server.py <ip> ; logs queries to stderr."""
import socket, sys, threading, struct
ip = sys.argv[1]
ZONE = {"app.test": "198.51.100.6", "blocked.test": "198.51.100.7", "other.test": "198.51.100.5"}
def log(m): print(m, file=sys.stderr, flush=True)
def answer(q, proto):
    tid = q[:2]; i = 12; labels = []
    while q[i]: l = q[i]; labels.append(q[i+1:i+1+l].decode()); i += l + 1
    name = ".".join(labels); qtype = struct.unpack("!H", q[i+1:i+3])[0]; qs = q[12:i+5]
    log(f"DNS {proto} query {name} type={qtype}")
    addr = ZONE.get(name)
    if qtype == 1 and addr:
        return tid + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + qs + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + socket.inet_aton(addr)
    return tid + b"\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00" + qs
def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((ip, 53))
    while True:
        d, a = s.recvfrom(4096); s.sendto(answer(d, "udp"), a)
def tcp():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((ip, 53)); s.listen(16)
    def h(c):
        try:
            while (l := c.recv(2)):
                n = struct.unpack("!H", l)[0]; q = b""
                while len(q) < n: q += c.recv(n - len(q))
                r = answer(q, "tcp"); c.sendall(struct.pack("!H", len(r)) + r)
        except Exception: pass
        finally: c.close()
    while True:
        c, _ = s.accept(); threading.Thread(target=h, args=(c,), daemon=True).start()
threading.Thread(target=udp, daemon=True).start(); tcp()
