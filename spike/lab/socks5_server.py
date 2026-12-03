#!/usr/bin/env python3
"""Minimal SOCKS5: CONNECT + UDP ASSOCIATE (optional). Outbound from a fixed source IP (the 'exit IP').
usage: socks5_server.py <bind_ip> <port> <exit_src_ip> [noudp]"""
import socket, sys, threading, struct
bind, port, exit_ip = sys.argv[1], int(sys.argv[2]), sys.argv[3]
UDP = not (len(sys.argv) > 4 and sys.argv[4] == "noudp")
HOSTS = {"app.test": "198.51.100.6", "blocked.test": "198.51.100.7", "other.test": "198.51.100.5", "doh.lab.test": "198.51.100.5", "example.com": "198.51.100.5", "ifconfig.me": "198.51.100.5", "probe.test": "198.51.100.5"}  # lab "remote resolver"
def log(m): print(m, file=sys.stderr, flush=True)
def pipe(a, b):
    try:
        while (d := a.recv(65536)): b.sendall(d)
    except Exception: pass
    finally:
        for s in (a, b):
            try: s.shutdown(socket.SHUT_RDWR)
            except Exception: pass
def recvn(c, n):
    b = b""
    while len(b) < n:
        d = c.recv(n - len(b))
        if not d: raise EOFError
        b += d
    return b
def read_addr(c, at):
    if at == 1: return socket.inet_ntoa(recvn(c, 4))
    if at == 3: return recvn(c, recvn(c, 1)[0]).decode()
    raise ValueError("atyp")
def udp_assoc(c):
    cs = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); cs.bind((bind, 0))
    out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); out.bind((exit_ip, 0))
    c.sendall(b"\x05\x00\x00\x01" + socket.inet_aton(bind) + struct.pack("!H", cs.getsockname()[1]))
    client = [None]; done = threading.Event()
    def up():
        while not done.is_set():
            try: d, a = cs.recvfrom(65535)
            except OSError: return
            client[0] = a
            at = d[3]
            if at == 1: host = socket.inet_ntoa(d[4:8]); off = 8
            else: l = d[4]; host = d[5:5+l].decode(); off = 5 + l
            p = struct.unpack("!H", d[off:off+2])[0]
            log(f"SOCKS UDP {host}:{p}")
            out.sendto(d[off+2:], (host, p))
    def down():
        while not done.is_set():
            try: d, a = out.recvfrom(65535)
            except OSError: return
            if client[0]: cs.sendto(b"\x00\x00\x00\x01" + socket.inet_aton(a[0]) + struct.pack("!H", a[1]) + d, client[0])
    threading.Thread(target=up, daemon=True).start(); threading.Thread(target=down, daemon=True).start()
    try:
        while c.recv(1024): pass       # association lives as long as the TCP control conn
    finally:
        done.set(); cs.close(); out.close()
def handle(c):
    try:
        v, n = recvn(c, 2); recvn(c, n); c.sendall(b"\x05\x00")
        v, cmd, _, at = recvn(c, 4)
        host = read_addr(c, at); p = struct.unpack("!H", recvn(c, 2))[0]
        if cmd == 3:
            if not UDP: log("SOCKS UDP ASSOCIATE refused"); c.sendall(b"\x05\x07\x00\x01" + b"\0" * 6); return
            return udp_assoc(c)
        if cmd != 1: c.sendall(b"\x05\x07\x00\x01" + b"\0" * 6); return
        log(f"SOCKS CONNECT {host}:{p}")
        o = socket.socket(); o.bind((exit_ip, 0)); o.settimeout(10); o.connect((HOSTS.get(host, host), p)); o.settimeout(None)
        c.sendall(b"\x05\x00\x00\x01" + b"\0" * 6)
        threading.Thread(target=pipe, args=(o, c), daemon=True).start(); pipe(c, o)
    except Exception as e:
        try: c.sendall(b"\x05\x05\x00\x01" + b"\0" * 6)
        except Exception: pass
    finally: c.close()
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((bind, port)); s.listen(128)
while True:
    c, _ = s.accept(); threading.Thread(target=handle, args=(c,), daemon=True).start()
