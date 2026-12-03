#!/usr/bin/env python3
"""Target: replies 'src=<peer ip> dst=<local ip>:<port>' to anything sent (after reading a line/any bytes)."""
import socket, sys, threading
host = sys.argv[1]; ports = [int(p) for p in sys.argv[2:]]
def serve(port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port)); s.listen(64)
    while True:
        c, a = s.accept()
        threading.Thread(target=handle, args=(c, a, port), daemon=True).start()
def handle(c, a, port):
    try:
        c.settimeout(5); c.recv(4096)
        body = f"src={a[0]} dst={c.getsockname()[0]}:{port}\n"
        c.sendall(f"HTTP/1.0 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}".encode())
    except Exception: pass
    finally: c.close()
for p in ports: threading.Thread(target=serve, args=(p,), daemon=True).start()
threading.Event().wait()
