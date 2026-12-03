#!/usr/bin/env python3
"""UDP echo target: replies 'src=<peer ip>:<port> dst=<local>:<port>'. usage: udp_target.py <ip> <port>..."""
import socket, sys, threading
ip = sys.argv[1]
def serve(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((ip, port))
    while True:
        d, a = s.recvfrom(65535); s.sendto(f"src={a[0]}:{a[1]} dst={ip}:{port} data={d.decode(errors='replace')}".encode(), a)
for p in sys.argv[2:]: threading.Thread(target=serve, args=(int(p),), daemon=True).start()
threading.Event().wait()
