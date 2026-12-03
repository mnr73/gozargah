#!/usr/bin/env python3
import socket
s=socket.socket(socket.AF_INET6);s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(("2001:db8::5",80));s.listen(8)
while True:
    c,a=s.accept();c.recv(1000);b=f"v6 src={a[0]}\n";c.sendall(f"HTTP/1.0 200 OK\r\nContent-Length: {len(b)}\r\n\r\n{b}".encode());c.close()
