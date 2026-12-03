#!/bin/sh
# Lab sanity: direct reaches target with src=10.0.0.1; via SOCKS reaches with src=192.0.2.1 (exit IP).
echo "[direct]";   curl -s -m 5 http://198.51.100.5/
echo "[via socks]"; curl -s -m 5 --socks5-hostname 10.0.0.2:10808 http://198.51.100.5/
