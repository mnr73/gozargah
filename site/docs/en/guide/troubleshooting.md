# Troubleshooting

## Everything stopped working when I turned capture on

Turn it off first: `gzg disable`, or `sudo /usr/lib/gozargah/panic-reset.sh` if the daemon does not answer. Then:

- **Is your proxy program on the bypass list?** Without it, the proxy's own traffic is captured and loops.
- **Is the proxy alive?** `gzg proxy test <id>`. If a rule points at a dead proxy, that traffic is blocked on purpose.
- The status line says *degraded* with a reason: read it.

## A rule does not seem to apply

Open the connection in **Traffic Monitor**: the panel says which rule decided, and the *Why* steps show the path. Common
causes: an earlier rule matched first (lower priority number); the program is on the bypass list; the connection has no
domain name (use an IP or a range); capture was turned on after the connection was opened (new connections only).

## The program does not appear in Traffic Monitor

- It talks only to `127.0.0.1` (loopback is never captured).
- It is on the bypass list.
- It is hidden by a **Hidden** rule (check the badge).
- It runs in a container: container traffic is not captured, only the `dockerd` process itself.
- Docker's own pulls: if `docker.service` has `HTTP_PROXY=http://127.0.0.1:…` set, `dockerd` connects to a loopback
  proxy and Gozargah never sees it. Remove that setting to manage Docker with rules.

## Pages of the web UI will not open from another machine

Plain HTTP works only on loopback. Use an SSH tunnel or the TLS listener with TOTP (see [Server](/en/guide/server)).
Check `ss -ltn | grep 7879`, the firewall, and `journalctl -u gozargahd -n 30`.

## I changed a systemd override and it went back

`systemctl edit` discards anything written under its "Edits below this comment will be discarded" line. Create
`/etc/systemd/system/gozargahd.service.d/override.conf` directly, then `systemctl daemon-reload`.

## The IP shown by a site is IPv6

That is the proxy program's choice of address family at the exit, not Gozargah's. Set the proxy to prefer or require
IPv4 (for example `ipv4_only` in sing-box's DNS and `domain_strategy`).

## After my laptop sleeps, capture needs a toggle

Under investigation. Run `~/gozargah-after-sleep.sh`-style checks before toggling and attach the output to an issue:
`gzg status`, `gzg dns status`, `journalctl -u gozargahd --since -10min`.

## Emergency

```sh
sudo /usr/lib/gozargah/panic-reset.sh      # removes the nftables table and the policy routing
```

It is safe to run twice and never touches other firewall tables (Docker, firewalld, ufw).
