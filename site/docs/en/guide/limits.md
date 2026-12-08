# Limits and safety

## What is protected

- **One table.** All rules are in `inet gozargah`. Other tables (Docker, firewalld, ufw) are never touched.
- **Reversible.** `panic-reset.sh` removes the table and the policy routing and is idempotent. Package removal runs it.
- **Fail-closed.** A dead proxy blocks the rules that point at it. A stopped daemon with the kill switch on keeps the
  rules, so traffic does not leak.
- **You can always get in.** Inbound connections and the replies to them are not captured or blocked.
- **Honest status.** Protections are listed as active only when read back from the real ruleset.
- **Installing changes nothing** on the network; capture starts off.

## Limits

- Capture is **IPv4 only**. IPv6 can be blocked or passed, not proxied.
- The traffic **inside Docker containers** is not captured (it crosses the host as forwarded traffic). The `dockerd`
  process itself is.
- Linux with **systemd and nftables** only. Windows and macOS are not supported.
- The Fedora and Arch packages are built in containers and have not been installed on real systems yet.
- Capture changes the routing for the whole machine, so test on a computer you can reach before using a remote
  server, and keep console access there.

## Not part of Gozargah

VLESS, VMess, Trojan, Shadowsocks, subscription management and VPN server features are outside the scope. Use your
existing proxy for those.
