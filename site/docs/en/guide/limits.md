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

## Containers (experimental)

`gzg set containers on` sends the traffic of Docker and Podman containers through the rules too (TCP and UDP). Off by default.

- Traffic between containers, to the machine itself and to the local network is left alone. Published ports (`docker -p`) keep working.
- If Gozargah stops, a container's traffic is **cut off**, not sent out directly.
- Container traffic is shown as the application **`docker-container`** (not "unknown"); a `name=docker-container` rule selects all containers at once. Telling one container from another is only possible with domain, IP and port rules for now.
- A container's DNS is **not encrypted**; it follows the rules like other traffic.
- IPv6 of containers is not covered.
- Not yet verified against a real Docker daemon; if something is wrong, `gzg set containers off` or `sudo /usr/lib/gozargah/panic-reset.sh`.

## Not part of Gozargah

VLESS, VMess, Trojan, Shadowsocks, subscription management and VPN server features are outside the scope. Use your
existing proxy for those.
