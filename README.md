# Gozargah (گذرگاه)

**Per-application proxy routing for Linux, with leak protection.** Route each program, domain or address through
the SOCKS5 / HTTP proxy you already run (v2rayN, sing-box, Hiddify, Xray…), send the rest directly, and block what
you want blocked. A dead proxy means that traffic is **blocked**, never silently sent direct.

[English](README.md) · [فارسی](README.fa.md) · **Docs:** <https://mnr73.github.io/gozargah/>

> Gozargah is **not** a V2Ray client. It does not speak VLESS, VMess, Trojan or Shadowsocks and does not manage
> subscriptions. It sits in front of the local proxy you already have.

## What it does

- **Rules by program, domain, IP, CIDR, port and protocol.** Actions: *Proxy*, *Direct*, *Block*. First match wins;
  drag to reorder; temporary rules that expire.
- **Several proxies, several profiles.** A *virtual profile* is a named destination: with two proxies, one click
  moves everything that was set up on proxy A over to proxy B.
- **Bulk import.** Paste a list of domains, IPs or ranges, one per line (`*.example.com`, `10.0.0.0/8`, …). It is
  checked first and added all-or-nothing, with the offending line named on error.
- **Traffic Monitor.** Every connection with its program, destination, route and the rule that decided it. Make a
  rule from a connection, hide noisy programs or domains from the list, or add a program to the bypass list.
- **Containers (experimental).** One switch also sends the traffic of Docker and Podman containers through the rules,
  cut off (not leaked) if Gozargah stops. They show up as `docker-container` in the Traffic Monitor.
- **Leak protection.** Encrypted DNS (DoH) with a verified redirect, a kill switch, IPv6 control, DoT / known-DoH
  blocking and built-in DNS / IP / IPv6 / UDP leak tests. A protection is shown as *on* only after Gozargah has read
  it back from the real firewall.
- **One UI, two shells.** The same Vue interface runs in the desktop app (tray, notifications) and in your browser,
  served by the daemon, for headless servers.
- **Safe by construction.** All firewall rules live in one nftables table (`inet gozargah`); an emergency script
  removes everything; installing the package changes nothing on the network.

## How it works

Gozargah marks the outgoing packets of captured programs with nftables, brings them back through policy routing and
accepts them with a transparent proxy (TPROXY). It finds out which program owns each connection from the kernel
socket tables, decides *Proxy / Direct / Block*, and relays the stream to your proxy. Nothing is injected into the
programs, and your proxy's own process is excluded so there is no routing loop.

## Install

Prebuilt packages are on the [Releases](https://github.com/mnr73/gozargah/releases) page. There are two packages:
**`gozargah`** (daemon, `gzg` command line, web UI) and **`gozargah-desktop`** (tray icon and window, for personal
computers). Servers only need the first one. Installing never starts anything and never changes your network
settings.

### One command (install and update)

**On your own computer** (with the desktop app: tray icon, notifications, window):

```sh
curl -fsSL https://raw.githubusercontent.com/mnr73/gozargah/main/scripts/install.sh | sh -s -- --desktop
```

**On a server** (without the desktop app: daemon, `gzg` and the web UI only):

```sh
curl -fsSL https://raw.githubusercontent.com/mnr73/gozargah/main/scripts/install.sh | sh
```

It picks the package for your distribution (apt, dnf or pacman), checks the SHA-256 sums of the release, installs, and
restarts the service if it was running. **Run the same command again any time to update**: it installs only when a
newer release exists (`--check` just says whether one does; `--version 0.1.10` picks a version). Once the desktop
package is installed it is kept up to date too. It never starts the service and never turns capture on. If you prefer
not to pipe a script into `sh`, download it, read it, and run it.

### Personal computer

| Distribution | Install |
|---|---|
| Debian / Ubuntu / Mint | `sudo apt install ./gozargah_*_amd64.deb ./gozargah-desktop_*_amd64.deb` |
| Fedora / RHEL-like | `sudo dnf install ./gozargah-*.x86_64.rpm ./gozargah-desktop-*.x86_64.rpm` |
| Arch / Manjaro / EndeavourOS | `sudo pacman -U gozargah-*.pkg.tar.zst gozargah-desktop-*.pkg.tar.zst` |

If `apt` says `Unsupported file ./x.deb`, give the full path (`/home/you/Downloads/x.deb`) or use `sudo dpkg -i`.

Then, once:

```sh
sudo usermod -aG gozargah "$USER"        # allow your user to control it, then log out and in
sudo systemctl enable --now gozargahd    # start the service
```

Open **Gozargah** from the application menu, add your local proxy (for example `socks5://127.0.0.1:10808`), **add the
proxy program itself to the bypass list** (for example `sing-box` or `xray`), then switch capture on.

If anything ever goes wrong: `sudo /usr/lib/gozargah/panic-reset.sh` removes every rule Gozargah installed.

### Server (headless, web UI)

Install only the `gozargah` package. The safest way to use the web UI is to keep it on the loopback address and
reach it through an SSH tunnel:

```sh
sudo mkdir -p /etc/systemd/system/gozargahd.service.d
sudo tee /etc/systemd/system/gozargahd.service.d/override.conf >/dev/null <<'EOF'
[Service]
Environment=GOZARGAH_UI_DIR=/usr/share/gozargah/ui
Environment=GOZARGAH_API_LISTEN=127.0.0.1:7878
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now gozargahd
gzg auth set-password                    # asked without echo; only possible from the local socket
# on your own computer:  ssh -L 7878:127.0.0.1:7878 you@server   then open http://127.0.0.1:7878
```

To open it over the internet instead, use the built-in TLS listener (a self-signed certificate is generated) **and
enrol TOTP**; without TOTP nobody can sign in remotely:

```ini
Environment=GOZARGAH_UI_DIR=/usr/share/gozargah/ui
Environment=GOZARGAH_API_TLS=0.0.0.0:7879
Environment=GOZARGAH_API_TLS_NAMES=203.0.113.10,gz.example.org
```

`GOZARGAH_API_TLS_NAMES` are the IPs or names you will type in the browser (comma separated; replace the example).

```sh
gzg auth set-password
gzg auth totp-enroll          # add the secret / otpauth:// URI to your authenticator app, then:
gzg auth totp-confirm 123456
```

Plain HTTP is refused on anything but a loopback address. Open the TLS port to your own IP only.

**Before you switch capture on, on a server you cannot physically reach,** read the
[server guide](https://mnr73.github.io/gozargah/en/guide/server): keep console access, arm a timer that undoes the
rules, and decide about the kill switch and IPv6. In short:

```sh
(setsid sh -c 'sleep 120; /usr/lib/gozargah/panic-reset.sh' </dev/null >/dev/null 2>&1 &)   # safety net
gzg set kill-switch off        # a dead proxy then cannot also cut off the server's own updates and monitoring
gzg bypass /usr/bin/sing-box   # your proxy core: never captured (this REPLACES the whole list)
gzg enable
```

### Build from source

```sh
git clone https://github.com/mnr73/gozargah && cd gozargah
(cd ui && npm ci && npm run build)
cargo build --release -p gozargahd -p gozargah-cli
(cd desktop && cargo build --release --features tauri/custom-protocol)   # optional: the desktop shell
```

Packages: `packaging/build-deb.sh`, `packaging/build-rpm.sh`, `packaging/build-arch.sh` (the last two use Docker).
`scripts/run-all-tests.sh` runs every test inside private network namespaces and never touches the host network.

## Command line

```sh
gzg status                                   # capture state, verification, proxies
gzg enable / gzg disable                     # install / remove the capture rules
gzg proxy add v2 socks5 127.0.0.1:10808 --id p1
gzg rule add proxy:p1 name=firefox suffix=example.com
gzg rule add direct cidr=192.168.0.0/16
gzg rule import direct --file list.txt       # one pattern per line
gzg profile virtual Abroad --to proxy:p1     # a named destination
gzg profile point <id> proxy:p2              # move every rule that uses it
gzg dns status / gzg leak-test               # encrypted DNS and the leak tests
gzg why <connection-id>                      # explain a decision
```

## Safety

- Everything lives in one nftables table; `panic-reset.sh` removes it and is idempotent.
- With the kill switch on, a stopped daemon leaves the rules in place on purpose (the machine is cut off instead of
  leaking). Inbound connections, and replies to them, are never blocked, so you can always log in and fix it.
- A dead proxy blocks the traffic of the rules that use it. Nothing silently goes direct.
- The rules are tested in disposable network namespaces, including a server profile (inbound SSH, ping, IPv6, a
  daemon crash, a dead proxy).

**Known limits.** Capture is IPv4 only (IPv6 can be blocked or passed, not proxied). Traffic *inside* Docker
containers is not captured unless you turn on the experimental *Containers* switch (the `dockerd` process itself
always is, so `docker pull` works). Linux with systemd and nftables only. The Fedora and
Arch packages are built in containers and were not installed on a real Fedora / Arch system.

## For AI agents

`skills/gozargah/SKILL.md` teaches a coding agent (Claude Code, Codex, Cursor, Hermes, …) to drive Gozargah through `gzg`:
what is safe, what can cut the network (never `gzg enable` unprompted), how to read `--json`, how to add rules, import a
list, move rules between proxies and find out why a connection was routed. It is plain Markdown. Copy or link it into your
agent's skills folder. A test (`e2e-skill.sh`) runs every command and claim in it against the real CLI.

## Documentation

Full documentation in English and Persian: <https://mnr73.github.io/gozargah/> (sources in `site/`).

## License

[MIT](LICENSE)
