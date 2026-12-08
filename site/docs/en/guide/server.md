# Running on a server

Gozargah runs on a headless server too: install only the `gozargah` package and use the web UI.

::: danger Read this before you switch capture on
On a server you cannot physically reach, a wrong firewall rule can lock you out. Gozargah is built to avoid that
(see below), but **keep a way in that does not depend on it**: your provider's web console or VNC.
:::

## 1. Install and start

```sh
sudo apt install ./gozargah_0.1.10_amd64.deb      # or dnf / pacman, see Install
```

## 2. The web UI

The service does not listen on the network by default. Choose **one** of these by creating a systemd drop-in:

```sh
sudo mkdir -p /etc/systemd/system/gozargahd.service.d
sudoedit /etc/systemd/system/gozargahd.service.d/override.conf
```

### A. SSH tunnel (safest)

```ini
[Service]
Environment=GOZARGAH_UI_DIR=/usr/share/gozargah/ui
Environment=GOZARGAH_API_LISTEN=127.0.0.1:7878
```

```sh
sudo systemctl daemon-reload && sudo systemctl enable --now gozargahd
gzg auth set-password
# on your computer:
ssh -L 7878:127.0.0.1:7878 you@server      # then open http://127.0.0.1:7878
```

### B. Open it over the internet (TLS + password + TOTP)

```ini
[Service]
Environment=GOZARGAH_UI_DIR=/usr/share/gozargah/ui
Environment=GOZARGAH_API_TLS=0.0.0.0:7879
Environment=GOZARGAH_API_TLS_NAMES=203.0.113.10,gz.example.org
```

`GOZARGAH_API_TLS_NAMES` lists the IP addresses and names you will type in the browser (comma separated; replace the
example values). A self-signed certificate is generated for them, so the browser warns once.

```sh
sudo systemctl daemon-reload && sudo systemctl enable --now gozargahd
gzg auth set-password
gzg auth totp-enroll         # prints a secret and an otpauth:// URI
gzg auth totp-confirm 123456 # a code from your authenticator app
```

- **Remote sign-in needs TOTP.** Until it is enrolled the daemon logs a warning and nobody can sign in remotely.
- Plain HTTP is refused on any address except loopback.
- Open the TLS port only to your own IP: `sudo ufw allow from <your-ip> to any port 7879`.
- Check the settings stuck: `systemctl show gozargahd -p Environment` and `ss -ltn | grep 7879`.
- If the drop-in keeps reverting, you edited it with `systemctl edit` under the *discard* line. Create the file
  directly as shown above.

To put it behind nginx or Caddy, proxy to `127.0.0.1:7878` and set `GOZARGAH_API_ORIGINS` to your site's origin.
(This setup was not tested.)

## 3. Before you enable capture

1. **Console access.** Make sure you can reach the server without SSH.
2. **A safety timer** that removes the rules if you lock yourself out:
   ```sh
   (setsid sh -c 'sleep 120; /usr/lib/gozargah/panic-reset.sh' </dev/null >/dev/null 2>&1 &)
   gzg enable
   ```
   When everything works, cancel the timer (`kill` its `sleep`).
3. **Bypass your proxy program**: `gzg bypass /usr/bin/sing-box`.
4. **Decide about the kill switch.** With it on, a dead proxy or a stopped daemon cuts the server's *outgoing*
   traffic (updates, monitoring, API calls) until it returns. Most servers want it **off**: `gzg set kill-switch off`.
5. **IPv6.** If the server is reached over IPv6, or has services on IPv6, see below.

## What was tested

The test suite (`e2e-server.sh`) runs in disposable network namespaces with a public-looking address and checks, with
capture on:

- inbound TCP, ping and a **long-lived session** keep working across enabling, a network change and disabling;
- the same for **IPv6**, with the IPv6 block on;
- a **killed daemon** (rules stay): inbound still works, outbound is cut by design, and after the restart everything is
  back and verified;
- a normal stop with the kill switch **on** keeps the rules (outbound cut, inbound fine); with it **off** it removes
  them;
- a **dead proxy**: inbound and ping fine, the rule's traffic fails and is *not* sent direct;
- negative controls: outgoing ping is still dropped by the kill switch, outgoing IPv6 is still rejected.

The suite found a real bug: the kill switch and the IPv6 block used to drop the *replies* to inbound pings and IPv6
logins. They now drop only packets that start a conversation.

## What was not tested

A real provider network (several interfaces, cloud-init routes), a real reboot, Docker containers' own traffic, and a
real Fedora or Arch server.

## IPv6 on servers

Capture handles IPv4 only. With **IPv6 = block**, outgoing IPv6 is rejected so it cannot bypass your rules; replies to
connections that came in over IPv6 are allowed. With **pass**, IPv6 is left alone and is not proxied.
If your proxy program connects to the destination over IPv6, that is the proxy's setting (for example `ipv4_only` in
sing-box), not Gozargah's.
