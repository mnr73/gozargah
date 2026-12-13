# Settings reference

The configuration is one JSON file, `/var/lib/gozargah/config.json`. Prefer the UI or `gzg`; the file is written by
the daemon. These are the settings and their defaults.

## General

| Setting | Default | Meaning |
|---|---|---|
| `enabled` | `false` | capture is applied only while true; a fresh install starts off |
| `listen_port` | `7890` | the transparent listener (TCP and UDP) |
| `lan_bypass` | `true` | private and LAN ranges go direct without asking the rules |
| `capture_containers` | `false` | experimental: the traffic of Docker and Podman containers also goes through the rules (see "Containers" on the limits page) |
| `container_mode` | `tproxy` | how containers are caught: `tproxy` (TCP and UDP; does not work with `br_netfilter`) or `redirect` (TCP only) |
| `bypass_exes` | `[]` | programs that are never captured (globs of the executable path) |
| `conn_log_size` | `5000` | connections kept in memory |
| `health_interval_secs` | `30` | how often proxies are probed |
| `probe_target` | `ifconfig.me:80/ip` | used by the probe to learn the exit IP |

## Security

| Setting | Default | Meaning |
|---|---|---|
| `ipv6` | `block` | `block` or `pass` |
| `kill_switch` | `off` | `on` or `off` |

## DNS (`dns`)

| Setting | Default | Meaning |
|---|---|---|
| `enabled` | `true` | encrypt DNS while capture is on |
| `provider` | `cloudflare` | `cloudflare`, `google`, `quad9`, `adguard`, `custom` |
| `custom_url`, `custom_bootstrap` | – | a custom DoH server and the addresses to reach it |
| `route` | `auto` | `auto`, `direct`, or a proxy |
| `scope` | `all` | `all` or `proxied` |
| `fallback_plain` | `false` | allow clear-text fallback when DoH fails |
| `block_dot` | `true` | drop DNS-over-TLS (port 853) |
| `block_known_doh` | `false` | drop HTTPS to known public DoH servers |
| `ca_file` | – | extra trusted CA for the DoH server |
| `cache_size` | `4096` | answers kept |
| `port` | `7891` | the internal resolver |

## Service environment

Set these with a systemd drop-in (`/etc/systemd/system/gozargahd.service.d/override.conf`).

| Variable | Meaning |
|---|---|
| `GOZARGAH_UI_DIR` | serve the web UI from this folder (`/usr/share/gozargah/ui`) |
| `GOZARGAH_API_LISTEN` | plain HTTP on this address; **loopback only** |
| `GOZARGAH_API_TLS` | HTTPS on this address (for example `0.0.0.0:7879`) |
| `GOZARGAH_API_TLS_NAMES` | names and IPs for the generated certificate, comma separated |
| `GOZARGAH_API_CERT`, `GOZARGAH_API_KEY` | use your own certificate instead |
| `GOZARGAH_API_ORIGINS` | allowed browser origins (behind a reverse proxy) |
| `GOZARGAH_KEEP_RULES=1` | keep the rules when the daemon is stopped normally |
| `GOZARGAH_CONFIG`, `GOZARGAH_SOCKET`, `GOZARGAH_API_SOCKET` | file and socket locations |

## Stopping the service

A normal stop (`systemctl stop`) **removes** the rules, unless the kill switch is on (the rules are kept on purpose,
so the machine is cut off instead of leaking) or `GOZARGAH_KEEP_RULES=1`. A crash always keeps them. To remove them by
hand: `gzg disable` or `/usr/lib/gozargah/panic-reset.sh`.
