---
name: gozargah
description: Control Gozargah (per-application proxy routing for Linux) with its `gzg` command line. Use when the user wants to route a program or domain through a proxy, go direct, block something, import a list of domains, switch proxies, check why a connection was routed a certain way, run leak tests, or turn capture on or off.
---

# Gozargah: using the `gzg` command line

Gozargah decides, for every connection on a Linux machine, whether it goes **through a proxy**, **directly**, or is
**blocked**, by program, domain, IP, port or protocol. The user keeps their own proxy (v2rayN, sing-box, Hiddify, Xray…);
Gozargah sits in front of it. `gzg` is the command line of its daemon `gozargahd`.

- Docs: https://mnr73.github.io/gozargah/  ·  Source: https://github.com/mnr73/gozargah
- This skill is plain Markdown and works for any coding agent.

## Read this first: what can hurt

`gzg enable` changes the firewall and routing of the **whole machine**. A wrong setup can cut the user's internet or
lock them out of a remote server. **Everything else here is safe** (listing, adding rules, `status`, `why`, `--dry-run`).

1. **Never run `gzg enable` unless the user asked for it in this conversation.** Adding rules does nothing until capture
   is on, so you can prepare rules freely.
2. **Before `gzg enable` the proxy program must be on the bypass list** (`sing-box`, `xray`…), or its own traffic loops.
3. **On a server you cannot physically reach**, do not enable capture without the user's go-ahead and a safety timer:
   `(setsid sh -c 'sleep 120; /usr/lib/gozargah/panic-reset.sh' </dev/null >/dev/null 2>&1 &)`, and consider
   `gzg set kill-switch off`. See https://mnr73.github.io/gozargah/en/guide/server
4. **Emergency undo:** `gzg disable`; if the daemon does not answer, `sudo /usr/lib/gozargah/panic-reset.sh`
   (removes every rule Gozargah installed; safe to run twice). Ask before running `sudo`.
5. A rule whose proxy is **down blocks** that traffic. It is never sent direct. This is by design: do not "fix" a
   blocked connection by adding a direct rule unless the user wants a leak.

## Before anything: is it reachable?

```sh
gzg status
```
- Fails with `cannot reach gozargahd at /run/gozargah/control.sock … is the daemon running?` → the daemon is not
  running (`sudo systemctl enable --now gozargahd`, ask first) or the user is not in the `gozargah` group
  (`sudo usermod -aG gozargah "$USER"`, then log out and in).
- The second line says `capture: disabled (OFF: …)` or `capture: enabled (VERIFIED: …)`. If it says *degraded*, read
  the reason. Capture is only trustworthy when it says **VERIFIED**.

## Output you can parse

- Add `--json` **before the subcommand** (`gzg --json rule list`) to get JSON for **listing and reading** commands:
  `status`, `config`, `conns`, `why`, `rule list`, `profile list`, `proxy list`, `dns status`, `auth info`.
- **Commands that change something print one plain line even with `--json`** (`added rule rmxabc123`,
  `removed rmxabc123`). To get the new id, take the last word of that line: `id=${out##* }`.
- Failures print `Error: <message>` to stderr and exit **1**. `gzg rule import` and `leak-test` can also exit 2 or print
  per-line problems. Always check the exit code, and tell the user the message.
- IDs are short strings (`rmx…` rules, `fmx…` profiles, `p1` or the id you passed with `--id` for proxies).

## Common jobs

### Add a proxy

```sh
gzg proxy add <name> <socks5|http|https> <host:port> [--id ID] [--user U --pass P] [--udp auto|on|off]
gzg proxy add v2rayN socks5 127.0.0.1:10808 --id p1
gzg proxy test p1          # latency, exit IP, UDP support
gzg proxy list
```
Put a password in the `GOZARGAH_PROXY_PASS` environment variable instead of `--pass` so it is not in the process list.
`proxy rm <id>` is refused while a rule or default action uses it ("remove those first").

### Never capture the proxy program (do this before `enable`)

```sh
gzg bypass /usr/bin/sing-box /usr/bin/xray
```
**This REPLACES the whole list**, and `gzg bypass` with no arguments **empties** it. To add one program, read the
current list from `gzg --json config` (`settings.bypass_exes`), then pass the old entries plus the new one.

### Make a rule

```sh
gzg rule add <action> [matcher…] [--priority N] [--note TEXT] [--minutes M] [--profile ID]
```
`<action>` is `direct`, `block`, `proxy:<id>` or `profile:<id>`. Matchers are `kind=value`, **all of them must match**:

| Matcher | Example | Matches |
|---|---|---|
| `app=` | `app=*/firefox*` | executable path (glob) |
| `name=` | `name=firefox` | executable file name |
| `cmdline=` | `cmdline=*--incognito*` | whole command line (glob) |
| `domain=` | `domain=example.com` | exactly that name |
| `suffix=` | `suffix=example.com` | `example.com` and `*.example.com` |
| `keyword=` | `keyword=cdn` | names containing it |
| `regex=` | `regex=^api[0-9]+\.` | the name |
| `ip=` / `cidr=` | `ip=1.2.3.4`, `cidr=10.0.0.0/8` | an address / a range |
| `port=` | `port=443`, `port=8000-8999` | a port or range |
| `proto=` | `proto=tcp` / `proto=udp` | transport |
| `unknown-process` | (no value) | program could not be identified |

```sh
gzg rule add proxy:p1 name=firefox suffix=example.com     # firefox AND that domain
gzg rule add direct cidr=192.168.0.0/16
gzg rule add block name=telegram
gzg rule add proxy:p1 suffix=openai.com --minutes 60 --note "work"   # expires after an hour
```
- Rules are checked in **priority order, lowest number first; the first match wins**; no match → the profile's default.
  A new rule gets the next free priority. `gzg rule move <id> <priority>` reorders.
- A domain matcher only works if a name is known for the connection (TLS server name, HTTP Host, or Gozargah's own DNS).
  A connection with no name can only match by `ip`, `cidr` or `port`.
- `gzg rule list` (table) or `gzg --json rule list`. `rule disable <id>` / `enable <id>` / `rm <id>`.
- An unknown matcher kind or a proxy id that does not exist is an error and nothing is added.

### Add many domains or IPs at once

One entry per line, `#` comments allowed:

```text
*.digikala.com      direct       # the domain and every sub-domain
cdn.example.com     proxy:p1     # exactly this name
192.168.10.1        direct
10.20.0.0/16        block
```
```sh
gzg rule import direct --file list.txt --dry-run     # ALWAYS check first; changes nothing
gzg rule import direct --file list.txt --group iran  # add; lines may omit the destination (the argument is the default)
printf '*.a.test\n*.b.test\n' | gzg rule import direct   # from stdin
```
It is **all-or-nothing**: one bad line means nothing is added and the error names the line
(`1 problem(s), nothing was added: line 2: destination must be …`). A list can hold well over a thousand lines.

### Move everything from one proxy to another (virtual profile)

A **virtual profile** is a named destination with one target. Rules point at it; change the target and all of them follow.

```sh
gzg profile virtual Abroad --to proxy:p1        # prints: … use it in rules as: profile:<id>
gzg rule add profile:<id> suffix=example.com
gzg profile point <id> proxy:p2                  # one command moves every rule that uses it (or direct / block)
gzg profile list                                 # shows "virtual -> proxy:p2 (N rule(s) use it)"
```
It cannot point at another profile, and `profile rm` is refused while a rule uses it.

### Profiles (separate sets of rules)

```sh
gzg profile add Work ; gzg profile use <id> ; gzg rule add direct name=x --profile <id> ; gzg profile rm <id>
```
`rule add` without `--profile` goes into the **active** profile. `profile use` switches which one is active.

### Take a profile to another machine (export / import)

```sh
gzg profile export <id> --file work.json          # no ids, no passwords: proxies and profiles are written by NAME
gzg profile import work.json --dry-run            # check and report, change nothing
gzg profile import work.json                      # a new profile (named "Work (2)" if "Work" exists)
gzg profile import work.json --map "v2rayN=<local proxy id>"   # choose the local proxy yourself ("=new" always adds it)
gzg profile import work.json --into <id>          # add the rules after an existing profile's rules
```
Proxy **passwords are never exported**. A proxy the importer does not have is created without one and the output says so:
tell the user to enter it on the Proxies page (until then rules that use it block, they never go direct). It is
all-or-nothing, like `rule import`.

### Turn capture on and off  (only when the user asked)

```sh
gzg enable          # installs the firewall rules; check the next line says VERIFIED
gzg status
gzg disable         # traffic flows normally again
```

### Find out why something was routed that way

```sh
gzg conns --limit 30                 # newest first: id, app, destination, route, bytes
gzg why <id>                         # the rule that matched, or "no rule matched: profile default action"
gzg --json conns --limit 200         # exe, dst_domain, dst_ip, dst_port, action, rule_id, error, bytes_up/down, pid
```
Typical answers: `rule_id` empty → the default action decided; `error` set (`connect to … timed out`, `blocked`) → it
did not go through; `exe` empty → the program could not be identified.

### Security switches and DNS

```sh
gzg set kill-switch on|off     # drops non-TCP/UDP outgoing traffic; with the daemon stopped the machine is cut off, not leaking
gzg set ipv6 block|pass        # block (default) rejects outgoing IPv6; pass leaves it alone and it is NOT proxied
gzg set lan-bypass on|off      # private ranges go direct (default on)
gzg dns status                 # encrypted DNS state; "NOT active (capture is off)" until capture is on
gzg dns provider cloudflare|google|quad9|adguard|custom --url URL
gzg dns route auto|direct|proxy:<id> ; gzg dns scope all|proxied ; gzg dns fallback on|off
gzg dns query example.com      # resolve through the full path
gzg leak-test                  # PASS / FAIL / unknown per test; "unknown" is not a pass
```
- **`kill-switch on` is refused while `ipv6` is `pass`** (`the kill switch requires ipv6 = block`). Set ipv6 first.
- `leak-test` prints `unknown` when it cannot judge (for example `ip` before any proxy test). Report it as unknown.

### Remote web UI (servers)

```sh
gzg auth info                  # is a password set, is TOTP on
gzg auth set-password          # read from the terminal without echo, or from stdin when piped
gzg auth totp-enroll           # prints a secret and an otpauth:// URI for an authenticator app
gzg auth totp-confirm <6-digit-code>
```
**Never ask the user to paste the secret, the password or a code into the chat**, and never put them in a command you
write down. Tell the user to run these themselves.

## Habits that keep the user safe

1. `gzg status` first. After any change that could matter, `gzg status` again.
2. Preview before committing: `rule import --dry-run`; `rule list` after adding; `gzg why` after a test connection.
3. Prefer narrow rules: an application **and** a domain, not "everything from this program" unless asked.
4. When a rule "does not work", look at `gzg conns` and `gzg why` before changing anything. Common causes: an earlier rule
   matched first (lower priority number), the program is on the bypass list, the connection has no domain name, or capture
   was turned on after the connection opened (only new connections are routed).
5. Report what you did in the user's terms (which programs/domains now go where), not as a command transcript.
6. If you changed something and it failed halfway, say so and show `gzg rule list` instead of assuming.

## Not supported

IPv6 is not proxied (block or pass only). Traffic inside Docker containers is not captured (the `dockerd` process is).
Only Linux with systemd and nftables. There is no command to read the bypass list; use `gzg --json config`.
VLESS/VMess/Trojan/Shadowsocks and subscriptions are out of scope: the user's own proxy handles those.
