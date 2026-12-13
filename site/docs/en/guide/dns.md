# DNS and leak protection

## How DNS is handled

Before a program connects to a site it asks a DNS server for the site's address. Gozargah catches those questions while
capture is on and you choose **who answers** (DNS page, or `gzg dns mode`):

| Mode | What happens | Your records and servers |
|---|---|---|
| **Gozargah answers, encrypted (DoH)** (default, recommended) | every lookup is sent encrypted to the provider you chose | apply |
| **Gozargah answers, plain text** | Gozargah still answers itself, from your records, server rules and servers, but nothing is encrypted and your network can read the lookups. It asks you to confirm | apply |
| **Off** | programs ask their own DNS servers, as if Gozargah were not there | do **not** apply (kept, and back when you choose another mode) |

The page also shows what is really happening, read back from the firewall: a mode that is chosen but not in effect (for
example while capture is off) says so, never "active".

## Encrypted DNS

While capture is on, Gozargah answers the machine's DNS queries itself and sends them over **DNS-over-HTTPS**.

- **Providers:** Cloudflare (default), Google, Quad9, AdGuard, or a custom URL. A custom server on a private CA can
  use `gzg dns ca <file.pem>`.
- **Route:** where the DoH requests travel: *auto*, *direct*, or through a chosen proxy.
- **Scope:** *all* lookups, or only the names that a proxy rule may apply to. The second keeps DNS for direct traffic
  untouched.
- **If encrypted DNS fails** there are two optional steps, tried in this order, each its own switch, both **off** by default:
  1. **Your servers** (`gzg dns fallback on`): the plain servers you listed (see *DNS Servers*). With none listed, the
     resolver the program itself asked.
  2. **The system's DNS** (`gzg dns fallback-system on`): the last resort, whatever `/etc/resolv.conf` says.

  With both off a failed lookup simply fails; nothing is ever sent in plain text. Every plain-text answer is counted,
  labelled *not encrypted* in the log, and lowers the encrypted share on the DNS page. The system step is used only
  after your servers did not answer; it is never used just because it is switched on.
- A DNS answer cache keeps repeated lookups fast and is dropped when the network changes.

```sh
gzg dns status
gzg dns provider cloudflare          # or google | quad9 | adguard | custom --url https://...
gzg dns route auto                   # or direct | proxy:<id>
gzg dns scope proxied                # or all
gzg dns query example.com            # resolve through the full path, like an application
```

## Switches on the Security page

| Switch | Does | Default |
|---|---|---|
| Kill switch | drops outgoing traffic that is not TCP or UDP (ICMP and the like), so nothing bypasses the proxy path; with the daemon stopped the rules stay, so the machine is cut off instead of leaking | off |
| IPv6 | **block** rejects outgoing IPv6; **pass** leaves it alone (it is then *not* captured and ignores the rules) | block |
| Block DNS-over-TLS | drops port 853 | on |
| Block known DoH resolvers | drops HTTPS to well-known public DoH servers, so an application cannot bypass your DNS | off |
| LAN bypass (Settings) | private ranges go direct without asking the rules | on |

Replies to **inbound** connections (a ping, an SSH login) are never blocked by the kill switch or the IPv6 block.

## Leak tests

**Security → Run tests** (or `gzg leak-test`) checks, end to end: **DNS** (a query to an external resolver must be
caught and answered by the internal one), **IP** (the exit address), **IPv6**, **UDP**, and the **kill switch**. They run
at start and every ten minutes. A test that cannot run says *unknown*, not *pass*.

## "Verified from the firewall"

Each protection is listed as active only if its rule is found in the running nftables ruleset. If someone edits the
table, the status turns *degraded* and Gozargah re-applies the rules.
