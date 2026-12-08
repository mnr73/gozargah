# DNS and leak protection

## Encrypted DNS

While capture is on, Gozargah answers the machine's DNS queries itself and sends them over **DNS-over-HTTPS**.

- **Providers:** Cloudflare (default), Google, Quad9, AdGuard, or a custom URL. A custom server on a private CA can
  use `gzg dns ca <file.pem>`.
- **Route:** where the DoH requests travel: *auto*, *direct*, or through a chosen proxy.
- **Scope:** *all* lookups, or only the names that a proxy rule may apply to. The second keeps DNS for direct traffic
  untouched.
- **Fallback to clear text** is **off** by default. If you turn it on, every use is counted and the status says
  answers may be unencrypted.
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
