# Rules and profiles

## How a decision is made

For each new connection Gozargah goes through the rules of the **active profile**, in priority order (lowest number
first). The first rule whose matchers **all** match decides. If none matches, the profile's **default action** decides.

An action is **Proxy** (through a chosen proxy), **Direct**, or **Block**.

## Matchers

A rule can have several matchers; all of them must match (AND).

| Matcher | CLI | Matches |
|---|---|---|
| Application path | `app=*/firefox*` | the executable path (glob) |
| Application name | `name=firefox` | the executable file name |
| Command line | `cmdline=*--incognito*` | the whole command line (glob) |
| Domain | `domain=example.com` | exactly this name |
| Domain and sub-domains | `suffix=example.com` | `example.com` and `*.example.com` |
| Keyword | `keyword=cdn` | any name containing it |
| Regular expression | `regex=^api[0-9]+\.` | the name |
| IP address | `ip=1.2.3.4` | one address |
| Range | `cidr=10.0.0.0/8` | an address range |
| Port | `port=443` or `port=8000-8999` | a port or range |
| Protocol | `proto=tcp` / `proto=udp` | the transport |
| Unknown program | `unknown-process` | connections whose program could not be found |

The domain comes from the TLS server name (SNI) or the HTTP `Host`, or from the DNS answer Gozargah gave. A
connection without a known name can only be matched by IP, range or port.

## Rules

```sh
gzg rule add proxy:p1 name=firefox suffix=example.com   # firefox AND that domain, through proxy p1
gzg rule add direct cidr=192.168.0.0/16
gzg rule add block name=telegram
gzg rule add proxy:p1 suffix=openai.com --note "work" --minutes 60   # expires after an hour
gzg rule list
gzg rule move <id> 1                 # lower number = checked first
gzg rule disable <id> / enable <id> / rm <id>
```

In the web UI, **drag a row** to reorder: rows swap while you drag and the order is saved when you drop. Press
**Esc** to cancel.

## Add a list

Paste many domains, IPs or ranges at once (**Routing Rules → Add a list**, or `gzg rule import`). One entry per line:

```text
# comments and blank lines are ignored
*.digikala.com        direct      # the domain and all its sub-domains
cdn.example.com       proxy:p1    # exactly this name
192.168.10.1          direct      # one address
10.20.0.0/16          block       # a range
```

- When the whole paste has one destination, the lines can omit it and you pick it once (for example *Directly*).
- **Check** first: the list is validated with the same code that adds it. It is **all-or-nothing**: if any line is
  wrong, nothing is added and the message names the line (`line 7: …`).
- Give the list a **group** name to find and remove its rules together later.
- 1,500 lines import in under three seconds in the test suite.

```sh
gzg rule import direct --file iran.txt --dry-run     # only check
gzg rule import direct --file iran.txt --group iran  # add
```

## Proxies

SOCKS5 (with or without a user name and password; UDP through UDP ASSOCIATE when the proxy supports it) and HTTP or
HTTPS CONNECT. Gozargah checks every proxy every 30 seconds (latency, exit IP, UDP support). A proxy that fails twice
is *down*, and the rules that point at it **block**.

## Profiles

A profile is a set of rules plus a default action. Switch the active profile from the top bar. Keep, for example, a
*Work*, a *Home* and a *Strict* profile.

### Virtual profiles

A **virtual profile** has no rules of its own: it is a **named destination** with one target (a proxy, Direct or
Block). Rules (and other profiles) point at it by name. Change where it points and every rule that uses it follows.

With two proxies, say *Germany* and *Turkey*:

1. Create a virtual profile **Abroad** pointing at *Germany*.
2. Make rules (or import lists) whose destination is *To Abroad*.
3. Click **Turkey** on the Abroad card: all of those rules now use *Turkey*.

```sh
gzg profile virtual Abroad --to proxy:p1
gzg rule add profile:<abroad-id> suffix=example.com
gzg profile point <abroad-id> proxy:p2      # one command moves them all
```

A virtual profile cannot point at another profile (no loops), cannot be deleted while a rule uses it, and the
decision shown in Traffic Monitor still names **your** rule.
