# Command line

`gzg` talks to the daemon over `/run/gozargah/control.sock`. Your user must be in the `gozargah` group. Add `--json`
to any command for machine-readable output.

| Command | Does |
|---|---|
| `gzg status` | capture state, verification, security switches, leak tests, proxies |
| `gzg enable` / `gzg disable` | install / remove the capture rules |
| `gzg proxy add <name> <socks5\|http\|https> <host:port> [--id ID] [--user U --pass P] [--udp auto\|on\|off]` | add a proxy |
| `gzg proxy list` / `rm <id>` / `test <id>` | list, remove, probe now |
| `gzg rule add <action> [matchers…] [--priority N] [--note T] [--minutes M] [--profile P]` | add a rule |
| `gzg rule list` / `rm <id>` / `move <id> <priority>` / `enable <id>` / `disable <id>` | manage rules |
| `gzg rule import [action] [--file F] [--group G] [--dry-run] [--profile P]` | add a list |
| `gzg profile list` / `add` / `use` / `rm` | profiles |
| `gzg profile virtual <name> --to <target>` | create a virtual profile |
| `gzg profile point <id> <target>` | repoint a virtual profile |
| `gzg profile export <id> [--file F]` | Write a profile and its rules to a file (no ids, no passwords) |
| `gzg profile import <file> [--map name=id] [--into ID] [--dry-run]` | Read such a file |
| `gzg bypass [paths…]` | programs that are never captured (replaces the list) |
| `gzg conns [--limit N]` | recent connections |
| `gzg why <id>` | why a connection got its decision |
| `gzg dns status \| log \| query \| provider \| route \| fallback \| fallback-system \| scope \| block-dot \| block-known-doh \| mode \| intercept \| upstream \| record \| server-rule \| import \| export \| ca` | DNS |
| `gzg set ipv6 block\|pass` / `kill-switch on\|off` / `lan-bypass on\|off` / `containers on\|off` / `container-mode tproxy\|redirect` | security switches |
| `gzg leak-test` | run the leak tests |
| `gzg auth info \| set-password \| totp-enroll \| totp-confirm \| totp-disable` | web / API sign-in |
| `gzg config` | the whole config as JSON |

A **target** is `direct`, `block`, `proxy:<id>` or `profile:<id>`.

## HTTP API

The same operations are available over HTTP under `/api/v1/…`. The OpenAPI description is `api/openapi.yaml` in the
repository and the daemon serves it too.
