# Quick start

This takes about five minutes on a personal computer. You need a local proxy that already works, for example
`socks5://127.0.0.1:10808` from v2rayN.

## 1. Add your proxy

**Proxies → Add proxy**: a name, the type (SOCKS5 or HTTP), the address `127.0.0.1` and the port. Press **Test**: you
should see latency and the exit IP.

Command line: `gzg proxy add v2rayN socks5 127.0.0.1:10808`

## 2. Put the proxy program on the bypass list

**Settings → Programs that are never captured**: add the program that runs your proxy (`sing-box`, `xray`). **This
step is important.** Without it, the proxy's own traffic would be captured and sent back into itself.

Command line: `gzg bypass /path/to/sing-box` (this replaces the whole list; give every program in one command).

## 3. Make a first rule

The easiest way: open **Traffic Monitor**, click any row, choose what the rule should match (the application, the
domain, or both), then press **Proxy**, **Direct** or **Block**.

Or in **Routing Rules → Add rule**. Command line: `gzg rule add proxy:<id> name=firefox`.

## 4. Switch capture on

Press the capture switch at the top, or `gzg enable`. The status line says *Capture on · verified from the firewall*.
If it says *degraded*, read the reason and see [Troubleshooting](/en/guide/troubleshooting).

## 5. Check it works

The Traffic Monitor shows each connection with the rule that decided it. **Security** runs the leak tests.

Turn capture off any time with the switch or `gzg disable`: traffic flows normally again.

::: tip If something goes wrong
`sudo /usr/lib/gozargah/panic-reset.sh` removes every rule Gozargah installed.
:::
