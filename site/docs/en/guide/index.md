# Introduction

Gozargah (گذرگاه, "passage") decides, for every connection your computer makes, whether it goes **through a proxy**,
**directly**, or is **blocked**, based on the program that made it and where it is going.

You keep your own proxy: v2rayN, sing-box, Hiddify, Xray, or any local SOCKS5 / HTTP proxy. Gozargah does not
implement VLESS, VMess, Trojan or Shadowsocks and does not manage subscriptions. It sits in front of that proxy.

## What you can do

- Send only some programs (a browser, a messenger, `git`, `docker`) through the proxy and leave the rest direct.
- Send some domains or ranges direct (your bank, local sites) even when the program goes through the proxy.
- Keep several proxies and move all the rules from one to another with one click.
- Add a long list of domains or IP ranges in one paste.
- See every connection live and turn it into a rule with one click.
- Keep DNS encrypted and know, with tests, that nothing leaks.

## How it works

1. nftables marks the outgoing packets of captured programs.
2. Policy routing brings them back to Gozargah's transparent listener (TPROXY).
3. Gozargah asks the kernel which program owns the connection, runs it through your rules, and relays the stream to
   the proxy, to the internet, or drops it.

Nothing is injected into the programs. Your proxy's own process is excluded (the **bypass list**) so it cannot loop
back into Gozargah.

## The principles

- **Fail-closed.** If the proxy a rule points to is down, that traffic is blocked. It is never sent direct behind
  your back.
- **Honest status.** A protection is shown as *on* only after Gozargah read it back from the real firewall.
- **Reversible.** Everything lives in one nftables table, `inet gozargah`. `panic-reset.sh` removes it. Installing
  changes nothing on the network.

## Pieces

| Piece | What it is |
|---|---|
| `gozargahd` | the daemon (root, systemd service) |
| `gzg` | the command line |
| web UI | served by the daemon; same interface as the desktop app |
| `gozargah-desktop` | tray icon, notifications and a window (personal computers) |
