---
layout: home
hero:
  name: Gozargah
  text: Per-application proxy routing for Linux
  tagline: Send each program through the proxy you already run, and never leak.
  actions:
    - theme: brand
      text: Get started
      link: /en/guide/install
    - theme: alt
      text: Server guide
      link: /en/guide/server
features:
  - title: Rules by program, domain, IP and port
    details: Proxy, Direct or Block. First match wins. Drag to reorder, expire rules, import a whole list at once.
  - title: Virtual profiles
    details: With two proxies, one click moves everything that was set up on proxy A over to proxy B.
  - title: Containers (experimental)
    details: One switch sends Docker and Podman container traffic through the rules too. They show up as docker-container in the monitor.
  - title: Fail-closed
    details: A dead proxy blocks that traffic. Nothing silently goes direct.
  - title: Leak protection
    details: Encrypted DNS, kill switch, IPv6 control and built-in leak tests, shown as on only when read back from the firewall.
  - title: Desktop and server
    details: One interface in the desktop app and in the browser, for headless servers too.
  - title: Safe to try
    details: One nftables table, an emergency reset script, and an installer that changes nothing until you say so.
---
