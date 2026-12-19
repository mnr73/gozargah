# Containers (Docker, Podman, Waydroid, LXC)

::: warning Experimental
Off by default. It was tested in a lab with a Docker-like network, not against every Docker version on every distribution. If something goes wrong: `gzg set containers off` or `sudo /usr/lib/gozargah/panic-reset.sh`.
:::

## What it solves

Gozargah normally only sees traffic that the **machine itself** sends. Programs inside a container (an `npm install` or `pip install` while building an image, or a service calling an external API) come from their own network and, without this option, do not go through the rules.

::: tip `docker pull` and `docker push` do not need it
The Docker daemon does those on the host, not a container, so they already go through the rules.
:::

## Turning it on

Three ways, all changing the same setting:

- **Dashboard:** the **Containers** switch (next to **Capture**).
- **Settings:** Capture section, "Capture containers".
- **Command line:** `gzg set containers on`

Containers depends on Capture: with Capture off your choice is saved and starts when Capture starts. The switch is **green** only when Gozargah has read the container rule back from the firewall; if the setting is on but the rule is not in the firewall it stays amber or red.

## What is captured

| Traffic | What happens |
|---|---|
| Container TCP to the internet | goes through the rules |
| Container UDP to the internet | goes through the rules, **in TPROXY mode only**; not captured in "TCP only" mode |
| Container to container | untouched |
| Container to this machine, and to the local network | untouched |
| Published ports (`docker -p`) and their replies | untouched |
| Container IPv6 | not covered |

Container networks are recognised by interface name: Docker (`docker0`, `br-*`), Podman (`podman*`, `cni-podman*`), Waydroid (`waydroid*`) and LXC / LXD / Incus (`lxcbr*`, `lxdbr*`, `incusbr*`). A network you create later (for example with Compose) is covered without extra work. Virtual machines (libvirt's `virbr*`) are **not** covered: they are not containers. Traffic of Waydroid shows up in the Traffic Monitor as `docker-container` (the name stands for "a container of any kind"). Gozargah never changes Docker's own tables; everything lives in its own `inet gozargah` table.

## Two modes: TPROXY and "TCP only"

Gozargah can catch containers in two ways. Choose in **Settings > How containers are captured** or with `gzg set container-mode tproxy|redirect`.

| | **TPROXY** (default) | **redirect** ("TCP only") |
|---|---|---|
| Container TCP | captured | captured |
| Container UDP (DNS sent straight to an outside resolver, NTP, QUIC) | captured | **not captured**, goes out the normal way |
| With `br_netfilter` and `net.bridge.bridge-nf-call-iptables = 1` | **does not work** | works |

**Why two modes?** On a machine with Docker, `net.bridge.bridge-nf-call-iptables` is usually `1` (the `br_netfilter` module, which Docker loads). With it, a container's packet passes through iptables before it reaches Gozargah and the kernel drops the TPROXY connection. The effect was that containers **could not reach any external service** (seen on a real server and reproduced in a VM with the same settings).

**Gozargah detects this itself.** In TPROXY mode with that kernel setting on:

- the container rule is **not installed** (installing it would only cut containers off while claiming "captured"),
- the dashboard, `gzg status` and Settings show a red message: why, and that you should choose **redirect** mode. The "Switch to TCP only" button is right there,
- the machine's own traffic is still captured and the overall state stays **VERIFIED**,
- Gozargah never changes the mode silently. The choice is yours.

If `br_netfilter` is loaded after Gozargah started (for example when Docker starts), the same check runs again within seconds.

::: warning "TCP only" does not capture UDP
`docker pull`, `apt`, `composer`, `npm`, `git`, APIs and email are all TCP and are fully captured. What is lost: **DNS that a container sends straight to an outside resolver** (Docker's usual DNS to `127.0.0.11` is not affected), **NTP**, and **QUIC / HTTP/3**. They do not go through the rules and do not appear in the monitor; a rule like "containers only through the proxy" has no effect on them. In redirect mode a container can still only be told apart by **destination**.
:::

## Containers in the Traffic Monitor

A container's connection is shown with the application name **`docker-container`**, not "unknown". That is why an `unknown-process` rule no longer catches container traffic. (Such a rule used to catch anything whose program could not be found.)

Gozargah cannot see the program inside the container, so to separate "only npm" from the rest you have to use the **destination**.

## Rules for containers

```sh
# all containers through the proxy
gzg rule add proxy:<id> name=docker-container

# only npm in containers
gzg rule add proxy:<id> name=docker-container suffix=npmjs.org

# containers never reach this service
gzg rule add block name=docker-container domain=telemetry.example.com
```

With no rule for `docker-container`, a container connection is decided by the profile's **default action** like any other.

::: warning One container cannot yet be told from another
They are all `docker-container`. Only domain, IP and port tell them apart.
:::

## If Gozargah stops

Container traffic is **cut off**, not sent out directly (the same "fail closed" rule). This is tested in the lab by killing the daemon (`kill -9`). In redirect mode the same holds for TCP (the container gets a reset, not a direct connection). Container to container, container to the machine and published ports keep working in that state.

## Limits

- **A container's DNS is not encrypted.** It follows the rules like other traffic but does not go through DoH.
- **Container IPv6** is not covered.
- **"Is a container"** is decided from the source of the packet: a connection that has no socket on this machine and whose source address belongs to none of its interfaces. A virtual machine's network, or any device that crosses a bridge of this machine, looks the same.
- Not tested against a real Docker on every distribution. If you hit a problem, open an issue.
