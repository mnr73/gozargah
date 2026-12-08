# Install

Download the packages from [Releases](https://github.com/mnr73/gozargah/releases). There are two:

- **`gozargah`**: daemon, `gzg`, web UI, systemd unit. Servers need only this.
- **`gozargah-desktop`**: tray icon, notifications and a window. Depends on `gozargah`.

Installing **never starts the service and never changes network settings**.

## One command (install and update)

```sh
curl -fsSL https://raw.githubusercontent.com/mnr73/gozargah/main/scripts/install.sh | sh                  # server / CLI
curl -fsSL https://raw.githubusercontent.com/mnr73/gozargah/main/scripts/install.sh | sh -s -- --desktop  # + tray and window
```

It finds the latest release, picks the package for your distribution (**apt**, **dnf** or **pacman**), verifies the
SHA-256 sums published with the release, installs, and restarts the service if it was running.

**Run the same command again to update.** It installs only when a newer release exists, and never goes backwards on its
own.

| Option | Does |
|---|---|
| `--desktop` | also install `gozargah-desktop` (tray icon and window). Once it is installed it is updated together with the daemon, with or without the flag |
| `--check` | only say whether an update is available; change nothing |
| `--version 0.1.10` | install that version (this one may go back) |

It never starts the service, never turns capture on and never changes a network setting. If the checksums do not match,
nothing is installed. If you do not want to pipe a script into `sh`, download `scripts/install.sh`, read it and run it.

::: tip Tested
The script was run against a local copy of a release in clean Fedora 42, Arch and Ubuntu 24.04 containers: fresh install,
`--desktop`, "already up to date", an update to a newer release (both packages), no downgrade, `--version` going back, and
a corrupted file installing nothing. It was not run against github.com itself yet.
:::

## Debian, Ubuntu, Mint

```sh
sudo apt install ./gozargah_0.1.10_amd64.deb ./gozargah-desktop_0.1.10_amd64.deb
```

::: tip `Unsupported file ./x.deb given on commandline`
`apt` could not read the file from that path. Give the full path (`/home/you/Downloads/x.deb`), or use
`sudo dpkg -i /full/path/x.deb`.
:::

## Fedora and RHEL-like

```sh
sudo dnf install ./gozargah-0.1.10-1.*.x86_64.rpm ./gozargah-desktop-0.1.10-1.*.x86_64.rpm
```

## Arch, Manjaro, EndeavourOS

```sh
sudo pacman -U gozargah-0.1.10-1-x86_64.pkg.tar.zst gozargah-desktop-0.1.10-1-x86_64.pkg.tar.zst
```

There is also a `PKGBUILD` in `packaging/arch/` that builds from source (`makepkg -si`).

::: warning Fedora and Arch packages
They are built inside Fedora and Arch containers and their metadata was checked there, but they were **not installed
on a real Fedora or Arch system** yet. If something is off, please open an issue.
:::

## After installing

```sh
sudo usermod -aG gozargah "$USER"       # lets your user control the daemon (log out and in afterwards)
sudo systemctl enable --now gozargahd   # starts the service; capture is still OFF
```

## Remove

Use your package manager (`apt remove gozargah`, `dnf remove gozargah`, `pacman -R gozargah`). The removal scripts stop
the service and run `panic-reset.sh`, so no firewall rule is left behind.

## Build from source

```sh
git clone https://github.com/mnr73/gozargah && cd gozargah
(cd ui && npm ci && npm run build)
cargo build --release -p gozargahd -p gozargah-cli
(cd desktop && cargo build --release --features tauri/custom-protocol)
```

Packages: `packaging/build-deb.sh`, `packaging/build-rpm.sh` and `packaging/build-arch.sh`. The last two need Docker.
