# Install

Download the packages from [Releases](https://github.com/mnr73/gozargah/releases). There are two:

- **`gozargah`**: daemon, `gzg`, web UI, systemd unit. Servers need only this.
- **`gozargah-desktop`**: tray icon, notifications and a window. Depends on `gozargah`.

Installing **never starts the service and never changes network settings**.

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
