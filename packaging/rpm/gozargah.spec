# Gozargah for Fedora / RHEL-like systems. Built by packaging/build-rpm.sh from the SAME binaries as the deb packages
# (nothing is compiled here), so the two stay identical. Two packages: gozargah (daemon, CLI, web UI) and
# gozargah-desktop (tray + window).
%global debug_package %{nil}
%global __strip /bin/true
%global _build_id_links none

Name:           gozargah
Version:        %{gz_version}
Release:        1%{?dist}
Summary:        Per-application traffic routing through your local proxy
License:        MIT
URL:            https://github.com/mnr73/gozargah
BuildArch:      x86_64
Requires:       nftables
Requires:       iproute
Requires:       systemd
Requires:       polkit
Requires(pre):  shadow-utils
Recommends:     gozargah-desktop

%description
Gozargah routes each program through SOCKS5 or HTTP proxies you already run (v2rayN, sing-box), with rules by
program, domain, address and port, DNS over HTTPS and a kill switch. A dead proxy blocks the traffic; it is never
sent directly. Installing changes nothing on the network: the service is started by the user.

%package desktop
Summary:        Gozargah desktop app (tray, notifications, window)
Requires:       %{name} = %{version}-%{release}
Requires:       webkit2gtk4.1
Requires:       gtk3
Requires:       libayatana-appindicator-gtk3
Requires:       polkit

%description desktop
The window and system-tray icon for the gozargah service. Shows what is routed where and warns when a proxy goes
down or protection is degraded.

%prep

%build

%install
cp -a %{gz_stage}/gozargah/. %{buildroot}/
cp -a %{gz_stage}/gozargah-desktop/. %{buildroot}/

%pre
getent group gozargah >/dev/null || groupadd -r gozargah

%post
%systemd_post gozargahd.service
cat <<'MSG'
Gozargah is installed. Nothing was started and no network setting was changed.
  Allow your user to control it:   sudo usermod -aG gozargah "$USER"   (then log out and in)
  Start the service:               sudo systemctl enable --now gozargahd
  If anything ever goes wrong:     sudo /usr/lib/gozargah/panic-reset.sh
MSG

%preun
%systemd_preun gozargahd.service
# the firewall rules must never outlive the program
if [ "$1" -eq 0 ] && [ -x /usr/lib/gozargah/panic-reset.sh ]; then /usr/lib/gozargah/panic-reset.sh || true; fi

%postun
%systemd_postun gozargahd.service

%changelog
* Tue Dec 08 2026 mnrtech <mnrmilad@gmail.com> - %{version}-1
- Packaged from the release binaries (see the project release notes)

%files
%license /usr/share/licenses/gozargah/LICENSE
%doc /usr/share/doc/gozargah/README.md
/usr/share/doc/gozargah/copyright
/usr/bin/gozargahd
/usr/bin/gzg
/usr/lib/gozargah
/usr/share/gozargah
/usr/lib/systemd/system/gozargahd.service
/usr/share/polkit-1/actions/ir.shivadev.gozargah.policy

%files desktop
/usr/bin/gozargah-desktop
/usr/share/applications/gozargah-desktop.desktop
/usr/share/icons/hicolor/*/apps/gozargah.*
