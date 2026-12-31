#!/usr/bin/env bash
# Packages the binaries in $IN (default dist-in/) into $OUT (default dist/):
#   sepehr-<v>-linux-x86_64.tar.gz  (portable + install.sh/uninstall.sh)
#   sepehr_<v>_amd64.deb   sepehr-<v>-1.x86_64.rpm   Sepehr-<v>-x86_64.AppImage
#   SHA256SUMS.txt  THIRD_PARTY_NOTICES.md
set -euo pipefail
V="${1:?usage: package.sh <version>}"; V="${V#v}"
IN="${IN:-$PWD/dist-in}"; OUT="${OUT:-$PWD/dist}"; B="$PWD/build-pkg"
rm -rf "$B"; mkdir -p "$OUT" "$B"
for f in sepehr sepehr-desktop sepehr-helper aether psiphon-tunnel-core hev-socks5-tunnel; do [ -x "$IN/$f" ] || { echo "missing $IN/$f" >&2; exit 1; }; done

python3 scripts/gen-notices.py "$IN" > "$OUT/THIRD_PARTY_NOTICES.md"

# stage <root> <prefix>: the filesystem layout shared by deb/rpm/AppImage
stage() {
  local r="$1" p="$2"
  install -Dm755 "$IN/sepehr" "$r$p/bin/sepehr"
  install -Dm755 "$IN/sepehr-desktop" "$r$p/bin/sepehr-desktop"
  for b in sepehr-helper aether psiphon-tunnel-core hev-socks5-tunnel; do install -Dm755 "$IN/$b" "$r$p/libexec/sepehr/$b"; done
  install -Dm644 apps/desktop/src-tauri/icons/icon.png "$r/usr/share/icons/hicolor/512x512/apps/sepehr.png"
  install -Dm644 packaging/sepehr.desktop "$r/usr/share/applications/sepehr.desktop"
  install -Dm644 "$OUT/THIRD_PARTY_NOTICES.md" "$r/usr/share/doc/sepehr/THIRD_PARTY_NOTICES.md"
  install -Dm644 LICENSE "$r/usr/share/doc/sepehr/LICENSE"
  install -Dm644 README.md "$r/usr/share/doc/sepehr/README.md"
}
stage_system() {  # deb/rpm: Polkit + systemd too
  stage "$1" /usr
  install -Dm644 packaging/org.sepehr.helper.policy "$1/usr/share/polkit-1/actions/org.sepehr.helper.policy"
  install -Dm644 packaging/sepehr-helper.service "$1/usr/lib/systemd/system/sepehr-helper.service"
  install -Dm644 packaging/sepehr-helper.socket "$1/usr/lib/systemd/system/sepehr-helper.socket"
}

# ---- tar.gz (portable) -------------------------------------------------------
T="$B/sepehr-$V-linux-x86_64"
mkdir -p "$T/share"
install -Dm755 "$IN/sepehr" "$T/bin/sepehr"; install -Dm755 "$IN/sepehr-desktop" "$T/bin/sepehr-desktop"
for b in sepehr-helper aether psiphon-tunnel-core hev-socks5-tunnel; do install -Dm755 "$IN/$b" "$T/libexec/sepehr/$b"; done
cp packaging/org.sepehr.helper.policy packaging/sepehr-helper.service packaging/sepehr-helper.socket packaging/sepehr.desktop "$T/share/"
cp apps/desktop/src-tauri/icons/icon.png "$T/share/sepehr.png"
install -m755 packaging/install.sh packaging/uninstall.sh "$T/"
cp LICENSE README.md "$OUT/THIRD_PARTY_NOTICES.md" "$T/"
tar -C "$B" -czf "$OUT/sepehr-$V-linux-x86_64.tar.gz" "sepehr-$V-linux-x86_64"

# ---- .deb --------------------------------------------------------------------
D="$B/deb"; stage_system "$D"
install -d "$D/DEBIAN"
SIZE=$(du -sk "$D" | cut -f1)
cat > "$D/DEBIAN/control" <<CTL
Package: sepehr
Version: $V
Section: net
Priority: optional
Architecture: amd64
Maintainer: Sepehr <noreply@users.noreply.github.com>
Installed-Size: $SIZE
Depends: libwebkit2gtk-4.1-0, libgtk-3-0, libayatana-appindicator3-1 | libappindicator3-1, iproute2, nftables, libcap2-bin, policykit-1 | polkitd, ca-certificates
Recommends: systemd-resolved | network-manager, libglib2.0-bin, wireguard-tools, strongswan-swanctl, charon-systemd, libcharon-extauth-plugins, libcharon-extra-plugins, libstrongswan-standard-plugins
Homepage: https://github.com/w15800974-debug/sepehr
Description: Sepehr - Aether + Psiphon anti-censorship client
 Aether (anti-DPI) with an optional Psiphon second hop, a local HTTP+SOCKS5 bridge,
 system proxy mode (GNOME/KDE, no root) and a full-system TUN mode through a small
 Polkit/systemd helper. Includes the sepehr CLI and a Tauri GUI with tray.
CTL
install -m755 packaging/deb-postinst "$D/DEBIAN/postinst"; install -m755 packaging/deb-prerm "$D/DEBIAN/prerm"
dpkg-deb --root-owner-group -Zxz --build "$D" "$OUT/sepehr_${V}_amd64.deb"

# ---- .rpm --------------------------------------------------------------------
R="$B/rpmroot"; stage_system "$R"
cat > "$B/sepehr.spec" <<SPEC
%global debug_package %{nil}
%global __os_install_post %{nil}
%define _build_id_links none
Name: sepehr
Version: $V
Release: 1
Summary: Aether + Psiphon anti-censorship client
License: MIT AND GPL-3.0-only
URL: https://github.com/w15800974-debug/sepehr
AutoReqProv: no
Requires: webkit2gtk4.1, gtk3, libappindicator-gtk3, iproute, nftables, libcap, polkit, ca-certificates
# IKEv2 (swanctl, charon-systemd and the EAP plugins are all in Fedora's strongswan package)
Recommends: glib2, wireguard-tools, strongswan

%description
Aether (anti-DPI) with an optional Psiphon second hop, a local HTTP+SOCKS5 bridge,
system proxy mode (GNOME/KDE) and a full-system TUN mode through a Polkit/systemd helper.

%install
mkdir -p %{buildroot}
cp -a $R/. %{buildroot}/

%post
$(grep -v '^#!' packaging/deb-postinst | grep -v '^set -e')

%preun
if [ "\$1" = "0" ]; then
  [ -x /usr/libexec/sepehr/sepehr-helper ] && /usr/libexec/sepehr/sepehr-helper cleanup || :
  systemctl disable --now sepehr-helper.socket sepehr-helper.service >/dev/null 2>&1 || :
fi

%files
/usr/bin/sepehr
/usr/bin/sepehr-desktop
/usr/libexec/sepehr
/usr/lib/systemd/system/sepehr-helper.service
/usr/lib/systemd/system/sepehr-helper.socket
/usr/share/polkit-1/actions/org.sepehr.helper.policy
/usr/share/applications/sepehr.desktop
/usr/share/icons/hicolor/512x512/apps/sepehr.png
/usr/share/doc/sepehr
SPEC
rpmbuild -bb --define "_topdir $B/rpmbuild" --define "_rpmdir $B/rpms" --target x86_64 "$B/sepehr.spec"
cp "$B"/rpms/x86_64/*.rpm "$OUT/"

# ---- AppImage ------------------------------------------------------------------
A="$B/Sepehr.AppDir"; stage "$A" /usr
cp apps/desktop/src-tauri/icons/icon.png "$A/sepehr.png"; cp packaging/sepehr.desktop "$A/sepehr.desktop"
install -Dm755 packaging/install.sh "$A/usr/share/sepehr/install.sh"
cp packaging/org.sepehr.helper.policy packaging/sepehr-helper.service packaging/sepehr-helper.socket "$A/usr/share/sepehr/"
cat > "$A/AppRun" <<'RUN'
#!/bin/sh
HERE="$(dirname "$(readlink -f "$0")")"
export SEPEHR_LIBEXEC="$HERE/usr/libexec/sepehr"
export PATH="$HERE/usr/bin:$PATH"
exec "$HERE/usr/bin/sepehr-desktop" "$@"
RUN
chmod +x "$A/AppRun"
curl -fsSL -o "$B/appimagetool" https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-x86_64.AppImage
chmod +x "$B/appimagetool"
ARCH=x86_64 "$B/appimagetool" --appimage-extract-and-run --no-appstream "$A" "$OUT/Sepehr-$V-x86_64.AppImage"

# ---- checksums -----------------------------------------------------------------
( cd "$OUT" && sha256sum sepehr-"$V"-linux-x86_64.tar.gz sepehr_"${V}"_amd64.deb ./*.rpm Sepehr-"$V"-x86_64.AppImage THIRD_PARTY_NOTICES.md > SHA256SUMS.txt )
ls -la "$OUT"
