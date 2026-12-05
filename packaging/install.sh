#!/usr/bin/env bash
# Sepehr portable installer: binaries + Polkit policy + systemd units.
#   sudo ./install.sh [--prefix /usr/local] [--user NAME]
# The helper socket is enabled and the user ($SUDO_USER, or --user NAME) is added to the
# 'sepehr' group, so TUN mode connects without a Polkit prompt.
set -euo pipefail
PREFIX=/usr/local; USER_NAME=""
while [ $# -gt 0 ]; do
  case "$1" in
    --prefix) PREFIX="$2"; shift 2;;
    --user) USER_NAME="$2"; shift 2;;
    -h|--help) sed -n 2,6p "$0"; exit 0;;
    *) echo "unknown option $1" >&2; exit 2;;
  esac
done
[ "$(id -u)" -eq 0 ] || { echo "run as root: sudo $0" >&2; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
LIBEXEC="$PREFIX/libexec/sepehr"
install -d "$PREFIX/bin" "$LIBEXEC"
install -m755 "$HERE/bin/sepehr" "$HERE/bin/sepehr-desktop" "$PREFIX/bin/"
for b in sepehr-helper aether psiphon-tunnel-core hev-socks5-tunnel; do
  install -m755 "$HERE/libexec/sepehr/$b" "$LIBEXEC/$b"
done
# Polkit action must name the real helper path
install -d /usr/share/polkit-1/actions
sed "s#/usr/libexec/sepehr/sepehr-helper#$LIBEXEC/sepehr-helper#" "$HERE/share/org.sepehr.helper.policy" > /usr/share/polkit-1/actions/org.sepehr.helper.policy
chmod 644 /usr/share/polkit-1/actions/org.sepehr.helper.policy
# IKEv2 uses a route-based XFRM interface; load the module now (the helper unit cannot)
modprobe -q xfrm_interface 2>/dev/null || true
# systemd units
if [ -d /run/systemd/system ]; then
  for u in sepehr-helper.service sepehr-helper.socket; do
    sed "s#/usr/libexec/sepehr/#$LIBEXEC/#g" "$HERE/share/$u" > "/etc/systemd/system/$u"
  done
  systemctl daemon-reload
fi
getent group sepehr >/dev/null || groupadd -r sepehr
# CAP_NET_ADMIN lets Aether put the fwmark on its sockets (TUN loop prevention)
if command -v setcap >/dev/null; then setcap cap_net_admin+ep "$LIBEXEC/aether" || echo "warning: setcap failed (TUN mode will ask the helper to grant it)"; else echo "warning: setcap not found; install libcap2-bin / libcap"; fi
install -Dm644 "$HERE/share/sepehr.desktop" /usr/share/applications/sepehr.desktop
install -Dm644 "$HERE/share/sepehr.png" /usr/share/icons/hicolor/512x512/apps/sepehr.png
# the helper socket is always enabled: without it TUN mode has nothing to talk to
if [ -d /run/systemd/system ]; then systemctl enable --now sepehr-helper.socket || echo "warning: could not enable sepehr-helper.socket"; fi
# --user NAME, else the user who ran sudo, joins the group 'sepehr'
[ -n "$USER_NAME" ] || USER_NAME="${SUDO_USER:-}"
if [ -n "$USER_NAME" ] && [ "$USER_NAME" != root ] && id "$USER_NAME" >/dev/null 2>&1; then
  usermod -aG sepehr "$USER_NAME" 2>/dev/null || gpasswd -a "$USER_NAME" sepehr >/dev/null
  echo "added $USER_NAME to group 'sepehr' - log out and in again so TUN mode works without a Polkit prompt"
else
  echo "TUN without a Polkit prompt: sudo usermod -aG sepehr \$USER   (then log in again)"
fi
echo "Sepehr installed under $PREFIX. Try:  sepehr connect --mode chain --region DE --tun"
