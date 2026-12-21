#!/usr/bin/env bash
# Sepehr portable installer: binaries + Polkit policy + systemd units.
#   sudo ./install.sh [--prefix /usr/local] [--user NAME]
# The helper socket is enabled and the user ($SUDO_USER, or --user NAME) is added to the
# 'sepehr' group, so TUN mode connects without a Polkit prompt.
set -euo pipefail
PREFIX=/usr/local; USER_NAME=""
while [ $# -gt 0 ]; do
  case "$1" in
    --prefix)
      [ $# -ge 2 ] || { echo "--prefix requires an argument" >&2; exit 2; }
      PREFIX="$2"; shift 2;;
    --user)
      [ $# -ge 2 ] || { echo "--user requires an argument" >&2; exit 2; }
      USER_NAME="$2"; shift 2;;
    -h|--help) sed -n 2,6p "$0"; exit 0;;
    *) echo "unknown option $1" >&2; exit 2;;
  esac
done
[ "$(id -u)" -eq 0 ] || { echo "run as root: sudo $0" >&2; exit 1; }
case "$PREFIX" in
  /*) ;;
  *) echo "error: --prefix must be an absolute path" >&2; exit 2;;
esac
PREFIX="${PREFIX%/}"
[ -n "$PREFIX" ] || { echo "error: --prefix must not be '/'" >&2; exit 2; }
case "$PREFIX" in
  *..*|*$'\n'*|*$'\r'*) echo "error: invalid --prefix '$PREFIX'" >&2; exit 2;;
esac
check_dir="$PREFIX"
while [ ! -e "$check_dir" ] && [ "$check_dir" != "/" ]; do
  check_dir="$(dirname "$check_dir")"
done
if [ -L "$check_dir" ]; then
  echo "error: prefix directory '$check_dir' must not be a symlink" >&2; exit 2
fi
owner_mode="$(stat -c '%u %a' "$check_dir")"
owner="${owner_mode%% *}"; mode="${owner_mode#* }"
if [ "$owner" -ne 0 ] || [ $(( 0$mode & 022 )) -ne 0 ]; then
  echo "error: prefix directory '$check_dir' must be root-owned and not group/world-writable (uid=$owner mode=$mode)" >&2; exit 2
fi
for req in install getent sed chmod; do
  command -v "$req" >/dev/null 2>&1 || { echo "error: required command '$req' not found" >&2; exit 1; }
done
for opt in ip nft; do
  command -v "$opt" >/dev/null 2>&1 || echo "warning: '$opt' not found; install iproute2 and nftables for TUN mode" >&2
done
sed_escape() { printf '%s' "$1" | sed 's/[\\&#]/\\&/g'; }
HERE="$(cd "$(dirname "$0")" && pwd)"
LIBEXEC="$PREFIX/libexec/sepehr"
LIBEXEC_ESC="$(sed_escape "$LIBEXEC")"
PREFIX_ESC="$(sed_escape "$PREFIX")"
install -d "$PREFIX/bin" "$LIBEXEC"
install -m755 "$HERE/bin/sepehr" "$HERE/bin/sepehr-desktop" "$PREFIX/bin/"
for b in sepehr-helper aether psiphon-tunnel-core hev-socks5-tunnel; do
  install -m755 "$HERE/libexec/sepehr/$b" "$LIBEXEC/$b"
done
# Polkit action must name the real helper path
install -d /usr/share/polkit-1/actions
sed "s#/usr/libexec/sepehr/sepehr-helper#$LIBEXEC_ESC/sepehr-helper#" "$HERE/share/org.sepehr.helper.policy" > /usr/share/polkit-1/actions/org.sepehr.helper.policy
chmod 644 /usr/share/polkit-1/actions/org.sepehr.helper.policy
# IKEv2 (XFRM) and WireGuard: persist modules across reboots and load now (the helper unit cannot)
if [ -d /etc/modules-load.d ]; then
  printf '%s\n' xfrm_interface wireguard > /etc/modules-load.d/sepehr.conf
  chmod 0644 /etc/modules-load.d/sepehr.conf
fi
modprobe -q xfrm_interface 2>/dev/null || true
modprobe -q wireguard 2>/dev/null || true
getent group sepehr >/dev/null || groupadd -r sepehr || true
# systemd units
if [ -d /run/systemd/system ]; then
  for u in sepehr-helper.service sepehr-helper.socket; do
    sed "s#/usr/libexec/sepehr/#$LIBEXEC_ESC/#g" "$HERE/share/$u" > "/etc/systemd/system/$u"
    chmod 644 "/etc/systemd/system/$u"
  done
  systemctl daemon-reload || true
  systemctl enable sepehr-helper.socket || true
  if systemctl is-active --quiet sepehr-helper.service; then
    echo "Sepehr: sepehr-helper.service is currently active; leaving it running so active tunnels are not dropped."
    echo "Sepehr: restart it after disconnecting with:  sudo systemctl restart sepehr-helper.socket sepehr-helper.service"
  else
    systemctl restart sepehr-helper.socket || true
  fi
fi
# CAP_NET_ADMIN lets Aether put the fwmark on its sockets (TUN loop prevention)
if command -v setcap >/dev/null; then setcap cap_net_admin+ep "$LIBEXEC/aether" || echo "warning: setcap failed (TUN mode will ask the helper to grant it)"; else echo "warning: setcap not found; install libcap2-bin / libcap"; fi
if [ "$PREFIX" != "/usr" ]; then
  sed "s#^Exec=sepehr-desktop#Exec=$PREFIX_ESC/bin/sepehr-desktop#" "$HERE/share/sepehr.desktop" > /usr/share/applications/sepehr.desktop
  chmod 644 /usr/share/applications/sepehr.desktop
else
  install -Dm644 "$HERE/share/sepehr.desktop" /usr/share/applications/sepehr.desktop
fi
install -Dm644 "$HERE/share/sepehr.png" /usr/share/icons/hicolor/512x512/apps/sepehr.png
# --user NAME, else the user who ran sudo / pkexec, joins the group 'sepehr'
[ -n "$USER_NAME" ] || USER_NAME="${SUDO_USER:-}"
if [ -z "$USER_NAME" ] && [ -n "${PKEXEC_UID:-}" ]; then
  USER_NAME="$(getent passwd "$PKEXEC_UID" | cut -d: -f1 || true)"
fi
if [ -n "$USER_NAME" ] && [ "$USER_NAME" != root ] && id "$USER_NAME" >/dev/null 2>&1; then
  usermod -aG sepehr "$USER_NAME" 2>/dev/null || gpasswd -a "$USER_NAME" sepehr >/dev/null
  echo "added $USER_NAME to group 'sepehr' - log out and in again so TUN mode works without a Polkit prompt"
else
  echo "TUN without a Polkit prompt: sudo usermod -aG sepehr \$USER   (then log in again)"
fi
echo "Sepehr installed under $PREFIX. Try:  sepehr connect --mode chain --region DE --tun"
