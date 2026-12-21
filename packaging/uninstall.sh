#!/usr/bin/env bash
# Remove what install.sh installed.   sudo ./uninstall.sh [--prefix /usr/local] [--purge]
set -euo pipefail
PREFIX=/usr/local; PURGE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --prefix)
      [ $# -ge 2 ] || { echo "--prefix requires an argument" >&2; exit 2; }
      PREFIX="$2"; shift 2;;
    --purge) PURGE=1; shift;;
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
LIBEXEC="$PREFIX/libexec/sepehr"
if [ -d /run/systemd/system ]; then
  systemctl disable --now sepehr-helper.socket sepehr-helper.service 2>/dev/null || true
  rm -f /etc/systemd/system/sepehr-helper.service /etc/systemd/system/sepehr-helper.socket
  systemctl daemon-reload || true
fi
[ -x "$LIBEXEC/sepehr-helper" ] && "$LIBEXEC/sepehr-helper" cleanup || true
rm -f /usr/share/polkit-1/actions/org.sepehr.helper.policy /usr/share/applications/sepehr.desktop /usr/share/icons/hicolor/512x512/apps/sepehr.png
rm -f "$PREFIX/bin/sepehr" "$PREFIX/bin/sepehr-desktop"
rm -rf "$LIBEXEC"
if [ "$PURGE" -eq 1 ]; then
  rm -rf /var/lib/sepehr /run/sepehr
  rm -f /etc/modules-load.d/sepehr.conf
  getent group sepehr >/dev/null && groupdel sepehr || true
  echo "per-user data stays in ~/.local/share/sepehr (delete it by hand to forget your WARP identity)"
fi
echo "Sepehr removed."
