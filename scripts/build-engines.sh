#!/usr/bin/env bash
# Builds the three third-party engines from source into $OUT (default dist-in/):
#   aether (Rust, CluvexStudio/Aether v2.4.0 + vendored quiche), psiphon-tunnel-core (Go, ConsoleClient,
#   shirokhorshid branch, static), hev-socks5-tunnel (C, TUN -> SOCKS5 relay).
set -euo pipefail
OUT="${OUT:-$PWD/dist-in}"; mkdir -p "$OUT"
AETHER_TAG="${AETHER_TAG:-v2.4.0}"
PSIPHON_COMMIT="${PSIPHON_COMMIT:-83aa73b9b982e7421e00117f5b0c5aceb5dda452}"
HEV_TAG="${HEV_TAG:-2.20.0}"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT

echo "::group::aether $AETHER_TAG"
git clone --quiet --depth 1 --branch "$AETHER_TAG" https://github.com/CluvexStudio/Aether.git "$WORK/aether-repo"
git -C "$WORK/aether-repo" rev-parse HEAD > "$OUT/aether.commit"
( cd "$WORK/aether-repo/aether" && cargo build --release --locked )
install -m755 "$WORK/aether-repo/aether/target/release/aether" "$OUT/aether"
cp "$WORK/aether-repo/LICENSE" "$OUT/aether.LICENSE"
echo "::endgroup::"

echo "::group::psiphon-tunnel-core"
git clone --quiet --depth 50 --branch shirokhorshid https://github.com/CluvexStudio/psiphon-tunnel-core.git "$WORK/psiphon"
git -C "$WORK/psiphon" checkout --quiet "$PSIPHON_COMMIT" 2>/dev/null || echo "pinned commit is gone, using the branch head"
git -C "$WORK/psiphon" rev-parse HEAD > "$OUT/psiphon.commit"
( cd "$WORK/psiphon" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOFLAGS=-mod=vendor go build -trimpath -ldflags "-s -w" -o "$OUT/psiphon-tunnel-core" ./ConsoleClient )
cp "$WORK/psiphon/LICENSE" "$OUT/psiphon.LICENSE" 2>/dev/null || true
echo "::endgroup::"

echo "::group::hev-socks5-tunnel $HEV_TAG"
git clone --quiet --recursive --depth 1 --branch "$HEV_TAG" https://github.com/heiher/hev-socks5-tunnel.git "$WORK/hev"
git -C "$WORK/hev" rev-parse HEAD > "$OUT/hev.commit"
make -C "$WORK/hev" -j"$(nproc)"
install -m755 "$WORK/hev/bin/hev-socks5-tunnel" "$OUT/hev-socks5-tunnel"
cp "$WORK/hev/LICENSE" "$OUT/hev.LICENSE" 2>/dev/null || true
echo "::endgroup::"
ls -la "$OUT"
