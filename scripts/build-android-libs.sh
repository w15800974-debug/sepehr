#!/usr/bin/env bash
# Builds the four Android native binaries/libraries into apps/android/app/src/main/jniLibs/<abi>/:
#   1. libaether.so           (Rust, CluvexStudio/Aether v2.5.0, PIE executable for nativeLibraryDir)
#   2. libpsiphon.so          (Go CGO + NDK clang, CluvexStudio/psiphon-tunnel-core ConsoleClient)
#   3. libhev_socks5_tunnel.so (C, heiher/hev-socks5-tunnel v2.20.0, shared library with C symbols)
#   4. libsepehr_android.so   (Rust, crates/sepehr-android cdylib JNI bridge)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
JNI_DIR="${JNI_DIR:-$ROOT_DIR/apps/android/app/src/main/jniLibs}"
OUT_META="${OUT_META:-$ROOT_DIR/dist-in}"

AETHER_TAG="${AETHER_TAG:-v2.5.0}"
PSIPHON_COMMIT="${PSIPHON_COMMIT:-2956a96b56fe09b99e72a8eb4bed3e79d29e3543}"
HEV_TAG="${HEV_TAG:-2.20.0}"

NDK="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
if [ -z "$NDK" ] || [ ! -d "$NDK" ]; then
  echo "ANDROID_NDK_HOME is missing or invalid: '$NDK'" >&2
  exit 1
fi
export ANDROID_NDK_HOME="$NDK"
export ANDROID_NDK_ROOT="$NDK"
export ANDROID_NDK="$NDK"

TOOLCHAIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64"
STRIP="$TOOLCHAIN/bin/llvm-strip"
NM="$TOOLCHAIN/bin/llvm-nm"
READELF="$TOOLCHAIN/bin/llvm-readelf"
for tool in "$STRIP" "$NM" "$READELF"; do
  if [ ! -x "$tool" ]; then
    echo "NDK tool not found: $tool" >&2
    exit 1
  fi
done

mkdir -p "$OUT_META"
for abi in arm64-v8a armeabi-v7a x86_64; do
  mkdir -p "$JNI_DIR/$abi"
done

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# Enforce 16 KB ELF alignment for Android 15/16 and $ORIGIN rpath for bundled libc++_shared.so.
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS='-C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,-rpath,$ORIGIN'
export CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_RUSTFLAGS='-C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,-rpath,$ORIGIN'
export CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS='-C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,-rpath,$ORIGIN'

echo "::group::1/4 Building libaether.so ($AETHER_TAG)"
git clone --quiet --depth 1 --branch "$AETHER_TAG" https://github.com/CluvexStudio/Aether.git "$WORK/aether-repo"
git -C "$WORK/aether-repo" rev-parse HEAD > "$OUT_META/aether.commit"
cp "$WORK/aether-repo/LICENSE" "$OUT_META/aether.LICENSE"
(
  cd "$WORK/aether-repo/aether"
  cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -P 26 build --release --locked
)
install -m755 "$WORK/aether-repo/aether/target/aarch64-linux-android/release/aether" "$JNI_DIR/arm64-v8a/libaether.so"
install -m755 "$WORK/aether-repo/aether/target/armv7-linux-androideabi/release/aether" "$JNI_DIR/armeabi-v7a/libaether.so"
install -m755 "$WORK/aether-repo/aether/target/x86_64-linux-android/release/aether" "$JNI_DIR/x86_64/libaether.so"
echo "::endgroup::"

echo "::group::2/4 Building libpsiphon.so ($PSIPHON_COMMIT)"
git clone --quiet --depth 50 --branch shirokhorshid https://github.com/CluvexStudio/psiphon-tunnel-core.git "$WORK/psiphon"
if ! git -C "$WORK/psiphon" checkout --quiet "$PSIPHON_COMMIT" 2>/dev/null; then
  git -C "$WORK/psiphon" fetch --quiet --depth 1 origin "$PSIPHON_COMMIT" 2>/dev/null || true
  git -C "$WORK/psiphon" checkout --quiet "$PSIPHON_COMMIT" 2>/dev/null || { echo "ERROR: pinned PSIPHON_COMMIT $PSIPHON_COMMIT not found" >&2; exit 1; }
fi
git -C "$WORK/psiphon" rev-parse HEAD > "$OUT_META/psiphon.commit"
cp "$WORK/psiphon/LICENSE" "$OUT_META/psiphon.LICENSE" 2>/dev/null || true

build_psi() {
  local abi="$1" goarch="$2" cc="$3" goarm="$4"
  (
    cd "$WORK/psiphon"
    if [ -n "$goarm" ]; then export GOARM="$goarm"; else unset GOARM || true; fi
    CGO_ENABLED=1 GOOS=android GOARCH="$goarch" CC="$cc" GOFLAGS=-mod=vendor \
      go build -trimpath -ldflags "-s -w -checklinkname=0 -extldflags=-Wl,-z,max-page-size=16384" \
      -o "$JNI_DIR/$abi/libpsiphon.so" ./ConsoleClient
  )
}
build_psi "arm64-v8a"   "arm64" "$TOOLCHAIN/bin/aarch64-linux-android26-clang" ""
build_psi "armeabi-v7a" "arm"   "$TOOLCHAIN/bin/armv7a-linux-androideabi26-clang" "7"
build_psi "x86_64"      "amd64" "$TOOLCHAIN/bin/x86_64-linux-android26-clang" ""
echo "::endgroup::"

echo "::group::3/4 Building libhev_socks5_tunnel.so ($HEV_TAG)"
git clone --quiet --recursive --depth 1 --branch "$HEV_TAG" https://github.com/heiher/hev-socks5-tunnel.git "$WORK/hev"
git -C "$WORK/hev" rev-parse HEAD > "$OUT_META/hev.commit"
cp "$WORK/hev/LICENSE" "$OUT_META/hev.LICENSE" 2>/dev/null || true
"$NDK/ndk-build" -j"$(nproc)" \
  NDK_PROJECT_PATH="$WORK/hev" \
  APP_BUILD_SCRIPT="$WORK/hev/Android.mk" \
  APP_ABI="arm64-v8a armeabi-v7a x86_64" \
  APP_PLATFORM=android-26 \
  APP_OPTIM=release \
  APP_CFLAGS="-O3 -DPKGNAME=org/sepehr/app/unused" \
  APP_LDFLAGS="-Wl,-z,max-page-size=16384" \
  NDK_LIBS_OUT="$WORK/hev-libs" \
  NDK_OUT="$WORK/hev-obj"
for abi in arm64-v8a armeabi-v7a x86_64; do
  install -m755 "$WORK/hev-libs/$abi/libhev-socks5-tunnel.so" "$JNI_DIR/$abi/libhev_socks5_tunnel.so"
done
echo "::endgroup::"

echo "::group::4/4 Building libsepehr_android.so (sepehr-android) & copying libc++_shared.so"
(
  cd "$ROOT_DIR"
  # The workspace release profile aborts on panic. The JNI library lives inside the app process
  # and relies on catch_unwind (and tokio's task isolation), so it must unwind.
  CARGO_PROFILE_RELEASE_PANIC=unwind \
    cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -P 26 -o "$JNI_DIR" build --release --locked -p sepehr-android
)
copy_cxx_runtime() {
  local abi="$1" triple="$2"
  local src="$TOOLCHAIN/sysroot/usr/lib/$triple/libc++_shared.so"
  test -s "$src" || { echo "Missing libc++_shared.so at $src" >&2; exit 1; }
  install -m755 "$src" "$JNI_DIR/$abi/libc++_shared.so"
}
copy_cxx_runtime "arm64-v8a"   "aarch64-linux-android"
copy_cxx_runtime "armeabi-v7a" "arm-linux-androideabi"
copy_cxx_runtime "x86_64"      "x86_64-linux-android"

# Drop any stray .so artifacts (such as broken cdylib remnants like libboringtun.so)
for abi in arm64-v8a armeabi-v7a x86_64; do
  find "$JNI_DIR/$abi" -maxdepth 1 -name '*.so' \
    ! \( -name 'libaether.so' -o -name 'libpsiphon.so' -o -name 'libhev_socks5_tunnel.so' -o -name 'libsepehr_android.so' -o -name 'libc++_shared.so' \) \
    -print -delete
done
echo "::endgroup::"

echo "::group::Verifying and stripping Android native binaries"
for abi in arm64-v8a armeabi-v7a x86_64; do
  extra_so="$(find "$JNI_DIR/$abi" -maxdepth 1 -name '*.so' \
    ! \( -name 'libaether.so' -o -name 'libpsiphon.so' -o -name 'libhev_socks5_tunnel.so' -o -name 'libsepehr_android.so' -o -name 'libc++_shared.so' \))"
  if [ -n "$extra_so" ]; then
    echo "Unexpected extra .so in $abi: $extra_so" >&2
    exit 1
  fi
  test -s "$JNI_DIR/$abi/libc++_shared.so"
  for f in libaether.so libpsiphon.so libhev_socks5_tunnel.so libsepehr_android.so; do
    p="$JNI_DIR/$abi/$f"
    test -s "$p"
    "$STRIP" --strip-unneeded "$p"
    needed="$("$READELF" -d "$p" | sed -n 's/.*(NEEDED).*\[ *\([^] ]*\) *\].*/\1/p')"
    for dep in $needed; do
      case "$dep" in
        libc.so|libm.so|libdl.so|liblog.so|libandroid.so|libz.so) ;;
        *)
          if [ ! -s "$JNI_DIR/$abi/$dep" ]; then
            echo "Missing non-system NEEDED library '$dep' for $abi/$f (not in $JNI_DIR/$abi/)" >&2
            "$READELF" -d "$p" >&2
            exit 1
          fi
          ;;
      esac
    done
  done
  # Verify 16 KB ELF LOAD alignment on Android 15/16 (arm64-v8a / x86_64).
  for f in libaether.so libpsiphon.so libhev_socks5_tunnel.so libsepehr_android.so libc++_shared.so; do
    p="$JNI_DIR/$abi/$f"
    if [ "$abi" = "arm64-v8a" ] || [ "$abi" = "x86_64" ]; then
      bad_align="$("$READELF" -lW "$p" | python3 -c '
import sys
for line in sys.stdin:
    parts = line.split()
    if parts and parts[0] == "LOAD":
        try:
            align = int(parts[-1], 16)
        except ValueError:
            continue
        if align < 16384:
            print(line.rstrip())
' || true)"
      if [ -n "$bad_align" ]; then
        echo "ERROR: $abi/$f has PT_LOAD alignment < 16 KB:" >&2
        echo "$bad_align" >&2
        exit 1
      fi
    fi
  done
  hev_syms="$("$NM" -D "$JNI_DIR/$abi/libhev_socks5_tunnel.so")"
  grep -q "hev_socks5_tunnel_main_from_str" <<<"$hev_syms" || { echo "Missing hev_socks5_tunnel_main_from_str in $abi" >&2; echo "$hev_syms" >&2; exit 1; }
  grep -q "hev_socks5_tunnel_quit" <<<"$hev_syms" || { echo "Missing hev_socks5_tunnel_quit in $abi" >&2; echo "$hev_syms" >&2; exit 1; }
  sepehr_syms="$("$NM" -D "$JNI_DIR/$abi/libsepehr_android.so")"
  grep -q "Java_org_sepehr_app_NativeCore_init" <<<"$sepehr_syms" || { echo "Missing Java_org_sepehr_app_NativeCore_init in $abi" >&2; echo "$sepehr_syms" >&2; exit 1; }
  file "$JNI_DIR/$abi/"*.so
done
echo "::endgroup::"
