#!/usr/bin/env bash
set -euo pipefail

export LC_ALL=C TZ=UTC ZERO_AR_DATE=1
if [ "$(uname -s)" = "Darwin" ]; then
  export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-11.0}"
fi
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SELF="$ROOT/selfhost"
QQC0="${QQC0:-$ROOT/target/release/qqc}"
STD="$ROOT/std"
BOOT="$(mktemp -d "${TMPDIR:-/tmp}/qq_boot_XXXXXXXX")"
trap 'rm -rf "$BOOT"' EXIT
mkdir -p "$BOOT/s2" "$BOOT/s3"

echo "[1/8] Stage 0 -> Stage 1 (native -O2)"
QQ_STD="$STD" "$QQC0" build -t native -O2 -o "$BOOT/stage1" "$SELF/src/main.qq"

# Stage 2/3 link via `build -t native` (passes -Wl,-reproducible and stages via basename `qq` on macOS).
echo "[2/8] Stage 1 -> Stage 2 (c11 + native -O2)"
QQ_STD="$STD" "$BOOT/stage1" build -t c11 -o "$BOOT/stage2.c" "$SELF/src/main.qq"
QQ_STD="$STD" "$BOOT/stage1" build -t native -O2 -o "$BOOT/s2/qq" "$SELF/src/main.qq"

echo "[3/8] Stage 2 -> Stage 3 (c11 + native -O2)"
QQ_STD="$STD" "$BOOT/s2/qq" build -t c11 -o "$BOOT/stage3.c" "$SELF/src/main.qq"
QQ_STD="$STD" "$BOOT/s2/qq" build -t native -O2 -o "$BOOT/s3/qq" "$SELF/src/main.qq"

echo "[4/8] Verifying C11/native SHA-256 fixed point"
H2C="$(shasum -a 256 "$BOOT/stage2.c" | awk '{print $1}')"
H3C="$(shasum -a 256 "$BOOT/stage3.c" | awk '{print $1}')"
H2B="$(shasum -a 256 "$BOOT/s2/qq" | awk '{print $1}')"
H3B="$(shasum -a 256 "$BOOT/s3/qq" | awk '{print $1}')"
echo "  stage2.c: $H2C ($(wc -c < "$BOOT/stage2.c" | tr -d ' ') B)"
echo "  stage3.c: $H3C"
echo "  stage2:   $H2B ($(wc -c < "$BOOT/s2/qq" | tr -d ' ') B)"
echo "  stage3:   $H3B"
[ "$H2C" = "$H3C" ] || { echo "MISMATCH: stage2.c != stage3.c" >&2; exit 1; }
[ "$H2B" = "$H3B" ] || { echo "MISMATCH: stage2 != stage3" >&2; exit 1; }

echo "[5/8] Stage 2 -> Stage 3 -> Stage 4 (direct ARM64 Mach-O, zero clang/ld/codesign)"
QQ_STD="$STD" "$BOOT/s2/qq" build -t aarch64 --timings -o "$BOOT/stage3_a64" "$SELF/src/main.qq"
codesign --verify --strict "$BOOT/stage3_a64"
QQ_STD="$STD" "$BOOT/stage3_a64" build -t aarch64 --timings -o "$BOOT/stage4_a64" "$SELF/src/main.qq"
codesign --verify --strict "$BOOT/stage4_a64"

echo "[6/8] Verifying direct ARM64 Mach-O SHA-256 fixed point"
H3A="$(shasum -a 256 "$BOOT/stage3_a64" | awk '{print $1}')"
H4A="$(shasum -a 256 "$BOOT/stage4_a64" | awk '{print $1}')"
echo "  stage3_a64: $H3A ($(wc -c < "$BOOT/stage3_a64" | tr -d ' ') B)"
echo "  stage4_a64: $H4A"
[ "$H3A" = "$H4A" ] || { echo "MISMATCH: stage3_a64 != stage4_a64" >&2; exit 1; }

echo "[7/8] Verifying pure-qq WASM32 cross-self-compile (Stage 2 == Stage 3_a64)"
QQ_STD="$STD" "$BOOT/s2/qq" build -t wasm32 -o "$BOOT/s2.wasm" "$SELF/src/main.qq"
QQ_STD="$STD" "$BOOT/stage3_a64" build -t wasm32 -o "$BOOT/s3.wasm" "$SELF/src/main.qq"
H2W="$(shasum -a 256 "$BOOT/s2.wasm" | awk '{print $1}')"
H3W="$(shasum -a 256 "$BOOT/s3.wasm" | awk '{print $1}')"
echo "  s2.wasm: $H2W ($(wc -c < "$BOOT/s2.wasm" | tr -d ' ') B)"
echo "  s3.wasm: $H3W"
[ "$H2W" = "$H3W" ] || { echo "MISMATCH: s2.wasm != s3.wasm" >&2; exit 1; }
node -e "const fs=require('fs'); if(!WebAssembly.validate(fs.readFileSync(process.argv[1]))) process.exit(1);" "$BOOT/s2.wasm"

if [ "${1:-}" = "--install" ]; then
  echo "[8/8] Installing verified self-hosted binaries to $ROOT/bin/{qq,qq-a64}"
  mkdir -p "$ROOT/bin"
  STAGE="$(mktemp -d "$ROOT/bin/.qq_install_XXXXXXXX")"
  trap 'rm -rf "$STAGE" "$BOOT"' EXIT
  cp "$BOOT/s2/qq" "$BOOT/stage3_a64" "$STAGE/"
  chmod +x "$STAGE/qq" "$STAGE/stage3_a64"
  mv -f "$STAGE/qq" "$ROOT/bin/qq"
  mv -f "$STAGE/stage3_a64" "$ROOT/bin/qq-a64"
else
  echo "[8/8] Done (pass --install to write $ROOT/bin/{qq,qq-a64})"
fi
echo "OK: bit-for-bit C11/native AND direct ARM64 Mach-O AND WASM32 fixed points verified!"
