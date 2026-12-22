#!/usr/bin/env bash
set -euo pipefail

export LC_ALL=C TZ=UTC ZERO_AR_DATE=1
OS="$(uname -s)"
ARCH="$(uname -m)"
if [ "$OS" = "Darwin" ]; then
  export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-11.0}"
fi

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

case "$OS-$ARCH" in
  Darwin-arm64)
    DIRECT_TARGET="aarch64"
    DIRECT_FLAGS=(--timings)
    DIRECT_BIN="qq-a64"
    DIRECT_LABEL="direct ARM64 Mach-O"
    DIRECT_NOTE="zero clang/ld/codesign"
    ;;
  Linux-x86_64)
    DIRECT_TARGET="x86_64-linux"
    DIRECT_FLAGS=(--release --verify-output --timings)
    DIRECT_BIN="qq-x64"
    DIRECT_LABEL="direct x86_64 ELF64"
    DIRECT_NOTE="zero clang/ld, --release --verify-output"
    ;;
  Linux-aarch64|Linux-arm64)
    DIRECT_TARGET="aarch64-linux"
    DIRECT_FLAGS=(--release --verify-output --timings)
    DIRECT_BIN="qq-a64"
    DIRECT_LABEL="direct ARM64 ELF64"
    DIRECT_NOTE="zero clang/ld, --release --verify-output"
    ;;
  *)
    echo "error: unsupported bootstrap host $OS-$ARCH" >&2
    exit 1
    ;;
esac

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SELF="$ROOT/selfhost"
QQC0="${QQC0:-$ROOT/target/release/qqc}"
STD="$ROOT/std"
BOOT="$(mktemp -d "${TMPDIR:-/tmp}/qq_boot_XXXXXXXX")"
STAGE=""
BG_PIDS=()
cleanup() {
  for p in "${BG_PIDS[@]:-}"; do
    [ -n "$p" ] && kill "$p" 2>/dev/null || true
  done
  rm -rf "$BOOT"
  if [ -n "$STAGE" ]; then
    rm -rf "$STAGE"
  fi
}
trap cleanup EXIT
mkdir -p "$BOOT/s2" "$BOOT/s3"

# Stage 1 is a throwaway bootstrap compiler used once to build Stage 2 (-O2); -O0 cuts clang time ~7x with identical Stage 2/3 hashes.
echo "[1/8] Stage 0 -> Stage 1 (native -O0)"
QQ_STD="$STD" "$QQC0" build -t native -O0 -o "$BOOT/stage1" "$SELF/src/main.qq"

# Stage 2/3 link via `build -t native` (passes -Wl,-reproducible and stages via basename `qq` on macOS).
echo "[2/8] Stage 1 -> Stage 2 (c11 + native -O2)"
QQ_STD="$STD" "$BOOT/stage1" build -t c11 -o "$BOOT/stage2.c" "$SELF/src/main.qq" &
pid_c2=$!
BG_PIDS=("$pid_c2")
rc_fg=0
QQ_STD="$STD" "$BOOT/stage1" build -t native -O2 -o "$BOOT/s2/qq" "$SELF/src/main.qq" || rc_fg=$?
rc_bg=0
wait "$pid_c2" || rc_bg=$?
BG_PIDS=()
[ "$rc_fg" -eq 0 ] && [ "$rc_bg" -eq 0 ] || exit 1

echo "[3/8] Stage 2 -> Stage 3 (c11 + native -O2)"
# Overlap independent c11, direct fixed-point, and WASM32 cross-builds with Stage 3 native -O2.
QQ_STD="$STD" "$BOOT/s2/qq" build -t wasm32 -o "$BOOT/s2.wasm" "$SELF/src/main.qq" &
pid_w2=$!
(
  QQ_STD="$STD" "$BOOT/s2/qq" build -t c11 -o "$BOOT/stage3.c" "$SELF/src/main.qq"
  QQ_STD="$STD" "$BOOT/s2/qq" build -t "$DIRECT_TARGET" "${DIRECT_FLAGS[@]}" -o "$BOOT/stage3_direct" "$SELF/src/main.qq" >"$BOOT/direct.log" 2>&1
  if [ "$OS" = "Darwin" ]; then
    codesign --verify --strict "$BOOT/stage3_direct" >>"$BOOT/direct.log" 2>&1
  fi
  QQ_STD="$STD" "$BOOT/stage3_direct" build -t wasm32 -o "$BOOT/s3.wasm" "$SELF/src/main.qq" &
  pid_w3=$!
  rc_d4=0
  QQ_STD="$STD" "$BOOT/stage3_direct" build -t "$DIRECT_TARGET" "${DIRECT_FLAGS[@]}" -o "$BOOT/stage4_direct" "$SELF/src/main.qq" >>"$BOOT/direct.log" 2>&1 || rc_d4=$?
  if [ "$rc_d4" -eq 0 ] && [ "$OS" = "Darwin" ]; then
    codesign --verify --strict "$BOOT/stage4_direct" >>"$BOOT/direct.log" 2>&1 || rc_d4=$?
  fi
  rc_w3=0
  wait "$pid_w3" || rc_w3=$?
  [ "$rc_d4" -eq 0 ] && [ "$rc_w3" -eq 0 ]
) &
pid_bg=$!
BG_PIDS=("$pid_w2" "$pid_bg")
rc_fg=0
QQ_STD="$STD" "$BOOT/s2/qq" build -t native -O2 -o "$BOOT/s3/qq" "$SELF/src/main.qq" || rc_fg=$?
rc_bg=0
wait "$pid_bg" || rc_bg=$?
rc_w2=0
wait "$pid_w2" || rc_w2=$?
BG_PIDS=()
if [ "$rc_bg" -ne 0 ] && [ -f "$BOOT/direct.log" ]; then
  cat "$BOOT/direct.log" >&2
fi
[ "$rc_fg" -eq 0 ] && [ "$rc_bg" -eq 0 ] && [ "$rc_w2" -eq 0 ] || exit 1

echo "[4/8] Verifying C11/native SHA-256 fixed point"
H2C="$(sha256_file "$BOOT/stage2.c")"
H3C="$(sha256_file "$BOOT/stage3.c")"
H2B="$(sha256_file "$BOOT/s2/qq")"
H3B="$(sha256_file "$BOOT/s3/qq")"
echo "  stage2.c: $H2C ($(wc -c < "$BOOT/stage2.c" | tr -d ' ') B)"
echo "  stage3.c: $H3C"
echo "  stage2:   $H2B ($(wc -c < "$BOOT/s2/qq" | tr -d ' ') B)"
echo "  stage3:   $H3B"
[ "$H2C" = "$H3C" ] || { echo "MISMATCH: stage2.c != stage3.c" >&2; exit 1; }
[ "$H2B" = "$H3B" ] || { echo "MISMATCH: stage2 != stage3" >&2; exit 1; }

echo "[5/8] Stage 2 -> Stage 3 -> Stage 4 ($DIRECT_LABEL, $DIRECT_NOTE)"
cat "$BOOT/direct.log"

echo "[6/8] Verifying $DIRECT_LABEL SHA-256 fixed point"
H3D="$(sha256_file "$BOOT/stage3_direct")"
H4D="$(sha256_file "$BOOT/stage4_direct")"
echo "  stage3_direct: $H3D ($(wc -c < "$BOOT/stage3_direct" | tr -d ' ') B)"
echo "  stage4_direct: $H4D"
[ "$H3D" = "$H4D" ] || { echo "MISMATCH: stage3_direct != stage4_direct" >&2; exit 1; }

echo "[7/8] Verifying pure-qq WASM32 cross-self-compile (Stage 2 == Stage 3_direct)"
H2W="$(sha256_file "$BOOT/s2.wasm")"
H3W="$(sha256_file "$BOOT/s3.wasm")"
echo "  s2.wasm: $H2W ($(wc -c < "$BOOT/s2.wasm" | tr -d ' ') B)"
echo "  s3.wasm: $H3W"
[ "$H2W" = "$H3W" ] || { echo "MISMATCH: s2.wasm != s3.wasm" >&2; exit 1; }
if command -v node >/dev/null 2>&1; then
  node -e "const fs=require('fs'); if(!WebAssembly.validate(fs.readFileSync(process.argv[1]))) process.exit(1);" "$BOOT/s2.wasm"
elif command -v wasmtime >/dev/null 2>&1; then
  wasmtime compile -o "$BOOT/s2.cwasm" "$BOOT/s2.wasm" >/dev/null
else
  echo "error: need node or wasmtime to validate s2.wasm" >&2
  exit 1
fi

if [ "${1:-}" = "--install" ]; then
  echo "[8/8] Installing verified self-hosted binaries to $ROOT/bin/{qq,$DIRECT_BIN}"
  mkdir -p "$ROOT/bin"
  STAGE="$(mktemp -d "$ROOT/bin/.qq_install_XXXXXXXX")"
  cp "$BOOT/s2/qq" "$STAGE/qq"
  cp "$BOOT/stage3_direct" "$STAGE/$DIRECT_BIN"
  chmod +x "$STAGE/qq" "$STAGE/$DIRECT_BIN"
  mv -f "$STAGE/qq" "$ROOT/bin/qq"
  mv -f "$STAGE/$DIRECT_BIN" "$ROOT/bin/$DIRECT_BIN"
else
  echo "[8/8] Done (pass --install to write $ROOT/bin/{qq,$DIRECT_BIN})"
fi
echo "OK: bit-for-bit C11/native AND $DIRECT_LABEL AND WASM32 fixed points verified!"
