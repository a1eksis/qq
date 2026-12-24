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

# Stage 1 is a throwaway bootstrap compiler used once to build Stage 2 (-O0 cuts clang time ~7x with identical Stage 2/3 hashes).
echo "[1/8] Stage 0 -> Stage 1 (native -O0)"
QQ_STD="$STD" "$QQC0" build -t native -O0 -o "$BOOT/stage1" "$SELF/src/main.qq"

# Direct-first cross-DDC: Stage 1 emits the direct host compiler directly (zero clang),
# then overlaps Stage 2 native -O${BOOTSTRAP_OPT:-2} (multi-TU clang) with the direct fixed-point chain
# (Stage 2_direct -> Stage 3_direct + Stage 2.c -> Stage 3_direct.{c,wasm}) so every
# independent fixed-point build runs inside the single Stage 2 clang window.
# Set BOOTSTRAP_OPT=0 on CI jobs that only verify fixed-point hashes (same C11/direct/WASM hashes),
# or BOOTSTRAP_DOUBLE_CLANG=1 to also compile a second Stage 3 native binary.
echo "[2/8] Stage 1 -> Stage 2_direct ($DIRECT_LABEL, $DIRECT_NOTE)"
rc_d2=0
QQ_STD="$STD" "$BOOT/stage1" build -t "$DIRECT_TARGET" "${DIRECT_FLAGS[@]}" -o "$BOOT/stage2_direct" "$SELF/src/main.qq" >"$BOOT/direct.log" 2>&1 || rc_d2=$?
if [ "$rc_d2" -eq 0 ] && [ "$OS" = "Darwin" ]; then
  codesign --verify --strict "$BOOT/stage2_direct" >>"$BOOT/direct.log" 2>&1 || rc_d2=$?
fi
if [ "$rc_d2" -ne 0 ]; then
  [ -f "$BOOT/direct.log" ] && cat "$BOOT/direct.log" >&2
  exit 1
fi

BOOT_OPT="${BOOTSTRAP_OPT:-2}"
echo "[3/8] Stage 2_direct -> Stage 2 (native -O${BOOT_OPT}) + Stage 3_direct fixed-point chain"
(
  c_pids=()
  trap 'for cp in "${c_pids[@]:-}"; do [ -n "$cp" ] && kill "$cp" 2>/dev/null || true; done' EXIT
  QQ_STD="$STD" "$BOOT/stage2_direct" build -t "$DIRECT_TARGET" "${DIRECT_FLAGS[@]}" -o "$BOOT/stage3_direct" "$SELF/src/main.qq" >>"$BOOT/direct.log" 2>&1 &
  p_d3=$!
  QQ_STD="$STD" "$BOOT/stage2_direct" build -t c11 -o "$BOOT/stage2.c" "$SELF/src/main.qq" &
  p_c2=$!
  c_pids=("$p_d3" "$p_c2")
  rc1=0; wait "$p_d3" || rc1=$?
  rc2=0; wait "$p_c2" || rc2=$?
  c_pids=()
  if [ "$rc1" -eq 0 ] && [ "$OS" = "Darwin" ]; then
    codesign --verify --strict "$BOOT/stage3_direct" >>"$BOOT/direct.log" 2>&1 || rc1=$?
  fi
  [ "$rc1" -eq 0 ] && [ "$rc2" -eq 0 ] || exit 1
  QQ_STD="$STD" "$BOOT/stage3_direct" build -t c11 -o "$BOOT/stage3_direct.c" "$SELF/src/main.qq" &
  p_c3d=$!
  QQ_STD="$STD" "$BOOT/stage3_direct" build -t wasm32 -o "$BOOT/s3.wasm" "$SELF/src/main.qq" &
  p_w3=$!
  c_pids=("$p_c3d" "$p_w3")
  rc3=0; wait "$p_c3d" || rc3=$?
  rc4=0; wait "$p_w3" || rc4=$?
  c_pids=()
  [ "$rc3" -eq 0 ] && [ "$rc4" -eq 0 ]
) &
pid_chain=$!
BG_PIDS=("$pid_chain")
rc_fg=0
QQ_STD="$STD" "$BOOT/stage2_direct" build -t native "-O${BOOT_OPT}" -o "$BOOT/s2/qq" "$SELF/src/main.qq" || rc_fg=$?
rc_chain=0
wait "$pid_chain" || rc_chain=$?
BG_PIDS=()
if [ "$rc_chain" -ne 0 ] && [ -f "$BOOT/direct.log" ]; then
  cat "$BOOT/direct.log" >&2
fi
[ "$rc_fg" -eq 0 ] && [ "$rc_chain" -eq 0 ] || exit 1
cat "$BOOT/direct.log"

echo "[4/8] Stage 2 (native -O${BOOT_OPT}) cross-verification (c11 + $DIRECT_LABEL + WASM32)"
QQ_STD="$STD" "$BOOT/s2/qq" build -t c11 -o "$BOOT/stage3.c" "$SELF/src/main.qq" &
pid_c3=$!
QQ_STD="$STD" "$BOOT/s2/qq" build -t wasm32 -o "$BOOT/s2.wasm" "$SELF/src/main.qq" &
pid_w2=$!
BG_PIDS=("$pid_c3" "$pid_w2")
rc_d4=0
QQ_STD="$STD" "$BOOT/s2/qq" build -t "$DIRECT_TARGET" "${DIRECT_FLAGS[@]}" -o "$BOOT/stage4_direct" "$SELF/src/main.qq" >"$BOOT/direct4.log" 2>&1 || rc_d4=$?
if [ "$rc_d4" -eq 0 ] && [ "$OS" = "Darwin" ]; then
  codesign --verify --strict "$BOOT/stage4_direct" >>"$BOOT/direct4.log" 2>&1 || rc_d4=$?
fi
rc_s3=0
if [ "${BOOTSTRAP_DOUBLE_CLANG:-0}" = "1" ]; then
  QQ_STD="$STD" "$BOOT/s2/qq" build -t native "-O${BOOT_OPT}" -o "$BOOT/s3/qq" "$SELF/src/main.qq" || rc_s3=$?
fi
rc_c3=0
wait "$pid_c3" || rc_c3=$?
rc_w2=0
wait "$pid_w2" || rc_w2=$?
BG_PIDS=()
if [ "$rc_d4" -ne 0 ] && [ -f "$BOOT/direct4.log" ]; then
  cat "$BOOT/direct4.log" >&2
fi
[ "$rc_d4" -eq 0 ] && [ "$rc_s3" -eq 0 ] && [ "$rc_c3" -eq 0 ] && [ "$rc_w2" -eq 0 ] || exit 1
cat "$BOOT/direct4.log"

echo "[5/8] Verifying C11 SHA-256 fixed point (Stage 2_direct == Stage 2 -O${BOOT_OPT} == Stage 3_direct)"
H2C="$(sha256_file "$BOOT/stage2.c")"
H3C="$(sha256_file "$BOOT/stage3.c")"
H3DC="$(sha256_file "$BOOT/stage3_direct.c")"
H2B="$(sha256_file "$BOOT/s2/qq")"
echo "  stage2.c:        $H2C ($(wc -c < "$BOOT/stage2.c" | tr -d ' ') B)"
echo "  stage3.c:        $H3C"
echo "  stage3_direct.c: $H3DC"
echo "  stage2:          $H2B ($(wc -c < "$BOOT/s2/qq" | tr -d ' ') B)"
[ "$H2C" = "$H3C" ] || { echo "MISMATCH: stage2.c != stage3.c" >&2; exit 1; }
[ "$H2C" = "$H3DC" ] || { echo "MISMATCH: stage2.c != stage3_direct.c" >&2; exit 1; }
if [ "${BOOTSTRAP_DOUBLE_CLANG:-0}" = "1" ]; then
  H3B="$(sha256_file "$BOOT/s3/qq")"
  echo "  stage3:          $H3B"
  [ "$H2B" = "$H3B" ] || { echo "MISMATCH: stage2 != stage3" >&2; exit 1; }
fi

echo "[6/8] Verifying $DIRECT_LABEL SHA-256 fixed point (Stage 1 == Stage 2_direct == Stage 2 -O${BOOT_OPT})"
H2D="$(sha256_file "$BOOT/stage2_direct")"
H3D="$(sha256_file "$BOOT/stage3_direct")"
H4D="$(sha256_file "$BOOT/stage4_direct")"
echo "  stage2_direct: $H2D ($(wc -c < "$BOOT/stage2_direct" | tr -d ' ') B)"
echo "  stage3_direct: $H3D"
echo "  stage4_direct: $H4D"
[ "$H2D" = "$H3D" ] || { echo "MISMATCH: stage2_direct != stage3_direct" >&2; exit 1; }
[ "$H2D" = "$H4D" ] || { echo "MISMATCH: stage2_direct != stage4_direct" >&2; exit 1; }

echo "[7/8] Verifying pure-qq WASM32 cross-self-compile (Stage 2 -O${BOOT_OPT} == Stage 3_direct)"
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
