#!/usr/bin/env bash
# Build Pure Seeded OM-2 omega-revtun and omega-sni static ELFs for a64linux + x86linux.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OM="$ROOT/om"
RT="$OM/revtun"
BIN="$ROOT/bin"
PIN_SHA="28fca13d44054e26f78c33d1753fd5c005d08e9144d95985c90bd75b60885072"

if [ -n "${OMC:-}" ]; then
  OMC_BIN="$OMC"
elif [ -x "$HOME/canon/omega-mv/seed/out/omc" ]; then
  OMC_BIN="$HOME/canon/omega-mv/seed/out/omc"
elif command -v omc >/dev/null 2>&1; then
  OMC_BIN="$(command -v omc)"
else
  echo "ERROR: omc not found" >&2
  exit 2
fi

GOT_SHA="$(sha256sum "$OMC_BIN" | awk "{print \$1}")"
if [ "${ALLOW_UNPINNED_OMC:-0}" != "1" ] && [ "$GOT_SHA" != "$PIN_SHA" ]; then
  echo "ERROR: omc sha256 mismatch: got $GOT_SHA expected $PIN_SHA" >&2
  exit 2
fi

mkdir -p "$BIN"
SRCS=(
  "$RT/sha256.om"
  "$RT/sha512.om"
  "$RT/ed25519.om"
  "$RT/ed_sign.om"
  "$RT/chacha.om"
  "$RT/x25519.om"
  "$RT/plat_linux.om"
  "$RT/util.om"
  "$RT/proto.om"
  "$RT/revtun.om"
)

for ARCH in a64linux x86linux; do
  UNIT="$RT/.build_revtun_${ARCH}.om"
  if [ "$ARCH" = "x86linux" ]; then
    { printf "target x86linux\nom2\n"; cat "${SRCS[@]}"; } > "$UNIT"
  else
    { printf "om2\n"; cat "${SRCS[@]}"; } > "$UNIT"
  fi
  OMC_DIAGNOSTICS=2 "$OMC_BIN" < "$UNIT" > "$BIN/omega-revtun-${ARCH}.tmp"
  rm -f "$UNIT"
  chmod 755 "$BIN/omega-revtun-${ARCH}.tmp"
  mv -f "$BIN/omega-revtun-${ARCH}.tmp" "$BIN/omega-revtun-${ARCH}"
done

# omega-sni (both a64linux and x86linux)
OMC_DIAGNOSTICS=2 "$OMC_BIN" < "$OM/omega_sni_opt.om" > "$BIN/omega-sni.tmp"
chmod 755 "$BIN/omega-sni.tmp"
mv -f "$BIN/omega-sni.tmp" "$BIN/omega-sni"

{ printf "target x86linux\n"; cat "$OM/omega_sni_opt.om"; } | OMC_DIAGNOSTICS=2 "$OMC_BIN" > "$BIN/omega-sni-x86linux.tmp"
chmod 755 "$BIN/omega-sni-x86linux.tmp"
mv -f "$BIN/omega-sni-x86linux.tmp" "$BIN/omega-sni-x86linux"

# omega-http80 (both a64linux and x86linux)
OMC_DIAGNOSTICS=2 "$OMC_BIN" < "$OM/omega_http80.om" > "$BIN/omega-http80-a64linux.tmp"
chmod 755 "$BIN/omega-http80-a64linux.tmp"
mv -f "$BIN/omega-http80-a64linux.tmp" "$BIN/omega-http80-a64linux"

{ printf "target x86linux\n"; cat "$OM/omega_http80.om"; } | OMC_DIAGNOSTICS=2 "$OMC_BIN" > "$BIN/omega-http80-x86linux.tmp"
chmod 755 "$BIN/omega-http80-x86linux.tmp"
mv -f "$BIN/omega-http80-x86linux.tmp" "$BIN/omega-http80-x86linux"

# omega-edge-v3-opt (both a64linux and x86linux)
TLS="$OM/tls"
EDGE_SRCS=(
  "$TLS/sha2.om" "$TLS/hkdf.om" "$TLS/x25519.om" "$TLS/aesgcm.om" "$TLS/chacha.om" "$OM/chacha_fast.om" "$TLS/ec.om" "$TLS/ecdh.om"
  "$OM/ecdsa_sign.om" "$OM/tls_cipher_r2.om" "$OM/tls_server_v3_opt.om"
  "$OM/edge_v3_rl.om" "$OM/edge_v3_http_opt.om" "$OM/edge_v3_vhosts_opt.om" "$OM/edge_v3_worker_opt.om"
)
{ printf "om2\n"; cat "${EDGE_SRCS[@]}"; } > "$OM/.build_edge_a64.om"
OMC_DIAGNOSTICS=2 "$OMC_BIN" < "$OM/.build_edge_a64.om" > "$BIN/omega-edge-v3-opt.tmp"
rm -f "$OM/.build_edge_a64.om"
chmod 755 "$BIN/omega-edge-v3-opt.tmp"
mv -f "$BIN/omega-edge-v3-opt.tmp" "$BIN/omega-edge-v3-opt"

{ printf "target x86linux\nom2\n"; cat "${EDGE_SRCS[@]}" | sed -E "s/^([[:space:]]*)(prev|p|z|s)[[:space:]]*=[[:space:]]*(dit|scrub)[[:space:]].*$/\1\2 = ulong 0/"; } > "$OM/.build_edge_x86.om"
OMC_DIAGNOSTICS=2 "$OMC_BIN" < "$OM/.build_edge_x86.om" > "$BIN/omega-edge-v3-x86linux.tmp"
rm -f "$OM/.build_edge_x86.om"
chmod 755 "$BIN/omega-edge-v3-x86linux.tmp"
mv -f "$BIN/omega-edge-v3-x86linux.tmp" "$BIN/omega-edge-v3-x86linux"

echo "Built pure seeded-OM-2 static ELFs (OMC=$GOT_SHA):"
for b in omega-revtun-a64linux omega-revtun-x86linux omega-sni omega-sni-x86linux omega-http80-a64linux omega-http80-x86linux omega-edge-v3-opt omega-edge-v3-x86linux; do
  printf "  %s  %8d B  bin/%s\n" "$(sha256sum "$BIN/$b" | awk "{print \$1}")" "$(wc -c < "$BIN/$b" | tr -d " ")" "$b"
done
