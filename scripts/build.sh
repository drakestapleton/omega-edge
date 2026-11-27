#!/usr/bin/env bash
# Pure seeded-OM-2 build script for omega-edge (zero C, zero gcc, zero libc, zero OpenSSL).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OM="$ROOT/om"
TLS="$OM/tls"
BIN="$ROOT/bin"
PIN_SHA="28fca13d44054e26f78c33d1753fd5c005d08e9144d95985c90bd75b60885072"

if [ -n "${OMC:-}" ]; then
  OMC_BIN="$OMC"
elif [ -x "$HOME/canon/omega-mv/seed/out/omc" ]; then
  OMC_BIN="$HOME/canon/omega-mv/seed/out/omc"
elif command -v omc >/dev/null 2>&1; then
  OMC_BIN="$(command -v omc)"
else
  echo "ERROR: omc compiler not found. Set OMC=/path/to/omc (Linux AArch64 omc)." >&2
  exit 2
fi

if [ ! -x "$OMC_BIN" ]; then
  echo "ERROR: omc is not executable: $OMC_BIN" >&2
  exit 2
fi

hash_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

GOT_SHA="$(hash_file "$OMC_BIN")"
if [ "${ALLOW_UNPINNED_OMC:-0}" != "1" ] && [ "$GOT_SHA" != "$PIN_SHA" ]; then
  echo "ERROR: omc sha256 mismatch: got $GOT_SHA expected $PIN_SHA" >&2
  echo "       Pass ALLOW_UNPINNED_OMC=1 to override for a different omc build." >&2
  exit 2
fi

mkdir -p "$BIN"
echo "OMC=$OMC_BIN ($GOT_SHA)"

build_concat() {
  local out="$1"
  shift
  local unit="$OM/.build_${out}.om"
  { printf 'om2\n'; cat "$@"; } > "$unit"
  OMC_DIAGNOSTICS=2 "$OMC_BIN" < "$unit" > "$BIN/${out}.tmp"
  rm -f "$unit"
  chmod 755 "$BIN/${out}.tmp"
  mv -f "$BIN/${out}.tmp" "$BIN/${out}"
}

build_single() {
  local out="$1"
  local src="$2"
  OMC_DIAGNOSTICS=2 "$OMC_BIN" < "$src" > "$BIN/${out}.tmp"
  chmod 755 "$BIN/${out}.tmp"
  mv -f "$BIN/${out}.tmp" "$BIN/${out}"
}

# Rung 0: Pi-5-portable Stage 3 baseline (fork(64), Connection: close, AES-128-GCM, runtime FEAT_DIT guard)
build_concat omega-edge-v3-rung0 \
  "$TLS/sha2.om" "$TLS/hkdf.om" "$TLS/x25519.om" "$TLS/aesgcm.om" "$TLS/chacha.om" "$TLS/ec.om" "$TLS/ecdh.om" \
  "$OM/ecdsa_sign.om" "$OM/tls_server_v3_r0.om" "$OM/edge_v3_rl.om" "$OM/edge_v3_http.om" "$OM/edge_v3_vhosts.om"

# Rung 1: 4-core SO_REUSEPORT pollfds (2,048 TLS conns), HTTP/1.1 Keep-Alive, 16 KiB records, AES-128-GCM first
build_concat omega-edge-v3-rung1 \
  "$TLS/sha2.om" "$TLS/hkdf.om" "$TLS/x25519.om" "$TLS/aesgcm.om" "$TLS/chacha.om" "$TLS/ec.om" "$TLS/ecdh.om" \
  "$OM/ecdsa_sign.om" "$OM/tls_cipher_r1.om" "$OM/tls_server_v3_opt.om" \
  "$OM/edge_v3_rl.om" "$OM/edge_v3_http_opt.om" "$OM/edge_v3_vhosts_opt.om" "$OM/edge_v3_worker_opt.om"

# Rung 2 (default): + ChaCha20-Poly1305 first + register-resident chacha_fast.om + verified O_NOFOLLOW hot slab cache
build_concat omega-edge-v3-opt \
  "$TLS/sha2.om" "$TLS/hkdf.om" "$TLS/x25519.om" "$TLS/aesgcm.om" "$TLS/chacha.om" "$OM/chacha_fast.om" "$TLS/ec.om" "$TLS/ecdh.om" \
  "$OM/ecdsa_sign.om" "$OM/tls_cipher_r2.om" "$OM/tls_server_v3_opt.om" \
  "$OM/edge_v3_rl.om" "$OM/edge_v3_http_opt.om" "$OM/edge_v3_vhosts_opt.om" "$OM/edge_v3_worker_opt.om"

# L4 TLS SNI Passthrough Routers (Rung 0 single-worker + multi-worker SO_REUSEPORT)
build_single omega-sni-rung0 "$OM/omega_sni.om"
build_single omega-sni "$OM/omega_sni_opt.om"

# Plaintext HTTP/1.1 ceiling reference server + 9-gate verifier
build_concat omega-httpd "$OM/sha256.om" "$OM/omega_httpd.om"
build_concat httpd-gate "$OM/sha256.om" "$OM/httpd_gate.om"

# RFC 6979 NIST P-256 ECDSA KAT verifier
build_concat ecdsa-sign-test \
  "$TLS/sha2.om" "$TLS/hkdf.om" "$TLS/ec.om" "$TLS/ecdh.om" \
  "$OM/ecdsa_sign.om" "$OM/ecdsa_sign_test.om"

echo "Built pure seeded-OM-2 static AArch64 ELFs:"
for b in omega-edge-v3-rung0 omega-edge-v3-rung1 omega-edge-v3-opt omega-sni-rung0 omega-sni omega-httpd httpd-gate ecdsa-sign-test; do
  printf "  %s  %8d B  bin/%s\n" "$(hash_file "$BIN/$b")" "$(wc -c < "$BIN/$b" | tr -d ' ')" "$b"
done
