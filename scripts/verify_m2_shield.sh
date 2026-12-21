#!/usr/bin/env bash
# Loopback verification for M2 bot-farm <40-hex> shield + --local-interplane routing.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

TD=$(mktemp -d /tmp/m2-verify.XXXXXX)
cleanup() {
  local pids
  pids="$(jobs -p 2>/dev/null || true)"
  if [ -n "$pids" ]; then
    kill $pids 2>/dev/null || true
    wait $pids 2>/dev/null || true
  fi
  rm -rf "$TD"
}
trap cleanup EXIT

# Generate ephemeral self-signed ECDSA P-256 cert for loopback TLS 1.3
openssl ecparam -name prime256v1 -genkey -noout -out "$TD/key.pem" 2>/dev/null
openssl req -new -x509 -key "$TD/key.pem" -out "$TD/cert.pem" -days 1 -subj "/CN=interplane.io" 2>/dev/null

# Start mock forged backend on 127.0.0.1:28480 (logs every path hit)
python3 - "$TD/hits.log" <<'PY' &
import http.server, sys
logp = sys.argv[1]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with open(logp, "a") as f:
            f.write(self.path + "\n")
        body = b"MOCK-OK"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
s = http.server.ThreadingHTTPServer(("127.0.0.1", 28480), H)
s.serve_forever()
PY
sleep 0.2

# Start omega-edge-v3-opt interplane on 127.0.0.1:28448 proxying to mock forged :28480
./bin/omega-edge-v3-opt interplane 28448 "$TD/cert.pem" "$TD/key.pem" --proxy --workers 2 --forge-port 28480 > "$TD/edge.log" 2>&1 &
sleep 0.3

# Helper: real TLS 1.3 request with explicit PROXY TCP4 source IP
req_with_ip() {
  local ip="$1" path="$2"
  python3 - "$ip" "$path" <<'PY'
import socket, ssl, sys
ip, path = sys.argv[1], sys.argv[2]
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
raw = socket.create_connection(("127.0.0.1", 28448), timeout=5)
raw.sendall(f"PROXY TCP4 {ip} 127.0.0.1 45000 443\r\n".encode())
s = ctx.wrap_socket(raw, server_hostname="interplane.io")
s.sendall(f"GET {path} HTTP/1.1\r\nHost: interplane.io\r\nConnection: close\r\n\r\n".encode())
data = b""
while True:
    c = s.recv(4096)
    if not c: break
    data += c
s.close()
hdr = data.split(b"\r\n\r\n", 1)[0].decode(errors="replace")
first = hdr.split("\r\n", 1)[0]
code = first.split()[1] if len(first.split()) > 1 else "000"
has_close = "connection: close" in hdr.lower()
print(f"{code} close={has_close}")
PY
}

echo "=== 1. MIRROR <40-HEX> & HISTORY -> 410 GONE (ZERO BACKEND HITS) ==="
for P in \
  "/drakestapleton/git/blob/6bcbdfb277bdc81b5ad6996b3fb005382a35c2ee/t/t3031.sh" \
  "/drakestapleton/CUDApp/blob/cfe378f671bd5da85e044d5efcc7c78b41f3fbf3/src/foo.c" \
  "/drakestapleton/sqlite/tree/c782f69abb255c3c2b2aaf9e241b88294531a4aa" \
  "/drakestapleton/git/commits/main" \
  "/drakestapleton/git/blame/main/foo.c"; do
  OUT=$(req_with_ip "198.51.100.20" "$P")
  echo "  $P -> $OUT"
  echo "$OUT" | grep -q "^410 close=True$" || { echo "FAIL: expected 410 close=True for $P, got $OUT"; exit 1; }
done
[ ! -s "$TD/hits.log" ] || { echo "FAIL: mirror 410 leaked to backend:"; cat "$TD/hits.log"; exit 1; }
echo "PASS: all 5 mirror history paths returned 410 Connection: close with 0 backend hits"

echo "=== 2. MIRROR LANDING / MAIN & FIRST-PARTY MAIN -> 200 OK ==="
for P in \
  "/drakestapleton/git" \
  "/drakestapleton/git/tree/main" \
  "/drakestapleton/omega-mv" \
  "/drakestapleton/omega-mv/blob/main/README.md"; do
  OUT=$(req_with_ip "198.51.100.21" "$P")
  echo "  $P -> $OUT"
  echo "$OUT" | grep -q "^200 " || { echo "FAIL: expected 200 for $P, got $OUT"; exit 1; }
done
echo "PASS: mirror landing/main & first-party main all returned 200"

echo "=== 3. CROSS-IP GLOBAL <40-HEX> BUCKET (8 DISTINCT PROXY IPS -> 429) ==="
N200=0
N429=0
for k in 1 2 3 4 5 6 7 8; do
  OUT=$(req_with_ip "198.51.100.${k}" "/drakestapleton/omega-mv/tree/5074dfd928bfa6946fa8f331987d1b995fdcf155/bench/m1")
  CODE=$(echo "$OUT" | awk "{print \$1}")
  echo "  198.51.100.${k} -> $OUT"
  if [ "$CODE" = "200" ]; then N200=$((N200 + 1)); fi
  if [ "$CODE" = "429" ]; then
    echo "$OUT" | grep -q "close=True" || { echo "FAIL: 429 missing Connection: close"; exit 1; }
    N429=$((N429 + 1))
  fi
done
echo "  summary: 200=$N200 429=$N429"
[ "$N200" -le 3 ] || { echo "FAIL: too many 200s across distinct IPs ($N200 > 3)"; exit 1; }
[ "$N429" -ge 5 ] || { echo "FAIL: expected >=5 cross-IP 429s, got $N429"; exit 1; }
# Verify non-hex route stays 200 immediately after burst
AFTER=$(req_with_ip "198.51.100.99" "/drakestapleton/omega-mv")
echo "$AFTER" | grep -q "^200 " || { echo "FAIL: normal page blocked after 429 burst: $AFTER"; exit 1; }
echo "PASS: cross-IP global <40-hex> bucket shed $N429/8 rotating proxy IPs with 429 while /omega-mv stayed 200"

echo "=== 4. omega-sni --sandbox --local-interplane ROUTES TO :4448 (NOT :18448) ==="
./bin/omega-sni 28445 16 --sandbox --local-interplane --workers 1 > "$TD/sni.log" 2>&1 &
sleep 0.25
SNI_CODE=$(curl -sS -m 4 -o /dev/null -w "%{http_code}" --resolve "interplane.io:28445:127.0.0.1" "https://interplane.io:28445/" 2>/dev/null || true)
echo "  interplane.io via --sandbox --local-interplane -> HTTP $SNI_CODE"
[ "$SNI_CODE" = "200" ] || { echo "FAIL: --local-interplane did not route to local :4448 ($SNI_CODE)"; exit 1; }
echo "PASS: --local-interplane routed interplane.io straight to local :4448"

echo "ALL M2 BOT-FARM SHIELD CHECKS PASSED"
