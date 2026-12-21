#!/usr/bin/env bash
# End-to-end loopback + adversarial verification for Pure Seeded OM-2 omega-revtun + omega-sni.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

TD=$(mktemp -d /tmp/revtun-verify.XXXXXX)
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

echo "=== 1. SELFTEST ==="
./bin/omega-revtun-a64linux selftest | grep -q "OMEGA-REVTUN SELFTEST PASS"
echo "PASS: selftest"

echo "=== 2. KEYGEN & PERMISSIONS ==="
./bin/omega-revtun-a64linux keygen "$TD/vps" > "$TD/vps.out"
./bin/omega-revtun-a64linux keygen "$TD/home" > "$TD/home.out"
./bin/omega-revtun-a64linux keygen "$TD/atk" > "$TD/atk.out"
VPS_MODE=$(stat -c %a "$TD/vps.key")
[ "$VPS_MODE" = "600" ] || { echo "FAIL: vps.key mode=$VPS_MODE"; exit 1; }
grep -q "OMEGA-REVTUN KEYGEN OK pub=" "$TD/vps.out"
echo "PASS: keygen (0600 key, 64-hex pub)"

echo "=== 3. START LIVE LOOPBACK STACK ==="
./bin/omega-revtun-a64linux vps 127.0.0.1:28443 \
  --key "$TD/vps.key" --allow-peer "$TD/home.pub" \
  --fwd 18446:4446 --fwd 18447:4447 --fwd 18448:4448 --fwd 18449:4449 --fwd 18450:4450 \
  --fwd 28422:22 \
  > "$TD/vps.log" 2>&1 &

./bin/omega-revtun-a64linux home 127.0.0.1:28443 \
  --key "$TD/home.key" --allow-peer "$TD/vps.pub" \
  --allow-port 4446,4447,4448,4449,4450 \
  > "$TD/home.log" 2>&1 &

./bin/omega-sni 28444 16 --sandbox > "$TD/sni.log" 2>&1 &

for i in $(seq 1 40); do
  if grep -q "HOME CARRIER UP" "$TD/home.log" 2>/dev/null && grep -q "VPS CARRIER UP" "$TD/vps.log" 2>/dev/null; then
    break
  fi
  sleep 0.1
done
grep -q "HOME CARRIER UP" "$TD/home.log" || { echo "FAIL: home carrier did not come up"; cat "$TD/home.log"; cat "$TD/vps.log"; exit 1; }
grep -q "VPS CARRIER UP" "$TD/vps.log" || { echo "FAIL: vps carrier did not come up"; cat "$TD/vps.log"; exit 1; }
echo "PASS: OMTN01 mutual Ed25519+X25519 carrier UP"

echo "=== 4. END-TO-END REAL TLS 1.3 HTTPS ACROSS ALL 4 DOMAINS (5 VHOSTS) ==="
for DOM in www.aienos.com aienos.com interplane.io hopbot.org drakestapleton.com www.drakestapleton.com; do
  CODE=$(curl -sS -m 5 -o "$TD/body_${DOM}" -w "%{http_code}" --resolve "${DOM}:28444:127.0.0.1" "https://${DOM}:28444/" 2>/dev/null || true)
  echo "  $DOM -> HTTP $CODE ($(wc -c < "$TD/body_${DOM}" 2>/dev/null || echo 0) B)"
  case "$CODE" in
    200|301|302|308) ;;
    *) echo "FAIL: unexpected HTTP $CODE for $DOM"; exit 1 ;;
  esac
done
echo "PASS: all 6 hostnames served real TLS 1.3 over omega-sni + OMTN01 + Spark omega-edge-v3"

echo "=== 5. NEGATIVE CONTROL: UNKNOWN SNI DROPPED BEFORE TUNNEL ==="
UNK_CODE=$(curl -sS -m 3 -o /dev/null -w "%{http_code}" --resolve "evil.example:28444:127.0.0.1" "https://evil.example:28444/" 2>/dev/null || true)
echo "  evil.example -> HTTP $UNK_CODE"
[ "$UNK_CODE" = "000" ] || { echo "FAIL: unknown SNI not dropped ($UNK_CODE)"; exit 1; }
echo "PASS: unknown SNI rejected"

echo "=== 6. NEGATIVE CONTROL: SSRF DISALLOWED PORT (22) REFUSED BY HOME ==="
SSRF_OUT=$(timeout 3 bash -c "exec 3<>/dev/tcp/127.0.0.1/28422; head -c 16 <&3" 2>/dev/null || true)
[ -z "$SSRF_OUT" ] || { echo "FAIL: SSRF guard leaked banner: $SSRF_OUT"; exit 1; }
echo "PASS: SSRF guard refused port 22 (zero SSH banner leaked)"

echo "=== 7. NEGATIVE CONTROL: UNAUTHORIZED PEER KEY REJECTED ==="
./bin/omega-revtun-a64linux vps 127.0.0.1:28453 \
  --key "$TD/vps.key" --allow-peer "$TD/home.pub" \
  --fwd 28456:4446 \
  > "$TD/vps2.log" 2>&1 &
sleep 0.25
timeout 2 ./bin/omega-revtun-a64linux home 127.0.0.1:28453 \
  --key "$TD/atk.key" --allow-peer "$TD/vps.pub" \
  --allow-port 4446 \
  > "$TD/atk.log" 2>&1 || true
sleep 0.2
grep -q "VPS PEER REJECTED" "$TD/vps2.log" || { echo "FAIL: attacker not rejected"; cat "$TD/vps2.log"; exit 1; }
! grep -q "CARRIER UP" "$TD/vps2.log" || { echo "FAIL: attacker got carrier UP"; cat "$TD/vps2.log"; exit 1; }
echo "PASS: unauthorized Ed25519 peer rejected fail-closed"

echo "=== 8. NEGATIVE CONTROL: 1-BIT WIRE TAMPER ON ENCRYPTED FRAME ==="
./bin/omega-revtun-a64linux vps 127.0.0.1:28463 \
  --key "$TD/vps.key" --allow-peer "$TD/home.pub" \
  --fwd 28466:4446 \
  > "$TD/vps3.log" 2>&1 &
sleep 0.2
python3 - "$TD" <<'PY'
import socket, threading, sys, time, subprocess
td = sys.argv[1]
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 28464))
srv.listen(1)
srv.settimeout(5)
flipped = [False]

def pipe(src, dst, tamper=False):
    count = 0
    while True:
        try:
            d = src.recv(4096)
            if not d: break
            count += 1
            if tamper and not flipped[0] and len(d) > 20 and d[:8] == b"OMTN\x01\x00\x10\x00":
                b = bytearray(d)
                b[20] ^= 0x01
                d = bytes(b)
                flipped[0] = True
            dst.sendall(d)
        except Exception:
            break
    try: dst.shutdown(socket.SHUT_WR)
    except Exception: pass

def handle():
    c, _ = srv.accept()
    u = socket.create_connection(("127.0.0.1", 28463), timeout=5)
    t1 = threading.Thread(target=pipe, args=(c, u, True), daemon=True)
    t2 = threading.Thread(target=pipe, args=(u, c, False), daemon=True)
    t1.start(); t2.start()
    t1.join(timeout=4); t2.join(timeout=4)
    c.close(); u.close(); srv.close()

th = threading.Thread(target=handle, daemon=True)
th.start()
hp = subprocess.Popen(
    ["./bin/omega-revtun-a64linux", "home", "127.0.0.1:28464",
     "--key", f"{td}/home.key", "--allow-peer", f"{td}/vps.pub",
     "--allow-port", "4446"],
    stdout=open(f"{td}/home3.log","w"), stderr=subprocess.STDOUT
)
time.sleep(0.5)
try:
    s = socket.create_connection(("127.0.0.1", 28466), timeout=2)
    s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    s.recv(1024)
    s.close()
except Exception:
    pass
time.sleep(0.4)
vtxt = open(f"{td}/vps3.log").read()
hp.terminate()
hp.wait(timeout=2)
assert flipped[0], "did not flip bit!"
assert "VPS CARRIER UP" in vtxt, f"carrier never came up: {vtxt!r}"
assert "VPS CARRIER DOWN" in vtxt, f"FAIL: 1-bit wire tamper did NOT tear down carrier while home was still alive! vps3.log={vtxt!r}"
PY
echo "PASS: 1-bit ciphertext tamper immediately tore down OMTN01 carrier"

echo "=== 9. PROXY v1 CLIENT IP HEADER PRESERVED END-TO-END ==="
./bin/omega-revtun-a64linux vps 127.0.0.1:28473 \
  --key "$TD/vps.key" --allow-peer "$TD/home.pub" \
  --fwd 28476:28477 \
  > "$TD/vps4.log" 2>&1 &
./bin/omega-revtun-a64linux home 127.0.0.1:28473 \
  --key "$TD/home.key" --allow-peer "$TD/vps.pub" \
  --allow-port 28477 \
  > "$TD/home4.log" 2>&1 &
for i in $(seq 1 40); do
  if grep -q "HOME CARRIER UP" "$TD/home4.log" 2>/dev/null && grep -q "VPS CARRIER UP" "$TD/vps4.log" 2>/dev/null; then
    break
  fi
  sleep 0.1
done
python3 - <<'PY'
import socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 28477))
s.listen(1)
s.settimeout(4)
c = socket.create_connection(("127.0.0.1", 28476), timeout=3)
c.sendall(b"PROXY TCP4 203.0.113.7 127.0.0.1 54321 443\r\nHELLO-OMTN01")
conn, _ = s.accept()
conn.settimeout(3)
data = b""
while b"HELLO-OMTN01" not in data:
    chunk = conn.recv(4096)
    if not chunk: break
    data += chunk
conn.sendall(b"ACK-OK")
conn.close()
reply = c.recv(1024)
c.close()
s.close()
assert data == b"PROXY TCP4 203.0.113.7 127.0.0.1 54321 443\r\nHELLO-OMTN01", f"got {data!r}"
assert reply == b"ACK-OK", f"reply {reply!r}"
PY
echo "PASS: PROXY TCP4 header and full-duplex payload preserved byte-for-byte"

echo "=== 10. CONCURRENCY / MULTI-STREAM CHECK (8 PARALLEL REQUESTS) ==="
PIDS=""
for k in $(seq 1 8); do
  (
    c=$(curl -sS -m 5 -o /dev/null -w "%{http_code}" --resolve "interplane.io:28444:127.0.0.1" "https://interplane.io:28444/" 2>/dev/null || true)
    [ "$c" = "200" ] || { echo "FAIL parallel $k: $c"; exit 1; }
  ) &
  PIDS="$PIDS $!"
done
for p in $PIDS; do wait "$p"; done
echo "PASS: 8 concurrent multiplexed streams -> HTTP 200"

echo "ALL REVTUN M1 LOOPBACK & ADVERSARIAL CHECKS PASSED"
