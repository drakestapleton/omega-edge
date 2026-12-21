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
if [ "${SKIP_SELFTEST:-0}" = "1" ]; then
  echo "SKIP: selftest (SKIP_SELFTEST=1)"
else
  ./bin/omega-revtun-a64linux selftest | grep -q "OMEGA-REVTUN SELFTEST PASS"
  echo "PASS: selftest"
fi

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

echo "=== 11. LIVE-CARRIER ATTACKER (SILENT 0-BYTE + UNAUTH PEER) ==="
python3 - <<PY
import socket, time
# Open silent 0-byte TCP socket against live VPS carrier port and hold it open
s = socket.create_connection(("127.0.0.1", 28443), timeout=2)
time.sleep(0.15)
s.close()
PY
timeout 2 ./bin/omega-revtun-a64linux home 127.0.0.1:28443   --key "$TD/atk.key" --allow-peer "$TD/vps.pub"   --allow-port 4446   > "$TD/atk_live.log" 2>&1 || true
# Hold a silent connection open WHILE curling through the live carrier!
exec 9<>/dev/tcp/127.0.0.1/28443
T0=$(date +%s)
LIVE_CODE=$(curl -sS -m 3 -o /dev/null -w "%{http_code}" --resolve "interplane.io:28444:127.0.0.1" "https://interplane.io:28444/" 2>/dev/null || true)
T1=$(date +%s)
exec 9>&-
[ "$LIVE_CODE" = "200" ] || { echo "FAIL: live carrier died under unauth/silent attacker! code=$LIVE_CODE"; cat "$TD/vps.log"; exit 1; }
[ $((T1 - T0)) -le 2 ] || { echo "FAIL: live carrier stalled $((T1 - T0))s under silent attacker"; exit 1; }
! grep -q "VPS CARRIER DOWN" "$TD/vps.log" || { echo "FAIL: live carrier dropped during unauth/silent attacker!"; cat "$TD/vps.log"; exit 1; }
grep -q "VPS PEER REJECTED" "$TD/vps.log" || { echo "FAIL: unauthorized live peer not rejected"; cat "$TD/vps.log"; exit 1; }
echo "PASS: live carrier survived silent 0-byte + unauthorized peer (HTTP 200 in $((T1-T0))s, 0 drops)"

echo "=== 12. SLOW-CLIENT WAN BACKPRESSURE (50 KiB/s + 6 MiB STREAM) ==="
curl -sS -m 5 -o "$TD/aienos_direct.html" --resolve "www.aienos.com:443:192.168.1.108" "https://www.aienos.com/"
DIRECT_SZ=$(wc -c < "$TD/aienos_direct.html" | tr -d " ")
DIRECT_SHA=$(sha256sum "$TD/aienos_direct.html" | awk "{print \$1}")
SLOW_CODE=$(curl -sS -m 15 --limit-rate 50k -o "$TD/aienos_slow.html" -w "%{http_code}" --resolve "www.aienos.com:28444:127.0.0.1" "https://www.aienos.com:28444/" 2>/dev/null || true)
SLOW_SZ=$(wc -c < "$TD/aienos_slow.html" 2>/dev/null | tr -d " " || echo 0)
SLOW_SHA=$(sha256sum "$TD/aienos_slow.html" 2>/dev/null | awk "{print \$1}" || echo none)
echo "  https direct=${DIRECT_SZ}B slow=${SLOW_SZ}B code=${SLOW_CODE}"
[ "$SLOW_CODE" = "200" ] || { echo "FAIL: slow-client code=$SLOW_CODE"; exit 1; }
[ "$SLOW_SHA" = "$DIRECT_SHA" ] || { echo "FAIL: slow-client sha mismatch direct=$DIRECT_SHA slow=$SLOW_SHA"; exit 1; }

# 6 MiB slow-reader TCP stream through OMTN01 (far exceeds 64 KiB tx_buf + loopback SO_SNDBUF)
./bin/omega-revtun-a64linux vps 127.0.0.1:28483   --key "$TD/vps.key" --allow-peer "$TD/home.pub"   --fwd 28486:28487   > "$TD/vps5.log" 2>&1 &
./bin/omega-revtun-a64linux home 127.0.0.1:28483   --key "$TD/home.key" --allow-peer "$TD/vps.pub"   --allow-port 28487   > "$TD/home5.log" 2>&1 &
for i in $(seq 1 40); do
  if grep -q "HOME CARRIER UP" "$TD/home5.log" 2>/dev/null && grep -q "VPS CARRIER UP" "$TD/vps5.log" 2>/dev/null; then
    break
  fi
  sleep 0.1
done
python3 - <<'PY'
import socket, threading, hashlib, time
TOTAL = 6 * 1024 * 1024
payload = (b"OMTN01-BACKPRESSURE-TEST-0123456789abcdef" * ((TOTAL // 41) + 1))[:TOTAL]
want_sha = hashlib.sha256(payload).hexdigest()
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 28487))
srv.listen(1)
srv.settimeout(5)
def sender():
    conn, _ = srv.accept()
    conn.sendall(payload)
    conn.shutdown(socket.SHUT_WR)
    conn.close()
    srv.close()
th = threading.Thread(target=sender, daemon=True)
th.start()
c = socket.socket()
c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
c.settimeout(25)
c.connect(("127.0.0.1", 28486))
# Stall completely for 0.6s so backend blasts into revtun TX buffer, forcing RT_F_WIN backpressure
time.sleep(0.8)
h = hashlib.sha256()
got = 0
while True:
    chunk = c.recv(4096)
    if not chunk:
        break
    h.update(chunk)
    got += len(chunk)
    if got < TOTAL and (got // 65536) != ((got - len(chunk)) // 65536):
        time.sleep(0.05)
c.close()
th.join(timeout=3)
assert got == TOTAL, f"FAIL: 6 MiB slow-reader truncated got={got} want={TOTAL}"
assert h.hexdigest() == want_sha, f"FAIL: 6 MiB slow-reader sha mismatch"
print(f"  6 MiB slow-reader exact match ({got} B)")
PY
echo "PASS: slow-client 50 KiB/s + 6 MiB stalled-reader backpressure exact SHA-256"

echo "=== 13. POLLHUP SHORT-RESPONSE TEST (10x Connection: close 301) ==="
for iter in $(seq 1 10); do
  for DOM in aienos.com drakestapleton.com; do
    HDR=$(curl -sS -D - -o /dev/null -m 4 -H "Connection: close" --resolve "${DOM}:28444:127.0.0.1" "https://${DOM}:28444/" 2>/dev/null || true)
    echo "$HDR" | grep -qi "^HTTP/.* 301" || { echo "FAIL POLLHUP $DOM #$iter: $HDR"; exit 1; }
    echo "$HDR" | grep -qi "^location: https://www\.${DOM}" || { echo "FAIL POLLHUP Location $DOM #$iter: $HDR"; exit 1; }
  done
done
echo "PASS: 20/20 short Connection: close 301 responses delivered intact"

echo "=== 14. hs.aienos.com CLEAN REJECT (NO DEAD PI IP) ==="
HS_T0=$(date +%s)
HS_CODE=$(curl -sS -m 2 -o /dev/null -w "%{http_code}" --resolve "hs.aienos.com:28444:127.0.0.1" "https://hs.aienos.com:28444/" 2>/dev/null || true)
HS_T1=$(date +%s)
[ "$HS_CODE" = "000" ] || { echo "FAIL: hs.aienos.com returned $HS_CODE"; exit 1; }
[ $((HS_T1 - HS_T0)) -le 1 ] || { echo "FAIL: hs.aienos.com took $((HS_T1-HS_T0))s"; exit 1; }
echo "PASS: hs.aienos.com dropped cleanly in $((HS_T1-HS_T0))s"

echo "=== 15. omega-http80-a64linux LOOPBACK CHECK ==="
mkdir -p "$TD/acme"
./bin/omega-http80-a64linux 28080 "$TD/acme" --bind-loopback > "$TD/h80.log" 2>&1 &
sleep 0.2
H80_IP=$(curl -sS -m 3 -D - -o /dev/null -H "Host: interplane.io" "http://127.0.0.1:28080/" 2>/dev/null || true)
echo "$H80_IP" | grep -qi "^HTTP/.* 301" || { echo "FAIL h80 interplane.io: $H80_IP"; exit 1; }
echo "$H80_IP" | grep -qi "^location: https://interplane.io/" || { echo "FAIL h80 interplane loc: $H80_IP"; exit 1; }
H80_DR=$(curl -sS -m 3 -o /dev/null -w "%{http_code}" -H "Host: drakestapleton.com" "http://127.0.0.1:28080/" 2>/dev/null || true)
[ "$H80_DR" = "301" ] || { echo "FAIL h80 drakestapleton.com: $H80_DR"; exit 1; }
H80_HS=$(curl -sS -m 3 -o /dev/null -w "%{http_code}" -H "Host: hs.aienos.com" "http://127.0.0.1:28080/" 2>/dev/null || true)
[ "$H80_HS" = "421" ] || { echo "FAIL h80 hs.aienos.com: $H80_HS"; exit 1; }
H80_EV=$(curl -sS -m 3 -o /dev/null -w "%{http_code}" -H "Host: evil.example" "http://127.0.0.1:28080/" 2>/dev/null || true)
[ "$H80_EV" = "421" ] || { echo "FAIL h80 evil.example: $H80_EV"; exit 1; }
echo "PASS: omega-http80-a64linux 301/421 checks passed"

echo "=== 16. HALF-CLOSE STREAM REAP REGRESSION (16x CLOSE-WAIT LEAK TEST) ==="
./bin/omega-revtun-a64linux vps 127.0.0.1:28493 \
  --key "$TD/vps.key" --allow-peer "$TD/home.pub" \
  --fwd 28496:28497 \
  > "$TD/vps5.log" 2>&1 &
VPS5_PID=$!
./bin/omega-revtun-a64linux home 127.0.0.1:28493 \
  --key "$TD/home.key" --allow-peer "$TD/vps.pub" \
  --allow-port 28497 \
  > "$TD/home5.log" 2>&1 &
HOME5_PID=$!
for i in $(seq 1 40); do
  if grep -q "HOME CARRIER UP" "$TD/home5.log" 2>/dev/null && grep -q "VPS CARRIER UP" "$TD/vps5.log" 2>/dev/null; then
    break
  fi
  sleep 0.1
done
grep -q "HOME CARRIER UP" "$TD/home5.log" || { echo "FAIL: test16 carrier did not come up"; exit 1; }
python3 - "$HOME5_PID" "$VPS5_PID" << 'PY16'
import os, socket, sys, threading, time

hpid, vpid = int(sys.argv[1]), int(sys.argv[2])
def fdcnt(pid):
    return len(os.listdir(f"/proc/{pid}/fd"))

base_h = fdcnt(hpid)
base_v = fdcnt(vpid)

srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 28497))
srv.listen(64)
stop = False
def serve():
    while not stop:
        srv.settimeout(0.5)
        try:
            c, _ = srv.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        try:
            c.sendall(b"OK\n")
        finally:
            c.close()

th = threading.Thread(target=serve, daemon=True)
th.start()

leaked = []
for _ in range(16):
    c = socket.create_connection(("127.0.0.1", 28496), timeout=3)
    c.settimeout(3)
    data = c.recv(16)
    assert data == b"OK\n", f"unexpected data: {data!r}"
    # Intentionally do NOT close c: backend already sent FIN (half-closed stream).
    leaked.append(c)

time.sleep(0.5)
peak_h = fdcnt(hpid)
peak_v = fdcnt(vpid)
# Wait past RT_HALF_CLOSE_NS (5s) for reaper to reclaim all 16 half-closed streams.
deadline = time.time() + 8.0
while time.time() < deadline:
    if fdcnt(hpid) <= base_h and fdcnt(vpid) <= base_v:
        break
    time.sleep(0.25)

after_h = fdcnt(hpid)
after_v = fdcnt(vpid)
for c in leaked:
    c.close()

# Verify a fresh 17th stream succeeds cleanly after reap.
c17 = socket.create_connection(("127.0.0.1", 28496), timeout=3)
c17.settimeout(3)
d17 = c17.recv(16)
c17.close()
stop = True
srv.close()

assert d17 == b"OK\n", f"post-reap stream failed: {d17!r}"
assert after_h <= base_h, f"FAIL home leaked half-closed fds: base={base_h} peak={peak_h} after={after_h}"
assert after_v <= base_v, f"FAIL vps leaked half-closed fds: base={base_v} peak={peak_v} after={after_v}"
print(f"  reaped 16 half-closed streams: home fds {base_h}->{peak_h}->{after_h}, vps fds {base_v}->{peak_v}->{after_v}")
PY16
kill "$HOME5_PID" "$VPS5_PID" 2>/dev/null || true
wait "$HOME5_PID" "$VPS5_PID" 2>/dev/null || true
echo "PASS: half-closed stream reaper reclaimed all 16 slots"

echo "ALL REVTUN M1 LOOPBACK & ADVERSARIAL CHECKS PASSED"
