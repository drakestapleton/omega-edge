#!/usr/bin/env bash
# Reproducible security & TLS 1.3 cipher-parity verification gate for omega-edge.
# Generates an ephemeral ECDSA P-256 SAN cert in a temp dir (zero committed keys/certs),
# spins up omega-edge-v3-opt and omega-sni on isolated loopback sandbox ports, and
# verifies O_NOFOLLOW symlink containment, Trap-4 guards, TLS 1.2 refusal, unknown SNI
# refusal, HTTP request smuggling rejection, and 3/3 TLS 1.3 cipher SHA-256 parity.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
EDGE_OPT="${EDGE_OPT:-$ROOT/bin/omega-edge-v3-opt}"
SNI_OPT="${SNI_OPT:-$ROOT/bin/omega-sni}"
ECDSA_TEST="${ECDSA_TEST:-$ROOT/bin/ecdsa-sign-test}"

if [ ! -x "$EDGE_OPT" ] || [ ! -x "$SNI_OPT" ]; then
  echo "ERROR: Built binaries missing. Run 'bash scripts/build.sh' first on Linux AArch64." >&2
  exit 2
fi

TMPDIR_WORK="$(mktemp -d "${TMPDIR:-/tmp}/omega-edge-sec.XXXXXX")"
PIDS=()

cleanup() {
  for p in "${PIDS[@]:-}"; do
    if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then
      kill "$p" 2>/dev/null || true
    fi
  done
  sleep 0.3
  for p in "${PIDS[@]:-}"; do
    if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then
      kill -9 "$p" 2>/dev/null || true
    fi
  done
  rm -rf "$TMPDIR_WORK"
}
trap cleanup EXIT

# 1. Generate ephemeral self-signed ECDSA P-256 SAN cert (never committed)
CERT="$TMPDIR_WORK/ephemeral-san.crt"
KEY="$TMPDIR_WORK/ephemeral-san.key"
openssl ecparam -name prime256v1 -genkey -noout -out "$KEY" 2>/dev/null
chmod 600 "$KEY"
openssl req -new -x509 -key "$KEY" -out "$CERT" -days 1 \
  -subj "/CN=omega-edge-ephemeral-test" \
  -addext "subjectAltName=DNS:hopbot.org,DNS:www.hopbot.org,DNS:interplane.io,DNS:www.interplane.io,DNS:www.aienos.com,DNS:aienos.com,DNS:localhost,IP:127.0.0.1" \
  2>/dev/null

# 2. Optional RFC 6979 ECDSA KAT check
if [ -x "$ECDSA_TEST" ]; then
  echo "=== RFC 6979 P-256 ECDSA KAT ==="
  "$ECDSA_TEST"
fi

# 3. Create temp docroot with real files + leaf/intermediate/index symlink traps
DOCROOT="$TMPDIR_WORK/docroot"
mkdir -p "$DOCROOT/realdir/sub" "$DOCROOT/idx_sym_dir"
printf 'hello-omega-edge-ok\n' > "$DOCROOT/ok.txt"
printf 'sub-ok\n' > "$DOCROOT/realdir/sub/index.html"
python3 -c 'import os; open(os.sys.argv[1], "wb").write((b"OMEGA-EDGE-TLS13-FIXTURE-LINE-0123456789abcdef\n" * 1230)[:57703])' "$DOCROOT/index.html"
ln -s /etc/hostname "$DOCROOT/leaf_sym.txt"
ln -s /etc "$DOCROOT/symdir"
ln -s /etc "$DOCROOT/realdir/deep_sym"
ln -s /etc/hostname "$DOCROOT/idx_sym_dir/index.html"

# 4. Launch isolated loopback listeners (direct: 18560; chained: omega-sni 18443 -> hopbot 18449)
"$EDGE_OPT" hopbot 18560 "$CERT" "$KEY" --no-proxy --bench --workers 2 "$DOCROOT" >/dev/null 2>&1 &
PIDS+=($!)
"$EDGE_OPT" hopbot 18449 "$CERT" "$KEY" --proxy --bench --workers 2 "$DOCROOT" >/dev/null 2>&1 &
PIDS+=($!)
"$SNI_OPT" 18443 1024 --sandbox --workers 2 >/dev/null 2>&1 &
PIDS+=($!)

# 5. Execute complete security & 3-cipher parity verification battery
python3 - "$CERT" "$DOCROOT/index.html" <<'PY'
import hashlib, socket, ssl, subprocess, sys, time

crt, fixture_path = sys.argv[1], sys.argv[2]
with open(fixture_path, "rb") as f:
    fix_bytes = f.read()
fix_len = len(fix_bytes)
fix_sha = hashlib.sha256(fix_bytes).hexdigest()

results = []
def record(name, ok, detail):
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {detail}", flush=True)
    results.append((name, ok, detail))

def wait_port(port, timeout=5.0):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.2)
            s.close()
            return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"Port {port} did not open")

for pt in (18560, 18449, 18443):
    wait_port(pt)

def tls_raw(port, sni, raw_req, min_v=ssl.TLSVersion.TLSv1_3, max_v=ssl.TLSVersion.TLSv1_3):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = min_v
    ctx.maximum_version = max_v
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    s = socket.create_connection(("127.0.0.1", port), timeout=5.0)
    try:
        ss = ctx.wrap_socket(s, server_hostname=sni)
        ss.settimeout(5.0)
        ss.sendall(raw_req)
        chunks = []
        while True:
            try:
                b = ss.recv(65536)
                if not b:
                    break
                chunks.append(b)
                joined = b"".join(chunks)
                sep = joined.find(b"\r\n\r\n")
                if sep >= 0:
                    hdr = joined[:sep].decode("latin-1", "replace")
                    cl = None
                    for ln in hdr.split("\r\n")[1:]:
                        if ln.lower().startswith("content-length:"):
                            cl = int(ln.split(":", 1)[1].strip())
                    if cl is not None and len(joined) - (sep + 4) >= cl:
                        break
            except socket.timeout:
                break
        return b"".join(chunks)
    finally:
        try:
            s.close()
        except Exception:
            pass

def status_of(resp):
    if not resp:
        return 0
    parts = resp.split(b"\r\n", 1)[0].decode("latin-1", "replace").split()
    return int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else -1

def body_of(resp):
    sep = resp.find(b"\r\n\r\n")
    return resp[sep + 4:] if sep >= 0 else b""

# 1. O_NOFOLLOW leaf & intermediate symlink containment (10 cases)
sym_cases = [
    ("/ok.txt", {200}, b"hello-omega-edge-ok\n"),
    ("/realdir/sub/", {200}, b"sub-ok\n"),
    ("/leaf_sym.txt", {403}, None),
    ("/symdir/hostname", {403}, None),
    ("/symdir/", {403}, None),
    ("/symdir", {403}, None),
    ("//symdir//hostname", {403}, None),
    ("/realdir/deep_sym/hostname", {403}, None),
    ("/idx_sym_dir/", {403}, None),
    ("/idx_sym_dir", {403}, None),
]
for path, allowed, exp_body in sym_cases:
    resp = tls_raw(18560, "hopbot.org", f"GET {path} HTTP/1.1\r\nHost: hopbot.org\r\nConnection: close\r\n\r\n".encode())
    code, body = status_of(resp), body_of(resp)
    record(f"symlink:{path}", code in allowed and (exp_body is None or body == exp_body), f"status={code} bytes={len(body)}")

# 2. Trap-4 loop-bound guards (3 cases)
for name, path, allowed in [
    ("long_seg_300", "/" + ("x" * 300), {400, 403, 404, 414}),
    ("deep_70_segs", "/" + "/".join(["a"] * 70), {302, 400, 403, 404}),
    ("long_uri_1100", "/" + ("a" * 1100), {400, 403, 404, 414}),
]:
    resp = tls_raw(18560, "hopbot.org", f"GET {path} HTTP/1.1\r\nHost: hopbot.org\r\nConnection: close\r\n\r\n".encode())
    code = status_of(resp)
    record(f"trap4:{name}", code in allowed, f"status={code}")

# 3. TLS 1.2 refusal (direct + chained via omega-sni)
for label, port in [("direct_edge", 18560), ("chained_sni", 18443)]:
    try:
        tls_raw(port, "hopbot.org", b"GET / HTTP/1.1\r\nHost: hopbot.org\r\nConnection: close\r\n\r\n",
                min_v=ssl.TLSVersion.TLSv1_2, max_v=ssl.TLSVersion.TLSv1_2)
        record(f"tls12_refused:{label}", False, "UNEXPECTED_SUCCESS")
    except Exception as e:
        record(f"tls12_refused:{label}", True, f"refused ({type(e).__name__})")

# 4. Unknown SNI refusal (omega-sni + direct)
for label, port in [("omega_sni", 18443), ("direct_edge", 18560)]:
    try:
        resp = tls_raw(port, "evil.example.com", b"GET / HTTP/1.1\r\nHost: evil.example.com\r\nConnection: close\r\n\r\n")
        code = status_of(resp)
        record(f"unknown_sni:{label}", code in (400, 403, 421), f"status={code}")
    except Exception as e:
        record(f"unknown_sni:{label}", True, f"tls_refused ({type(e).__name__})")

# 5. HTTP request smuggling & traversal (8 cases)
for name, raw, allowed in [
    ("cl_te", b"POST / HTTP/1.1\r\nHost: hopbot.org\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n", {400}),
    ("te_cl", b"POST / HTTP/1.1\r\nHost: hopbot.org\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\nConnection: close\r\n\r\n0\r\n\r\n", {400}),
    ("dup_cl", b"POST / HTTP/1.1\r\nHost: hopbot.org\r\nContent-Length: 5\r\nContent-Length: 6\r\nConnection: close\r\n\r\nhello", {400}),
    ("get_te", b"GET / HTTP/1.1\r\nHost: hopbot.org\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n", {400}),
    ("dotdot_traversal", b"GET /../etc/passwd HTTP/1.1\r\nHost: hopbot.org\r\nConnection: close\r\n\r\n", {400, 403}),
    ("missing_host_h11", b"GET /ok.txt HTTP/1.1\r\nConnection: close\r\n\r\n", {400}),
    ("dup_host_h11", b"GET /ok.txt HTTP/1.1\r\nHost: hopbot.org\r\nHost: evil.example.com\r\nConnection: close\r\n\r\n", {400}),
    ("bad_req_line", b"BADLINE\r\nHost: hopbot.org\r\n\r\n", {400}),
]:
    code = status_of(tls_raw(18560, "hopbot.org", raw))
    record(f"smuggling:{name}", code in allowed, f"status={code}")

# 6. 3/3 TLS 1.3 cipher SHA-256 parity through chained omega-sni -> omega-edge-v3-opt
for cs in ("TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"):
    r = subprocess.run(
        ["curl", "-sS", "--tlsv1.3", "--tls13-ciphers", cs, "--cacert", crt,
         "--resolve", "hopbot.org:18443:127.0.0.1", "https://hopbot.org:18443/"],
        capture_output=True, timeout=10,
    )
    got_sha = hashlib.sha256(r.stdout).hexdigest()
    ok = (r.returncode == 0 and len(r.stdout) == fix_len and got_sha == fix_sha)
    record(f"parity:chained:{cs}", ok, f"rc={r.returncode} bytes={len(r.stdout)}/{fix_len} sha={got_sha[:16]}")

passed = sum(1 for _, ok, _ in results if ok)
total = len(results)
print(f"\nSUMMARY: {passed}/{total} PASS")
sys.exit(0 if passed == total else 1)
PY
