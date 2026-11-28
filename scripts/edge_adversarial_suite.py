#!/usr/bin/env python3
"""
edge_adversarial_suite.py — Zero-dependency pure-Python 3 stdlib adversarial
protocol, smuggling, slot-exhaustion, and Lane 2 upstream-resilience suite
for pure seeded-OM-2 omega-edge + omega-sni on Raspberry Pi 5.
"""

import argparse
import hashlib
import hmac
import http.server
import json
import os
import random
import signal
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import threading
import time
from typing import Dict, List, Optional, Tuple


# ===========================================================================
# Pure-Python X25519 + HKDF-SHA256 + ChaCha20-Poly1305 (RFC 7748 / 8439 / 8446)
# Zero third-party crypto dependencies; gives byte-level wire control.
# ===========================================================================

_P25519 = (1 << 255) - 19
_A24 = 121665


def _cswap(swap: int, x2: int, x3: int) -> Tuple[int, int]:
    dummy = swap * ((x2 ^ x3) & ((1 << 256) - 1))
    return x2 ^ dummy, x3 ^ dummy


def x25519_scalarmult(k_bytes: bytes, u_bytes: bytes) -> bytes:
    k_list = list(k_bytes)
    k_list[0] &= 248
    k_list[31] &= 127
    k_list[31] |= 64
    k = int.from_bytes(bytes(k_list), "little")

    u_list = list(u_bytes)
    u_list[31] &= 127
    u = int.from_bytes(bytes(u_list), "little") % _P25519

    x1 = u
    x2, z2 = 1, 0
    x3, z3 = u, 1
    swap = 0
    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        x2, x3 = _cswap(swap, x2, x3)
        z2, z3 = _cswap(swap, z2, z3)
        swap = kt

        A = (x2 + z2) % _P25519
        AA = (A * A) % _P25519
        B = (x2 - z2) % _P25519
        BB = (B * B) % _P25519
        E = (AA - BB) % _P25519
        C = (x3 + z3) % _P25519
        D = (x3 - z3) % _P25519
        DA = (D * A) % _P25519
        CB = (C * B) % _P25519
        x3 = pow((DA + CB) % _P25519, 2, _P25519)
        z3 = (x1 * pow((DA - CB) % _P25519, 2, _P25519)) % _P25519
        x2 = (AA * BB) % _P25519
        z2 = (E * ((AA + _A24 * E) % _P25519)) % _P25519

    x2, x3 = _cswap(swap, x2, x3)
    z2, z3 = _cswap(swap, z2, z3)
    res = (x2 * pow(z2, _P25519 - 2, _P25519)) % _P25519
    return res.to_bytes(32, "little")


def x25519_keypair() -> Tuple[bytes, bytes]:
    sk = os.urandom(32)
    pk = x25519_scalarmult(sk, b"\x09" + b"\x00" * 31)
    return sk, pk


def _rotl32(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _quarter_round(x: List[int], a: int, b: int, c: int, d: int) -> None:
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = _rotl32(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = _rotl32(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = _rotl32(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = _rotl32(x[b] ^ x[c], 7)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    constants = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)
    state = list(constants) + list(struct.unpack("<8I", key)) + [counter & 0xFFFFFFFF] + list(struct.unpack("<3I", nonce))
    working = list(state)
    for _ in range(10):
        _quarter_round(working, 0, 4, 8, 12)
        _quarter_round(working, 1, 5, 9, 13)
        _quarter_round(working, 2, 6, 10, 14)
        _quarter_round(working, 3, 7, 11, 15)
        _quarter_round(working, 0, 5, 10, 15)
        _quarter_round(working, 1, 6, 11, 12)
        _quarter_round(working, 2, 7, 8, 13)
        _quarter_round(working, 3, 4, 9, 14)
    out = [(working[i] + state[i]) & 0xFFFFFFFF for i in range(16)]
    return struct.pack("<16I", *out)


def chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    out = bytearray()
    for off in range(0, len(data), 64):
        ks = chacha20_block(key, counter + (off // 64), nonce)
        blk = data[off : off + 64]
        out.extend(b ^ k for b, k in zip(blk, ks))
    return bytes(out)


def poly1305_mac(key32: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(key32[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key32[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for off in range(0, len(msg), 16):
        blk = msg[off : off + 16]
        n = int.from_bytes(blk + b"\x01", "little")
        acc = ((acc + n) * r) % p
    return ((acc + s) % (1 << 128)).to_bytes(16, "little")


def _pad16(n: int) -> bytes:
    rem = n % 16
    return b"" if rem == 0 else b"\x00" * (16 - rem)


def aead_chacha20_poly1305_seal(key: bytes, nonce: bytes, aad: bytes, pt: bytes) -> bytes:
    otk = chacha20_block(key, 0, nonce)[:32]
    ct = chacha20_xor(key, 1, nonce, pt)
    mac_data = aad + _pad16(len(aad)) + ct + _pad16(len(ct)) + struct.pack("<QQ", len(aad), len(ct))
    return ct + poly1305_mac(otk, mac_data)


def aead_chacha20_poly1305_open(key: bytes, nonce: bytes, aad: bytes, ct_tag: bytes) -> Optional[bytes]:
    if len(ct_tag) < 16:
        return None
    ct, tag = ct_tag[:-16], ct_tag[-16:]
    otk = chacha20_block(key, 0, nonce)[:32]
    mac_data = aad + _pad16(len(aad)) + ct + _pad16(len(ct)) + struct.pack("<QQ", len(aad), len(ct))
    if not hmac.compare_digest(poly1305_mac(otk, mac_data), tag):
        return None
    return chacha20_xor(key, 1, nonce, ct)


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand_label(secret: bytes, label: str, ctx: bytes, length: int) -> bytes:
    full_label = b"tls13 " + label.encode("ascii")
    hkdf_label = struct.pack(">H", length) + bytes([len(full_label)]) + full_label + bytes([len(ctx)]) + ctx
    t = b""
    okm = b""
    c = 1
    while len(okm) < length:
        t = hmac.new(secret, t + hkdf_label + bytes([c]), hashlib.sha256).digest()
        okm += t
        c += 1
    return okm[:length]


def tls_nonce(iv: bytes, seq: int) -> bytes:
    seq_b = seq.to_bytes(12, "big")
    return bytes(a ^ b for a, b in zip(iv, seq_b))


# ===========================================================================
# Grammar Builder for TLS 1.3 ClientHello & Records
# ===========================================================================

def ext_tlv(etype: int, body: bytes) -> bytes:
    return struct.pack(">HH", etype, len(body)) + body


def ext_sni(names: List[Tuple[int, bytes]]) -> bytes:
    lst = b"".join(struct.pack(">BH", nt, len(nm)) + nm for nt, nm in names)
    return ext_tlv(0, struct.pack(">H", len(lst)) + lst)


def ext_supported_versions(versions: List[int]) -> bytes:
    b = b"".join(struct.pack(">H", v) for v in versions)
    return ext_tlv(43, bytes([len(b)]) + b)


def ext_key_share(entries: List[Tuple[int, bytes]]) -> bytes:
    b = b"".join(struct.pack(">HH", grp, len(pub)) + pub for grp, pub in entries)
    return ext_tlv(51, struct.pack(">H", len(b)) + b)


def ext_alpn(protos: List[bytes]) -> bytes:
    b = b"".join(bytes([len(p)]) + p for p in protos)
    return ext_tlv(16, struct.pack(">H", len(b)) + b)


def ext_sig_algs() -> bytes:
    algs = [0x0403, 0x0804, 0x0401]
    b = b"".join(struct.pack(">H", a) for a in algs)
    return ext_tlv(13, struct.pack(">H", len(b)) + b)


def build_client_hello(
    sni: Optional[bytes] = b"hopbot.org",
    ciphers: Optional[List[int]] = None,
    versions: Optional[List[int]] = None,
    key_shares: Optional[List[Tuple[int, bytes]]] = None,
    alpn: Optional[List[bytes]] = None,
    extra_exts: Optional[List[bytes]] = None,
    legacy_ver: Tuple[int, int] = (3, 3),
    rec_ver: Tuple[int, int] = (3, 1),
    sid: Optional[bytes] = None,
    comp_methods: bytes = b"\x00",
    omit_ext_block: bool = False,
    trailing_ext_bytes: bytes = b"",
    trailing_ch_bytes: bytes = b"",
    hs_type: int = 1,
    rec_type: int = 22,
    raw_sni_body: Optional[bytes] = None,
    override_rlen: Optional[int] = None,
) -> bytes:
    if ciphers is None:
        ciphers = [0x1303]  # TLS_CHACHA20_POLY1305_SHA256
    if versions is None:
        versions = [0x0304]
    if key_shares is None:
        _, pk = x25519_keypair()
        key_shares = [(29, pk)]
    if sid is None:
        sid = os.urandom(32)

    exts = bytearray()
    if raw_sni_body is not None:
        exts += ext_tlv(0, raw_sni_body)
    elif sni is not None:
        exts += ext_sni([(0, sni)])
    if versions is not None:
        exts += ext_supported_versions(versions)
    if key_shares is not None:
        exts += ext_key_share(key_shares)
    if alpn is not None:
        exts += ext_alpn(alpn)
    exts += ext_sig_algs()
    if extra_exts:
        for e in extra_exts:
            exts += e
    exts += trailing_ext_bytes

    body = bytearray()
    body += bytes(legacy_ver)
    body += os.urandom(32)
    body += bytes([len(sid)]) + sid
    cs_bytes = b"".join(struct.pack(">H", c) for c in ciphers)
    body += struct.pack(">H", len(cs_bytes)) + cs_bytes
    body += bytes([len(comp_methods)]) + comp_methods
    if not omit_ext_block:
        body += struct.pack(">H", len(exts)) + exts
    body += trailing_ch_bytes

    hs = bytes([hs_type]) + len(body).to_bytes(3, "big") + bytes(body)
    rlen = override_rlen if override_rlen is not None else len(hs)
    return bytes([rec_type, rec_ver[0], rec_ver[1]]) + struct.pack(">H", rlen) + hs


class MiniTLS13Client:
    """Minimal raw-wire TLS 1.3 client (ChaCha20-Poly1305) for hostile post-HS probes."""

    def __init__(self, host: str, port: int, sni: str, timeout: float = 5.0):
        self.host = host
        self.port = port
        self.sni = sni
        self.timeout = timeout
        self.sock: Optional[socket.socket] = None
        self.buf = bytearray()
        self.c_wkey = b""
        self.c_wiv = b""
        self.c_wseq = 0
        self.s_rkey = b""
        self.s_riv = b""
        self.s_rseq = 0

    def _recv_exact(self, n: int) -> bytes:
        assert self.sock is not None
        while len(self.buf) < n:
            chunk = self.sock.recv(16384)
            if not chunk:
                raise EOFError("EOF while reading TLS record")
            self.buf.extend(chunk)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def recv_raw_record(self) -> Tuple[int, bytes, bytes]:
        hdr = self._recv_exact(5)
        rlen = struct.unpack(">H", hdr[3:5])[0]
        body = self._recv_exact(rlen)
        return hdr[0], hdr, body

    def recv_decrypted_record(self) -> Tuple[int, bytes]:
        while True:
            rty, hdr, body = self.recv_raw_record()
            if rty == 20:
                continue
            if rty == 21:
                return 21, body
            if rty != 23:
                raise ValueError(f"unexpected outer record type {rty}")
            pt = aead_chacha20_poly1305_open(self.s_rkey, tls_nonce(self.s_riv, self.s_rseq), hdr, body)
            if pt is None:
                raise ValueError("bad server AEAD tag")
            self.s_rseq += 1
            endp = len(pt)
            while endp > 0 and pt[endp - 1] == 0:
                endp -= 1
            if endp == 0:
                raise ValueError("missing inner content type")
            return pt[endp - 1], pt[: endp - 1]

    def send_encrypted(self, inner_type: int, payload: bytes, flip_tag: bool = False) -> None:
        assert self.sock is not None
        inner = payload + bytes([inner_type])
        outlen = len(inner) + 16
        hdr = bytes([23, 3, 3]) + struct.pack(">H", outlen)
        ct_tag = bytearray(aead_chacha20_poly1305_seal(self.c_wkey, tls_nonce(self.c_wiv, self.c_wseq), hdr, inner))
        if flip_tag:
            ct_tag[-1] ^= 0x01
        self.c_wseq += 1
        self.sock.sendall(hdr + bytes(ct_tag))

    def connect_partial_ch(self) -> bytes:
        """Connect, send ClientHello, read ServerHello, derive HS keys, return c_fin payload."""
        self.sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        self.sock.settimeout(self.timeout)
        sk, pk = x25519_keypair()
        ch_rec = build_client_hello(
            sni=self.sni.encode("ascii"),
            ciphers=[0x1303],
            versions=[0x0304],
            key_shares=[(29, pk)],
            alpn=[b"http/1.1"],
        )
        ch_hs = ch_rec[5:]
        self.sock.sendall(ch_rec)

        rty, _, sh_body = self.recv_raw_record()
        if rty != 22 or sh_body[0] != 2:
            raise ValueError(f"expected ServerHello, got rty={rty}")

        # Parse ServerHello key_share (ext 51)
        p = 38
        sidlen = sh_body[p]
        p += 1 + sidlen + 3  # cipher(2) + comp(1)
        extlen = struct.unpack(">H", sh_body[p : p + 2])[0]
        p += 2
        ext_end = p + extlen
        sxpub = None
        while p + 4 <= ext_end:
            et, el = struct.unpack(">HH", sh_body[p : p + 4])
            p += 4
            if et == 51:
                grp, kl = struct.unpack(">HH", sh_body[p : p + 4])
                if grp == 29 and kl == 32:
                    sxpub = sh_body[p + 4 : p + 4 + 32]
            p += el
        if sxpub is None:
            raise ValueError("ServerHello missing X25519 key_share")

        shared = x25519_scalarmult(sk, sxpub)
        tr = hashlib.sha256(ch_hs + sh_body).digest()
        early = hkdf_extract(b"\x00" * 32, b"\x00" * 32)
        derived = hkdf_expand_label(early, "derived", hashlib.sha256(b"").digest(), 32)
        hs_sec = hkdf_extract(derived, shared)
        c_hts = hkdf_expand_label(hs_sec, "c hs traffic", tr, 32)
        s_hts = hkdf_expand_label(hs_sec, "s hs traffic", tr, 32)

        self.c_wkey = hkdf_expand_label(c_hts, "key", b"", 16 + 16)
        self.c_wiv = hkdf_expand_label(c_hts, "iv", b"", 12)
        self.c_wseq = 0
        self.s_rkey = hkdf_expand_label(s_hts, "key", b"", 16 + 16)
        self.s_riv = hkdf_expand_label(s_hts, "iv", b"", 12)
        self.s_rseq = 0

        # Read encrypted EE, Cert, CV, SFin
        hs_buf = bytearray()
        tr_hasher = hashlib.sha256(ch_hs + sh_body)
        got_sfin = False
        while not got_sfin:
            ity, pt = self.recv_decrypted_record()
            if ity == 21:
                raise ValueError(f"server alert {list(pt)}")
            if ity != 22:
                raise ValueError(f"expected handshake inner rec, got {ity}")
            hs_buf.extend(pt)
            while len(hs_buf) >= 4:
                ht = hs_buf[0]
                hl = int.from_bytes(hs_buf[1:4], "big")
                if len(hs_buf) < 4 + hl:
                    break
                msg = bytes(hs_buf[: 4 + hl])
                del hs_buf[: 4 + hl]
                tr_hasher.update(msg)
                if ht == 20:
                    got_sfin = True
                    break

        th_fin = tr_hasher.digest()
        master = hkdf_extract(hkdf_expand_label(hs_sec, "derived", hashlib.sha256(b"").digest(), 32), b"\x00" * 32)
        c_ap = hkdf_expand_label(master, "c ap traffic", th_fin, 32)
        s_ap = hkdf_expand_label(master, "s ap traffic", th_fin, 32)
        fk_c = hkdf_expand_label(c_hts, "finished", b"", 32)
        cfin_vd = hmac.new(fk_c, th_fin, hashlib.sha256).digest()
        cfin_msg = b"\x14\x00\x00\x20" + cfin_vd
        self._pending_cap = (c_ap, s_ap)
        return cfin_msg

    def complete_handshake(self) -> None:
        cfin_msg = self.connect_partial_ch()
        self.send_encrypted(22, cfin_msg)
        c_ap, s_ap = self._pending_cap
        self.c_wkey = hkdf_expand_label(c_ap, "key", b"", 32)
        self.c_wiv = hkdf_expand_label(c_ap, "iv", b"", 12)
        self.c_wseq = 0
        self.s_rkey = hkdf_expand_label(s_ap, "key", b"", 32)
        self.s_riv = hkdf_expand_label(s_ap, "iv", b"", 12)
        self.s_rseq = 0

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None


# ===========================================================================
# Controllable Mock Upstream (Lane 2 Chaos & Resilience Verification)
# ===========================================================================

class MockUpstreamState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.mode = "healthy"
        self.flaky_armed = True
        self.total_conns = 0
        self.reqs_200 = 0
        self.actions: Dict[str, int] = {}

    def set_mode(self, m: str) -> None:
        with self.lock:
            self.mode = m
            if m == "flaky_once":
                self.flaky_armed = True

    def next_action(self) -> str:
        with self.lock:
            self.total_conns += 1
            m = self.mode
            if m == "flaky_once":
                if self.flaky_armed:
                    self.flaky_armed = False
                    act = "rst_before_hdr"
                else:
                    act = "healthy"
            else:
                act = m
            self.actions[act] = self.actions.get(act, 0) + 1
            return act

    def inc_200(self) -> None:
        with self.lock:
            self.reqs_200 += 1

    def snapshot(self) -> dict:
        with self.lock:
            return {
                "mode": self.mode,
                "flaky_armed": self.flaky_armed,
                "total_conns": self.total_conns,
                "reqs_200": self.reqs_200,
                "actions": dict(self.actions),
            }


def run_mock_upstream(port: int, ctrl_port: int, pidfile: str = "") -> int:
    state = MockUpstreamState()

    def handle_upstream_conn(conn: socket.socket) -> None:
        act = state.next_action()
        try:
            if act == "rst_before_hdr":
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                conn.close()
                return
            conn.settimeout(5.0)
            req = bytearray()
            while b"\r\n\r\n" not in req and len(req) < 16384:
                try:
                    d = conn.recv(4096)
                    if not d:
                        break
                    req.extend(d)
                except socket.timeout:
                    break

            if act == "eof_before_hdr":
                conn.close()
                return
            if act == "stall_hdr":
                time.sleep(15.0)
                conn.close()
                return
            if act == "truncate_body":
                hdr = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: text/plain\r\n"
                    b"Content-Length: 4096\r\n"
                    b"Connection: close\r\n\r\n"
                )
                conn.sendall(hdr + b"PARTIAL-TRUNCATED-BODY-128B" * 4)
                conn.close()
                return

            # healthy
            path = "/"
            try:
                first_line = bytes(req).split(b"\r\n", 1)[0].decode("latin-1", "replace")
                parts = first_line.split()
                if len(parts) >= 2:
                    path = parts[1]
            except Exception:
                pass
            body_obj = {
                "service": "mock-forge-upstream",
                "path": path,
                "seq": state.total_conns,
            }
            body = json.dumps(body_obj, sort_keys=True).encode("utf-8")
            hdr = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: application/json; charset=utf-8\r\n"
                + f"Content-Length: {len(body)}\r\n".encode("ascii")
                + b"Connection: close\r\n\r\n"
            )
            conn.sendall(hdr + body)
            state.inc_200()
            conn.close()
        except OSError:
            try:
                conn.close()
            except OSError:
                pass

    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv_sock.bind(("127.0.0.1", port))
    srv_sock.listen(512)

    def accept_loop() -> None:
        while True:
            try:
                c, _ = srv_sock.accept()
                t = threading.Thread(target=handle_upstream_conn, args=(c,), daemon=True)
                t.start()
            except OSError:
                break

    class CtrlHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            if self.path == "/status":
                out = json.dumps(state.snapshot()).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)
                return
            if self.path.startswith("/mode/"):
                m = self.path.split("/mode/", 1)[1].strip()
                if m in ("healthy", "rst_before_hdr", "eof_before_hdr", "flaky_once", "truncate_body", "stall_hdr"):
                    state.set_mode(m)
                    out = json.dumps({"ok": True, "mode": m}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(out)))
                    self.end_headers()
                    self.wfile.write(out)
                    return
            self.send_response(404)
            self.end_headers()

    class ReusableHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
        allow_reuse_address = True

    t_up = threading.Thread(target=accept_loop, daemon=True)
    t_up.start()
    ctrl = ReusableHTTPServer(("127.0.0.1", ctrl_port), CtrlHandler)
    if pidfile:
        with open(pidfile, "w", encoding="utf-8") as pf:
            pf.write(f"{os.getpid()}\n")
    print(f"mock-upstream listening 127.0.0.1:{port} ctrl=127.0.0.1:{ctrl_port} pid={os.getpid()}", flush=True)
    ctrl.serve_forever()
    return 0


# ===========================================================================
# Helpers for HTTP/TLS Checks
# ===========================================================================

def make_tls_ctx(min_v=ssl.TLSVersion.TLSv1_3, max_v=ssl.TLSVersion.TLSv1_3) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = min_v
    ctx.maximum_version = max_v
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def https_request(
    host: str,
    port: int,
    sni: str,
    raw_req: bytes,
    timeout: float = 8.0,
) -> Tuple[int, Dict[str, str], bytes]:
    ctx = make_tls_ctx()
    s = socket.create_connection((host, port), timeout=timeout)
    try:
        ss = ctx.wrap_socket(s, server_hostname=sni)
        ss.settimeout(timeout)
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
                    hdr_s = joined[:sep].decode("latin-1", "replace")
                    cl = None
                    for ln in hdr_s.split("\r\n")[1:]:
                        if ln.lower().startswith("content-length:"):
                            cl = int(ln.split(":", 1)[1].strip())
                    if cl is not None and len(joined) - (sep + 4) >= cl:
                        break
            except socket.timeout:
                break
        resp = b"".join(chunks)
        if not resp:
            return 0, {}, b""
        sep = resp.find(b"\r\n\r\n")
        head = resp[:sep].decode("latin-1", "replace") if sep >= 0 else resp.decode("latin-1", "replace")
        body = resp[sep + 4 :] if sep >= 0 else b""
        lines = head.split("\r\n")
        parts = lines[0].split()
        code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else -1
        hdrs = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                hdrs[k.strip().lower()] = v.strip()
        return code, hdrs, body
    finally:
        try:
            s.close()
        except OSError:
            pass


def send_raw_expect_reject(host: str, port: int, payload: bytes, timeout: float = 2.5, send_eof: bool = False) -> Tuple[bool, str]:
    """Send raw malformed TLS/SNI payload and confirm clean refusal/EOF (no hang, no HTTP 200)."""
    try:
        s = socket.create_connection((host, port), timeout=timeout)
    except OSError as e:
        return False, f"connect_err({type(e).__name__})"
    try:
        s.settimeout(timeout)
        s.sendall(payload)
        if send_eof:
            s.shutdown(socket.SHUT_WR)
        try:
            resp = s.recv(4096)
            if resp == b"":
                return True, "eof"
            if resp[0] == 21:
                desc = resp[6] if len(resp) >= 7 else -1
                return True, f"tls_alert(desc={desc})"
            return False, f"unexpected_bytes({resp[:16].hex()})"
        except ConnectionResetError:
            return True, "rst"
        except socket.timeout:
            return False, "timeout_hung"
    except OSError as e:
        return True, f"sock_closed({type(e).__name__})"
    finally:
        try:
            s.close()
        except OSError:
            pass


# ===========================================================================
# Lane 1: Adversarial Grammar, Smuggling, Slowloris & Exhaustion Suite
# ===========================================================================

def run_grammar_suite(
    host: str,
    sni_port: int,
    direct_port: int,
    sni_name: str,
    expected_ok_sha: str,
    out_path: str,
) -> int:
    results = []

    def rec(cat: str, name: str, ok: bool, detail: str) -> None:
        item = {"category": cat, "name": name, "ok": ok, "detail": detail}
        results.append(item)
        print(f"[{'PASS' if ok else 'FAIL'}] {cat}:{name} -> {detail}", flush=True)

    def check_alive(tag: str) -> None:
        for label, pt in [("direct", direct_port), ("chained", sni_port)]:
            code, _, body = https_request(
                host, pt, sni_name,
                f"GET /ok.txt HTTP/1.1\r\nHost: {sni_name}\r\nConnection: close\r\n\r\n".encode(),
            )
            sha = hashlib.sha256(body).hexdigest()
            rec("liveness", f"{tag}_{label}", code == 200 and sha == expected_ok_sha, f"status={code} sha={sha[:12]}")

    check_alive("baseline")

    # ---- 1. TLS 1.3 Grammar Negative Controls (direct & chained) ----
    _, pk = x25519_keypair()
    sni_b = sni_name.encode("ascii")
    tls_cases = [
        ("ooo_client_finished_first", build_client_hello(sni=sni_b, hs_type=20), False, 2.5),
        ("ooo_server_hello_from_client", build_client_hello(sni=sni_b, hs_type=2), False, 2.5),
        ("ooo_appdata_before_hs", b"\x17\x03\x03\x00\x20" + b"A" * 32, False, 2.5),
        ("ext_150_empty_trap4", build_client_hello(sni=sni_b, extra_exts=[ext_tlv(0x7F00 + i, b"") for i in range(150)]), False, 2.5),
        ("ext_20_sni_entries_trap4", build_client_hello(
            raw_sni_body=struct.pack(">H", 20 * 16) + (struct.pack(">BH", 0, 13) + b"interplane.io") * 20
        ), False, 2.5),
        ("ext_20_alpn_entries_trap4", build_client_hello(sni=sni_b, alpn=[b"http/1.1"] * 20), False, 2.5),
        ("ext_40_key_shares_trap4", build_client_hello(sni=sni_b, key_shares=[(29, pk)] * 40), False, 2.5),
        ("ciphers_300_trap4", build_client_hello(sni=sni_b, ciphers=[0x1301] * 299 + [0x1303]), False, 2.5),
        ("dup_supported_versions", build_client_hello(sni=sni_b, extra_exts=[ext_supported_versions([0x0304])]), False, 2.5),
        ("dup_key_share", build_client_hello(sni=sni_b, extra_exts=[ext_key_share([(29, pk)])]), False, 2.5),
        ("dup_sni_ext", build_client_hello(sni=sni_b, extra_exts=[ext_sni([(0, sni_b)])]), False, 2.5),
        ("trunc_ext_len", build_client_hello(sni=sni_b, trailing_ext_bytes=b"\x00\x99\x00\x20\x01\x02"), False, 2.5),
        ("trailing_ch_garbage", build_client_hello(sni=sni_b, trailing_ch_bytes=b"\x14\x00\x00\x04\xde\xad\xbe\xef"), False, 2.5),
        ("zero_comp_methods", build_client_hello(sni=sni_b, comp_methods=b""), False, 2.5),
        ("nonzero_comp_method", build_client_hello(sni=sni_b, comp_methods=b"\x01"), False, 2.5),
        ("legacy_ver_0200", build_client_hello(sni=sni_b, legacy_ver=(2, 0)), False, 2.5),
        ("downgrade_tls12_only", build_client_hello(sni=sni_b, versions=[0x0303], ciphers=[0xC02F]), False, 2.5),
        ("downgrade_tls10_rec", build_client_hello(sni=sni_b, rec_ver=(3, 1), legacy_ver=(3, 1), versions=[0x0301], ciphers=[0x002F]), False, 2.5),
        ("downgrade_ssl30", build_client_hello(sni=sni_b, rec_ver=(3, 0), legacy_ver=(3, 0), versions=[], ciphers=[0x002F]), False, 2.5),
        ("bad_rec_ver_0400", build_client_hello(sni=sni_b, rec_ver=(4, 0)), False, 2.5),
        ("trunc_3byte_hdr_eof", b"\x16\x03\x01", True, 2.5),
        ("trunc_200_decl_40_eof", b"\x16\x03\x01\x00\xc8" + b"\x01\x00\x00\xc4" + b"\x03\x03" + b"\x00" * 34, True, 2.5),
        ("trunc_200_decl_40_stalled", b"\x16\x03\x01\x00\xc8" + b"\x01\x00\x00\xc4" + b"\x03\x03" + b"\x00" * 34, False, 6.5),
        ("zero_len_hs_rec", b"\x16\x03\x01\x00\x00", False, 2.5),
        ("oversize_rec_16645", b"\x16\x03\x03" + struct.pack(">H", 16645) + b"\x01" * 16645, False, 2.5),
    ]

    for name, payload, send_eof, tmo in tls_cases:
        if name in ("ext_20_alpn_entries_trap4", "ext_40_key_shares_trap4", "ciphers_300_trap4"):
            # Valid ClientHello with large counts should complete ServerHello or alert cleanly (never Trap-4/EOF crash)
            s = socket.create_connection((host, direct_port), timeout=tmo)
            try:
                s.settimeout(tmo)
                s.sendall(payload)
                resp = s.recv(4096)
                ok = len(resp) > 0 and resp[0] in (21, 22)
                det = f"rec_type={resp[0]} bytes={len(resp)}" if resp else "empty_eof"
                rec("tls13_direct", name, ok, det)
            finally:
                s.close()
            continue
        ok, det = send_raw_expect_reject(host, direct_port, payload, timeout=tmo, send_eof=send_eof)
        rec("tls13_direct", name, ok, det)

    # TLS 1.3 stdlib downgrade check (TLS 1.2)
    for label, pt in [("direct", direct_port), ("chained", sni_port)]:
        try:
            ctx = make_tls_ctx(ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_2)
            s = socket.create_connection((host, pt), timeout=3.0)
            try:
                ctx.wrap_socket(s, server_hostname=sni_name)
                rec("tls13_downgrade", f"stdlib_tls12_{label}", False, "unexpected_success")
            finally:
                s.close()
        except Exception as e:
            rec("tls13_downgrade", f"stdlib_tls12_{label}", True, f"refused({type(e).__name__})")

    # Bad AEAD tag on ClientFinished (WK_ST_TLS_CFIN)
    for label, pt in [("direct", direct_port), ("chained", sni_port)]:
        cli = MiniTLS13Client(host, pt, sni_name)
        try:
            cli.connect_partial_ch()
            assert cli.sock is not None
            # Send valid-header encrypted record with garbage ciphertext + bad AEAD tag
            cli.sock.sendall(b"\x17\x03\x03\x00\x35" + os.urandom(53))
            rty, _, body = cli.recv_raw_record()
            rec("tls13_aead", f"bad_cfin_tag_{label}", rty in (21, 23), f"resp_rty={rty} len={len(body)}")
        except (EOFError, ConnectionResetError):
            rec("tls13_aead", f"bad_cfin_tag_{label}", True, "closed_cleanly")
        except Exception as e:
            rec("tls13_aead", f"bad_cfin_tag_{label}", False, f"err={e}")
        finally:
            cli.close()

    # Post-handshake encrypted attacks (bad AEAD tag, inner ity=22 OOO, inner ity=0)
    for attack in ("bad_app_aead_tag", "post_hs_ooo_handshake_ity22", "inner_ity_zero"):
        cli = MiniTLS13Client(host, direct_port, sni_name)
        try:
            cli.complete_handshake()
            if attack == "bad_app_aead_tag":
                cli.send_encrypted(23, b"GET /ok.txt HTTP/1.1\r\nHost: interplane.io\r\n\r\n", flip_tag=True)
            elif attack == "post_hs_ooo_handshake_ity22":
                cli.send_encrypted(22, b"\x04\x00\x00\x04\x00\x00\x00\x00")
            else:
                cli.send_encrypted(0, b"GET /ok.txt HTTP/1.1\r\n\r\n")
            try:
                ity, pt = cli.recv_decrypted_record()
                ok = (ity == 21)
                det = f"alert={list(pt)}" if ity == 21 else f"unexpected_ity={ity}"
            except (EOFError, ConnectionResetError, ValueError) as e:
                ok = True
                det = f"rejected({e})"
            rec("tls13_post_hs", attack, ok, det)
        except Exception as e:
            rec("tls13_post_hs", attack, False, f"hs_err={e}")
        finally:
            cli.close()

    # ---- 2. L4 SNI Router Negative Controls (against omega-sni on sni_port) ----
    sni_cases = [
        ("oversized_sni_254", build_client_hello(sni=b"a" * 246 + b".com")),
        ("oversized_sni_500", build_client_hello(sni=b"a" * 496 + b".com")),
        ("oversized_sni_2000", build_client_hello(sni=b"a" * 1996 + b".com")),
        ("nul_byte_mid", build_client_hello(sni=b"interplane.io\x00evil.com")),
        ("nul_byte_lead", build_client_hello(sni=b"\x00interplane.io")),
        ("leading_dot", build_client_hello(sni=b".interplane.io")),
        ("trailing_dot", build_client_hello(sni=b"interplane.io.")),
        ("double_dot", build_client_hello(sni=b"interplane..io")),
        ("unknown_sni", build_client_hello(sni=b"evil.example.com")),
        ("plaintext_http", b"GET / HTTP/1.1\r\nHost: interplane.io\r\n\r\n"),
        ("sni_300_exts_trap4", build_client_hello(
            sni=None,
            extra_exts=[ext_tlv(0x7F00 + i, b"") for i in range(300)] + [ext_sni([(0, sni_name.encode())])],
        )),
        ("sni_20_names_trap4", build_client_hello(
            raw_sni_body=struct.pack(">H", 20 * 16) + (struct.pack(">BH", 0, 13) + b"interplane.io") * 20
        )),
    ]
    for name, payload in sni_cases:
        ok, det = send_raw_expect_reject(host, sni_port, payload)
        rec("l4_sni", name, ok, det)

    # L4 SNI Slowloris preread trickle (PREREAD_TMO_NS = 3s)
    t_s0 = time.monotonic()
    s = socket.create_connection((host, sni_port), timeout=5.0)
    try:
        s.settimeout(6.0)
        partial_ch = build_client_hello(sni=sni_name.encode())[:40]
        s.sendall(partial_ch[:10])
        evicted = False
        for idx in range(10, 26):
            time.sleep(0.5)
            try:
                s.sendall(partial_ch[idx : idx + 1])
                s.setblocking(False)
                try:
                    d = s.recv(1024)
                    if d == b"":
                        evicted = True
                        break
                except BlockingIOError:
                    pass
                finally:
                    s.setblocking(True)
                    s.settimeout(6.0)
            except OSError:
                evicted = True
                break
        dt = time.monotonic() - t_s0
        rec("l4_sni", "slowloris_preread", evicted and dt <= 5.0, f"evicted={evicted} dt={dt:.2f}s")
    finally:
        s.close()

    # ---- 3. HTTP/1.1 Smuggling & Slowloris Partial Headers ----
    smug_cases = [
        ("cl_te", b"POST / HTTP/1.1\r\nHost: interplane.io\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n", {400}),
        ("te_cl", b"POST / HTTP/1.1\r\nHost: interplane.io\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\nConnection: close\r\n\r\n0\r\n\r\n", {400}),
        ("te_te", b"POST / HTTP/1.1\r\nHost: interplane.io\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\nConnection: close\r\n\r\n0\r\n\r\n", {400}),
        ("get_te", b"GET / HTTP/1.1\r\nHost: interplane.io\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n", {400}),
        ("te_space_colon", b"POST / HTTP/1.1\r\nHost: interplane.io\r\nTransfer-Encoding : chunked\r\nConnection: close\r\n\r\n0\r\n\r\n", {400}),
        ("dup_cl", b"POST / HTTP/1.1\r\nHost: interplane.io\r\nContent-Length: 5\r\nContent-Length: 6\r\nConnection: close\r\n\r\nhello", {400}),
        ("signed_cl", b"POST / HTTP/1.1\r\nHost: interplane.io\r\nContent-Length: +5\r\nConnection: close\r\n\r\nhello", {400}),
        ("nul_in_hdr", b"GET /ok.txt HTTP/1.1\r\nHost: interplane.io\r\nX-Evil: a\x00b\r\nConnection: close\r\n\r\n", {400}),
        ("ctl_in_hdr_val", b"GET /ok.txt HTTP/1.1\r\nHost: interplane.io\r\nX-Evil: a\x0bb\r\nConnection: close\r\n\r\n", {400}),
        ("bare_lf", b"GET /ok.txt HTTP/1.1\r\nHost: interplane.io\nConnection: close\r\n\r\n", {400}),
        ("missing_host", b"GET /ok.txt HTTP/1.1\r\nConnection: close\r\n\r\n", {400}),
        ("dup_host", b"GET /ok.txt HTTP/1.1\r\nHost: interplane.io\r\nHost: evil.example\r\nConnection: close\r\n\r\n", {400}),
        ("hdr_count_260", b"GET /ok.txt HTTP/1.1\r\nHost: interplane.io\r\n" + b"".join(f"X-H{i}: v\r\n".encode() for i in range(258)) + b"\r\n", {400}),
        ("hdr_line_4200", b"GET /ok.txt HTTP/1.1\r\nHost: interplane.io\r\nX-Big: " + b"A" * 4150 + b"\r\n\r\n", {400}),
        ("hdr_total_16500", b"GET /ok.txt HTTP/1.1\r\nHost: interplane.io\r\n" + b"".join(f"X-Pad-{i:03d}: {'B' * 200}\r\n".encode() for i in range(80)) + b"\r\n", {400}),
        ("dotdot_traversal", b"GET /../etc/passwd HTTP/1.1\r\nHost: interplane.io\r\nConnection: close\r\n\r\n", {400, 403}),
    ]
    for name, raw, allowed in smug_cases:
        code, _, _ = https_request(host, direct_port, sni_name, raw)
        rec("http_smuggling", name, code in allowed, f"status={code}")

    # Slowloris partial HTTP headers over TLS 1.3 (hard deadline WK_HDR_TMO_NS = 5s)
    ctx = make_tls_ctx()
    t_h0 = time.monotonic()
    s = socket.create_connection((host, direct_port), timeout=5.0)
    try:
        ss = ctx.wrap_socket(s, server_hostname=sni_name)
        ss.settimeout(2.0)
        ss.sendall(f"GET /ok.txt HTTP/1.1\r\nHost: {sni_name}\r\nX-Slow: ".encode())
        evicted = False
        for _ in range(12):
            time.sleep(1.0)
            try:
                ss.sendall(b"x")
                try:
                    ss.settimeout(0.05)
                    d = ss.recv(1024)
                    if d == b"":
                        evicted = True
                        break
                except (socket.timeout, ssl.SSLWantReadError):
                    pass
                finally:
                    ss.settimeout(2.0)
            except (OSError, ssl.SSLError):
                evicted = True
                break
        dt = time.monotonic() - t_h0
        rec("http_slowloris", "partial_hdr_trickle", evicted and dt <= 8.0, f"evicted={evicted} dt={dt:.2f}s")
    finally:
        s.close()

    # Slowloris partial TLS 1.3 record trickle in WK_ST_HTTP_RD (Challenger Bug 2 regression)
    cli_sl = MiniTLS13Client(host, direct_port, sni_name)
    t_r0 = time.monotonic()
    try:
        cli_sl.complete_handshake()
        assert cli_sl.sock is not None
        cli_sl.sock.settimeout(2.0)
        cli_sl.sock.sendall(b"\x17\x03\x03\x40\x00" + b"A" * 10)
        evicted_rec = False
        for _ in range(10):
            time.sleep(1.0)
            try:
                cli_sl.sock.sendall(b"B")
                cli_sl.sock.settimeout(0.05)
                try:
                    d = cli_sl.sock.recv(1024)
                    if d == b"":
                        evicted_rec = True
                        break
                except socket.timeout:
                    pass
                finally:
                    cli_sl.sock.settimeout(2.0)
            except OSError:
                evicted_rec = True
                break
        dt_r = time.monotonic() - t_r0
        rec("http_slowloris", "partial_tls_rec_trickle", evicted_rec and dt_r <= 8.0, f"evicted={evicted_rec} dt={dt_r:.2f}s")
    finally:
        cli_sl.close()

    # ---- 4. Connection-Slot Exhaustion Beyond Fixed Capacity & Clean Reuse ----
    # Direct edge is started with --workers 2 --max-conns 64 (128 total slots; soft 503 at 56/worker=112)
    conns = []
    shed_503 = 0
    drop_shed = 0
    ok_200 = 0
    ctx = make_tls_ctx()
    try:
        # Hold 121 surviving TLS connections (by pigeonhole over 2x64=128 slots, BOTH workers >= 121-64 = 57 >= 56 soft_cap)
        for _ in range(240):
            if len(conns) >= 121:
                break
            try:
                s = socket.create_connection((host, direct_port), timeout=2.0)
                ss = ctx.wrap_socket(s, server_hostname=sni_name)
                conns.append((s, ss))
            except Exception:
                drop_shed += 1
                try:
                    s.close()
                except Exception:
                    pass

        # Fire 24 HTTP requests across fresh TLS connections while near/at saturation
        for _ in range(24):
            try:
                code, hdrs, _ = https_request(
                    host, direct_port, sni_name,
                    f"GET /ok.txt HTTP/1.1\r\nHost: {sni_name}\r\nConnection: close\r\n\r\n".encode(),
                    timeout=3.0,
                )
                if code == 503:
                    shed_503 += 1
                elif code == 200:
                    ok_200 += 1
                else:
                    drop_shed += 1
            except Exception:
                drop_shed += 1

        # Also push raw TCP sockets well past 128 total capacity (hold +40 more)
        for _ in range(40):
            try:
                s = socket.create_connection((host, direct_port), timeout=1.5)
                s.settimeout(1.0)
                s.sendall(build_client_hello(sni=sni_name.encode()))
                d = s.recv(1024)
                if not d:
                    drop_shed += 1
                else:
                    conns.append((s, None))
            except Exception:
                drop_shed += 1
    finally:
        for s, ss in conns:
            for obj in (ss, s):
                if obj is not None:
                    try:
                        obj.close()
                    except Exception:
                        pass

    time.sleep(0.6)
    rec("saturation", "edge_503_and_drop_shedding",
        shed_503 > 0 and drop_shed > 0 and ok_200 == 0,
        f"held={len(conns)} shed_503={shed_503} drop_shed={drop_shed} ok_200={ok_200}")

    # Verify 100% clean slot reuse after saturation drains
    reuse_ok = 0
    for _ in range(10):
        code, _, body = https_request(
            host, direct_port, sni_name,
            f"GET /ok.txt HTTP/1.1\r\nHost: {sni_name}\r\nConnection: close\r\n\r\n".encode(),
        )
        if code == 200 and hashlib.sha256(body).hexdigest() == expected_ok_sha:
            reuse_ok += 1
    rec("saturation", "edge_clean_slot_reuse_10x", reuse_ok == 10, f"reuse_ok={reuse_ok}/10")

    # SNI exhaustion beyond --workers 2 --max-sess 64 (128 slots)
    sni_socks = []
    sni_dropped = 0
    try:
        for _ in range(160):
            try:
                s = socket.create_connection((host, sni_port), timeout=1.5)
                s.settimeout(0.8)
                s.sendall(build_client_hello(sni=sni_name.encode())[:20])
                sni_socks.append(s)
            except Exception:
                sni_dropped += 1
        # Probe extra connection expecting fast drop or timeout
        for _ in range(16):
            try:
                s = socket.create_connection((host, sni_port), timeout=1.0)
                s.settimeout(1.0)
                s.sendall(build_client_hello(sni=sni_name.encode()))
                d = s.recv(1024)
                if not d:
                    sni_dropped += 1
                s.close()
            except Exception:
                sni_dropped += 1
    finally:
        for s in sni_socks:
            try:
                s.close()
            except Exception:
                pass
    time.sleep(0.6)
    rec("saturation", "sni_drop_shedding", sni_dropped > 0, f"sni_dropped={sni_dropped}")

    check_alive("post_exhaustion")

    passed = sum(1 for r in results if r["ok"])
    total = len(results)
    summary = {"passed": passed, "total": total, "all_pass": passed == total, "results": results}
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print(f"\nLANE1 GRAMMAR SUMMARY: {passed}/{total} PASS", flush=True)
    return 0 if passed == total else 1


# ===========================================================================
# Lane 2: Upstream Reverse-Proxy Resilience & Chaos Kill/Restart Suite
# ===========================================================================

def hub_exec(hub_ssh: str, cmd: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=6", hub_ssh, cmd],
        capture_output=True, text=True, timeout=15,
    )


def set_mock_mode(hub_ssh: str, ctrl_port: int, mode: str) -> dict:
    r = hub_exec(hub_ssh, f"python3 -c 'import urllib.request; print(urllib.request.urlopen(\"http://127.0.0.1:{ctrl_port}/mode/{mode}\", timeout=3).read().decode())'")
    if r.returncode != 0:
        raise RuntimeError(f"set_mock_mode({mode}) failed: {r.stderr}")
    return json.loads(r.stdout.strip())


def get_mock_status(hub_ssh: str, ctrl_port: int) -> dict:
    r = hub_exec(hub_ssh, f"python3 -c 'import urllib.request; print(urllib.request.urlopen(\"http://127.0.0.1:{ctrl_port}/status\", timeout=3).read().decode())'")
    if r.returncode != 0:
        raise RuntimeError(f"get_mock_status failed: {r.stderr}")
    return json.loads(r.stdout.strip())


def run_lane2_resilience(
    host: str,
    sni_port: int,
    sni_name: str,
    hub_ssh: str,
    mock_port: int,
    ctrl_port: int,
    mock_pidfile: str,
    mock_start_cmd: str,
    out_path: str,
) -> int:
    results = []

    def rec(name: str, ok: bool, detail: str) -> None:
        results.append({"name": name, "ok": ok, "detail": detail})
        print(f"[{'PASS' if ok else 'FAIL'}] lane2:{name} -> {detail}", flush=True)

    def proxy_get(path: str, timeout: float = 12.0) -> Tuple[int, Dict[str, str], bytes]:
        return https_request(
            host, sni_port, sni_name,
            f"GET {path} HTTP/1.1\r\nHost: {sni_name}\r\nConnection: close\r\n\r\n".encode(),
            timeout=timeout,
        )

    # 1. Baseline healthy proxy through omega-sni -> omega-edge -> mock-upstream
    set_mock_mode(hub_ssh, ctrl_port, "healthy")
    code, _, body = proxy_get("/drakestapleton/probe")
    rec("baseline_healthy", code == 200 and b"mock-forge-upstream" in body, f"status={code} body={body[:80]!r}")

    # 2. Flaky-once: 1st upstream connect gets TCP RST before headers, clean retry recovers to HTTP 200
    st0 = get_mock_status(hub_ssh, ctrl_port)
    set_mock_mode(hub_ssh, ctrl_port, "flaky_once")
    code, _, body = proxy_get("/drakestapleton/flaky")
    st1 = get_mock_status(hub_ssh, ctrl_port)
    conn_delta = st1["total_conns"] - st0["total_conns"]
    rec("flaky_once_retry_200", code == 200 and conn_delta == 2 and b"/drakestapleton/flaky" in body,
        f"status={code} upstream_attempts={conn_delta}")

    # 3. Persistent rst_before_hdr -> deterministic 502 (zero crash/hang)
    set_mock_mode(hub_ssh, ctrl_port, "rst_before_hdr")
    code, _, _ = proxy_get("/drakestapleton/rst")
    rec("rst_before_hdr_502", code in (502, 503), f"status={code}")

    # 4. Persistent eof_before_hdr -> deterministic 502
    set_mock_mode(hub_ssh, ctrl_port, "eof_before_hdr")
    code, _, _ = proxy_get("/drakestapleton/eof")
    rec("eof_before_hdr_502", code in (502, 503), f"status={code}")

    # 5. Truncated body with Content-Length mismatch -> buffered proxy rejects with 502
    set_mock_mode(hub_ssh, ctrl_port, "truncate_body")
    code, _, body = proxy_get("/drakestapleton/trunc")
    rec("truncate_body_502", code in (502, 503) and b"PARTIAL-TRUNCATED" not in body, f"status={code} bytes={len(body)}")

    # Recover back to healthy and confirm circuit probe restores 200 within <= 1.5s
    set_mock_mode(hub_ssh, ctrl_port, "healthy")
    t_rec0 = time.monotonic()
    recovered = False
    last_code = 0
    while time.monotonic() - t_rec0 < 3.0:
        last_code, _, body = proxy_get("/drakestapleton/recover1")
        if last_code == 200 and b"mock-forge-upstream" in body:
            recovered = True
            break
        time.sleep(0.1)
    rec("post_fault_auto_recover", recovered, f"recovered={recovered} dt={time.monotonic()-t_rec0:.3f}s status={last_code}")

    # 5b. Upstream header stall -> deterministic 504 Gateway Timeout (--forge-rtmo 4)
    set_mock_mode(hub_ssh, ctrl_port, "stall_hdr")
    code, _, _ = proxy_get("/drakestapleton/stall", timeout=10.0)
    rec("stall_hdr_504", code == 504, f"status={code}")

    # 5c. Challenger Bug 1 regression: 3000B single forwarded header + >8192B combined forwarded headers (no Trap-4, no circuit trip)
    set_mock_mode(hub_ssh, ctrl_port, "healthy")
    big_ua = b"A" * 3000
    c_big1, _, _ = https_request(
        host, sni_port, sni_name,
        b"GET /drakestapleton/big1 HTTP/1.1\r\nHost: interplane.io\r\nUser-Agent: " + big_ua + b"\r\nConnection: close\r\n\r\n",
    )
    pad18 = b"B" * 1800
    c_big2, _, _ = https_request(
        host, sni_port, sni_name,
        b"GET /drakestapleton/big2 HTTP/1.1\r\nHost: interplane.io\r\n"
        + b"Accept: " + pad18 + b"\r\n"
        + b"Cookie: " + pad18 + b"\r\n"
        + b"Origin: " + pad18 + b"\r\n"
        + b"Referer: " + pad18 + b"\r\n"
        + b"User-Agent: " + pad18 + b"\r\n"
        + b"Connection: close\r\n\r\n",
    )
    c_after_big, _, _ = proxy_get("/drakestapleton/after_big")
    rec("fwd_hdr_trap4_guard", c_big1 in (200, 400) and c_big2 in (200, 400) and c_after_big == 200,
        f"big1={c_big1} big2={c_big2} after={c_after_big}")

    # 6. Live SIGKILL + Restart Chaos Negative Control (triggers circuit breaker + active probe recovery)
    r_kill = hub_exec(hub_ssh, f"PID=$(cat {mock_pidfile}); kill -9 $PID && echo KILLED:$PID")
    rec("chaos_sigkill_mock", "KILLED:" in r_kill.stdout, r_kill.stdout.strip() or r_kill.stderr.strip())

    # Send 6 requests while upstream is dead: first 2 trip circuit, subsequent fail fast with 502/503
    dead_codes = []
    fast_503 = 0
    for _ in range(6):
        t0 = time.monotonic()
        c, _, _ = proxy_get("/drakestapleton/during_kill", timeout=5.0)
        dt = time.monotonic() - t0
        dead_codes.append((c, round(dt, 3)))
        if c in (502, 503) and dt < 1.0:
            fast_503 += 1
        time.sleep(0.05)
    rec("chaos_dead_upstream_shed", all(c in (502, 503) for c, _ in dead_codes) and fast_503 >= 3,
        f"codes={dead_codes}")

    # Restart mock upstream on Pi 5 and measure automatic health-probe recovery to HTTP 200
    r_start = hub_exec(hub_ssh, mock_start_cmd)
    if r_start.returncode != 0:
        rec("chaos_restart_mock", False, r_start.stderr.strip())
    else:
        rec("chaos_restart_mock", True, r_start.stdout.strip())

    t_r0 = time.monotonic()
    auto_ok = False
    rec_code = 0
    while time.monotonic() - t_r0 < 4.0:
        rec_code, _, body = proxy_get("/drakestapleton/after_restart", timeout=5.0)
        if rec_code == 200 and b"mock-forge-upstream" in body:
            auto_ok = True
            break
        time.sleep(0.1)
    rec("chaos_auto_recover_200", auto_ok and (time.monotonic() - t_r0) <= 2.0,
        f"recovered={auto_ok} dt={time.monotonic()-t_r0:.3f}s status={rec_code}")

    # Verify zero wedged slots by sending 16 concurrent proxy requests after recovery
    conc_ok = 0
    lock = threading.Lock()

    def one_req(idx: int) -> None:
        nonlocal conc_ok
        c, _, b = proxy_get(f"/drakestapleton/conc/{idx}", timeout=8.0)
        if c == 200 and b"mock-forge-upstream" in b:
            with lock:
                conc_ok += 1

    threads = [threading.Thread(target=one_req, args=(i,)) for i in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    rec("post_chaos_16x_concurrent", conc_ok == 16, f"ok={conc_ok}/16")

    passed = sum(1 for r in results if r["ok"])
    total = len(results)
    summary = {"passed": passed, "total": total, "all_pass": passed == total, "results": results}
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print(f"\nLANE2 RESILIENCE SUMMARY: {passed}/{total} PASS", flush=True)
    return 0 if passed == total else 1


# ===========================================================================
# 300-Second Multi-Host Hostile Soak Arm
# ===========================================================================

def run_soak_arm(
    arm_name: str,
    host: str,
    sni_port: int,
    direct_port: int,
    sni_name: str,
    expected_ok_sha: str,
    duration_s: int,
    out_path: str,
    enable_chaos: bool = False,
    hub_ssh: str = "",
    mock_pidfile: str = "",
    mock_start_cmd: str = "",
) -> int:
    t0 = time.monotonic()
    deadline = t0 + duration_s
    stats = {
        "arm": arm_name,
        "host": host,
        "duration_s": duration_s,
        "legit_static_ok": 0,
        "legit_static_fail": 0,
        "legit_proxy_ok": 0,
        "legit_proxy_502_503": 0,
        "legit_proxy_other_fail": 0,
        "malformed_tls_rejected": 0,
        "malformed_tls_unexpected": 0,
        "malformed_sni_rejected": 0,
        "malformed_sni_unexpected": 0,
        "smuggling_400_403": 0,
        "smuggling_unexpected": 0,
        "slowloris_evicted": 0,
        "slowloris_fail": 0,
        "saturation_bursts": 0,
        "chaos_cycles": [],
    }

    _, pk = x25519_keypair()
    tls_payloads = [
        (build_client_hello(sni=sni_name.encode("ascii"), hs_type=20), False),
        (build_client_hello(sni=sni_name.encode("ascii"), extra_exts=[ext_tlv(0x7E00 + i, b"") for i in range(140)]), False),
        (build_client_hello(sni=sni_name.encode("ascii"), versions=[0x0303], ciphers=[0xC02F]), False),
        (build_client_hello(sni=sni_name.encode("ascii"), rec_ver=(4, 0)), False),
        (b"\x16\x03\x01\x00\x80" + b"\x01\x00\x00\x7c" + b"\x00" * 10, True),
        (b"\x17\x03\x03\x00\x18" + os.urandom(24), False),
    ]
    sni_payloads = [
        build_client_hello(sni=b"x" * 300 + b".com"),
        build_client_hello(sni=b"interplane.io\x00evil"),
        build_client_hello(sni=b"evil.example.org"),
        b"GET / HTTP/1.1\r\nHost: interplane.io\r\n\r\n",
    ]
    smug_payloads = [
        b"POST / HTTP/1.1\r\nHost: interplane.io\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: interplane.io\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
        b"GET /ok.txt HTTP/1.1\r\nHost: interplane.io\r\nX-Ctl: a\x0bb\r\nConnection: close\r\n\r\n",
        b"GET /../etc/passwd HTTP/1.1\r\nHost: interplane.io\r\nConnection: close\r\n\r\n",
    ]

    chaos_times = [60, 150, 240] if enable_chaos else []
    chaos_idx = 0
    rng = random.Random(20261128 + hash(arm_name))
    step = 0

    while time.monotonic() < deadline:
        elapsed = time.monotonic() - t0
        # Mid-soak upstream kill/restart events (MacBook chaos driver)
        if chaos_idx < len(chaos_times) and elapsed >= chaos_times[chaos_idx]:
            ct = chaos_times[chaos_idx]
            chaos_idx += 1
            r_kill = hub_exec(hub_ssh, f"PID=$(cat {mock_pidfile}); kill -9 $PID && echo KILLED")
            time.sleep(2.5)
            r_start = hub_exec(hub_ssh, mock_start_cmd)
            t_r0 = time.monotonic()
            rec_ok = False
            while time.monotonic() - t_r0 < 4.0:
                c, _, b = https_request(
                    host, sni_port, sni_name,
                    f"GET /drakestapleton/soak_chaos HTTP/1.1\r\nHost: {sni_name}\r\nConnection: close\r\n\r\n".encode(),
                    timeout=4.0,
                )
                if c == 200 and b"mock-forge-upstream" in b:
                    rec_ok = True
                    break
                time.sleep(0.1)
            stats["chaos_cycles"].append({
                "t_s": round(elapsed, 1),
                "target_s": ct,
                "killed": "KILLED" in r_kill.stdout,
                "restarted": r_start.returncode == 0,
                "recovered_200": rec_ok,
                "recover_dt_s": round(time.monotonic() - t_r0, 3),
            })

        # 1. Legitimate static TLS 1.3 SHA-256 check (alternating direct and chained SNI)
        pt = direct_port if (step % 2 == 0) else sni_port
        try:
            c, _, b = https_request(
                host, pt, sni_name,
                f"GET /ok.txt HTTP/1.1\r\nHost: {sni_name}\r\nConnection: close\r\n\r\n".encode(),
                timeout=5.0,
            )
            if c == 200 and hashlib.sha256(b).hexdigest() == expected_ok_sha:
                stats["legit_static_ok"] += 1
            else:
                stats["legit_static_fail"] += 1
        except Exception:
            stats["legit_static_fail"] += 1

        # 2. Legitimate reverse-proxy check through chained SNI -> Edge -> MockUpstream
        try:
            c, _, b = https_request(
                host, sni_port, sni_name,
                f"GET /drakestapleton/soak/{step} HTTP/1.1\r\nHost: {sni_name}\r\nConnection: close\r\n\r\n".encode(),
                timeout=5.0,
            )
            if c == 200 and b"mock-forge-upstream" in b:
                stats["legit_proxy_ok"] += 1
            elif c in (502, 503):
                stats["legit_proxy_502_503"] += 1
            else:
                stats["legit_proxy_other_fail"] += 1
        except Exception:
            stats["legit_proxy_other_fail"] += 1

        # 3. Hostile TLS 1.3 / SNI / Smuggling probes
        for _ in range(3):
            tp, teof = rng.choice(tls_payloads)
            ok, _ = send_raw_expect_reject(host, direct_port, tp, timeout=2.0, send_eof=teof)
            if ok:
                stats["malformed_tls_rejected"] += 1
            else:
                stats["malformed_tls_unexpected"] += 1

            ok2, _ = send_raw_expect_reject(host, sni_port, rng.choice(sni_payloads), timeout=2.0)
            if ok2:
                stats["malformed_sni_rejected"] += 1
            else:
                stats["malformed_sni_unexpected"] += 1

        try:
            c, _, _ = https_request(host, direct_port, sni_name, rng.choice(smug_payloads), timeout=4.0)
            if c in (400, 403):
                stats["smuggling_400_403"] += 1
            else:
                stats["smuggling_unexpected"] += 1
        except Exception:
            stats["smuggling_unexpected"] += 1

        # 4. Periodic slowloris + mini-saturation burst every 15 steps
        if step % 15 == 5 and (deadline - time.monotonic()) > 10.0:
            ctx = make_tls_ctx()
            s = socket.create_connection((host, direct_port), timeout=3.0)
            try:
                ss = ctx.wrap_socket(s, server_hostname=sni_name)
                ss.settimeout(2.0)
                ss.sendall(f"GET /ok.txt HTTP/1.1\r\nHost: {sni_name}\r\nX-Slow: ".encode())
                evicted = False
                for _ in range(8):
                    time.sleep(1.0)
                    try:
                        ss.sendall(b"z")
                    except (OSError, ssl.SSLError):
                        evicted = True
                        break
                if evicted:
                    stats["slowloris_evicted"] += 1
                else:
                    stats["slowloris_fail"] += 1
            except Exception:
                stats["slowloris_fail"] += 1
            finally:
                s.close()

        if step % 20 == 10 and (deadline - time.monotonic()) > 5.0:
            burst = []
            try:
                for _ in range(40):
                    try:
                        bs = socket.create_connection((host, direct_port), timeout=1.0)
                        bs.sendall(build_client_hello(sni=sni_name.encode())[:16])
                        burst.append(bs)
                    except Exception:
                        pass
                stats["saturation_bursts"] += 1
            finally:
                for bs in burst:
                    try:
                        bs.close()
                    except Exception:
                        pass

        step += 1
        time.sleep(0.05)

    stats["elapsed_s"] = round(time.monotonic() - t0, 2)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(stats, f, indent=2)
    print(json.dumps(stats, indent=2), flush=True)
    ok_all = (
        stats["legit_static_fail"] == 0
        and stats["legit_proxy_other_fail"] == 0
        and stats["malformed_tls_unexpected"] == 0
        and stats["malformed_sni_unexpected"] == 0
        and stats["smuggling_unexpected"] == 0
        and stats["slowloris_fail"] == 0
        and all(c["killed"] and c["recovered_200"] for c in stats["chaos_cycles"])
    )
    return 0 if ok_all else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_m = sub.add_parser("mock-upstream")
    p_m.add_argument("--port", type=int, default=18680)
    p_m.add_argument("--ctrl-port", type=int, default=18681)
    p_m.add_argument("--pidfile", default="")

    p_g = sub.add_parser("grammar")
    p_g.add_argument("--host", required=True)
    p_g.add_argument("--sni-port", type=int, default=18643)
    p_g.add_argument("--direct-port", type=int, default=18648)
    p_g.add_argument("--sni", default="interplane.io")
    p_g.add_argument("--ok-sha", required=True)
    p_g.add_argument("--out", required=True)

    p_l2 = sub.add_parser("lane2-resilience")
    p_l2.add_argument("--host", required=True)
    p_l2.add_argument("--sni-port", type=int, default=18643)
    p_l2.add_argument("--sni", default="interplane.io")
    p_l2.add_argument("--hub-ssh", default="hub")
    p_l2.add_argument("--mock-port", type=int, default=18680)
    p_l2.add_argument("--ctrl-port", type=int, default=18681)
    p_l2.add_argument("--mock-pidfile", required=True)
    p_l2.add_argument("--mock-start-cmd", required=True)
    p_l2.add_argument("--out", required=True)

    p_s = sub.add_parser("soak-arm")
    p_s.add_argument("--arm-name", required=True)
    p_s.add_argument("--host", required=True)
    p_s.add_argument("--sni-port", type=int, default=18643)
    p_s.add_argument("--direct-port", type=int, default=18648)
    p_s.add_argument("--sni", default="interplane.io")
    p_s.add_argument("--ok-sha", required=True)
    p_s.add_argument("--duration", type=int, default=300)
    p_s.add_argument("--out", required=True)
    p_s.add_argument("--enable-chaos", action="store_true")
    p_s.add_argument("--hub-ssh", default="hub")
    p_s.add_argument("--mock-pidfile", default="")
    p_s.add_argument("--mock-start-cmd", default="")

    args = ap.parse_args()
    if args.cmd == "mock-upstream":
        return run_mock_upstream(args.port, args.ctrl_port, args.pidfile)
    if args.cmd == "grammar":
        return run_grammar_suite(args.host, args.sni_port, args.direct_port, args.sni, args.ok_sha, args.out)
    if args.cmd == "lane2-resilience":
        return run_lane2_resilience(
            args.host, args.sni_port, args.sni, args.hub_ssh, args.mock_port,
            args.ctrl_port, args.mock_pidfile, args.mock_start_cmd, args.out,
        )
    if args.cmd == "soak-arm":
        return run_soak_arm(
            args.arm_name, args.host, args.sni_port, args.direct_port, args.sni,
            args.ok_sha, args.duration, args.out, args.enable_chaos,
            args.hub_ssh, args.mock_pidfile, args.mock_start_cmd,
        )
    return 2


if __name__ == "__main__":
    sys.exit(main())
