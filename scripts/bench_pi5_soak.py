#!/usr/bin/env python3
"""
bench_pi5_soak.py — Zero-dependency Python 3 high-concurrency HTTP/1.1 & TLS 1.3
saturation, cold-handshake, and 1-second-resolution continuous soak benchmark harness
for Raspberry Pi 5 (Cortex-A76) pure-Omega vs nginx head-to-head verification.

Uses Python standard library only (asyncio.Protocol + multiprocessing + ssl + /proc).
Zero C, zero gcc, zero third-party packages.
"""

import argparse
import asyncio
import csv
import hashlib
import json
import multiprocessing as mp
import os
import resource
import signal
import socket
import ssl
import subprocess
import sys
import time
from typing import Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# High-resolution log-linear latency histogram (microseconds)
# Exact merge across worker processes, O(1) memory regardless of RPS.
#   [0, 10ms)      : 10 us buckets    (0..999)
#   [10ms, 100ms)  : 100 us buckets   (1000..1899)
#   [100ms, 1000ms): 1000 us buckets  (1900..2799)
#   [1s, 60s)      : 10000 us buckets (2800..8699)
#   >= 60s         : overflow bucket  (8700)
# ---------------------------------------------------------------------------

def us_to_bucket(us: int) -> int:
    if us < 0:
        return 0
    if us < 10_000:
        return us // 10
    if us < 100_000:
        return 1000 + (us - 10_000) // 100
    if us < 1_000_000:
        return 1900 + (us - 100_000) // 1000
    if us < 60_000_000:
        return 2800 + (us - 1_000_000) // 10_000
    return 8700


def bucket_to_ms(b: int) -> float:
    if b < 1000:
        return (b * 10 + 5) / 1000.0
    if b < 1900:
        return (10_000 + (b - 1000) * 100 + 50) / 1000.0
    if b < 2800:
        return (100_000 + (b - 1900) * 1000 + 500) / 1000.0
    if b < 8700:
        return (1_000_000 + (b - 2800) * 10_000 + 5000) / 1000.0
    return 60_000.0


def merge_sparse_hist(dst: Dict[int, int], src: Dict[int, int]) -> None:
    for k, v in src.items():
        dst[k] = dst.get(k, 0) + v


def hist_percentiles(hist: Dict[int, int], qs=(0.50, 0.95, 0.99)) -> Dict[str, float]:
    total = sum(hist.values())
    if total == 0:
        return {f"p{int(q * 100)}": 0.0 for q in qs}
    items = sorted(hist.items())
    out = {}
    for q in qs:
        target = max(1, int((total * q) + 0.999999))
        acc = 0
        val = 0.0
        for b, cnt in items:
            acc += cnt
            if acc >= target:
                val = bucket_to_ms(b)
                break
        out[f"p{int(q * 100)}"] = round(val, 3)
    return out


# ---------------------------------------------------------------------------
# Process tree & Raspberry Pi 5 system telemetry
# ---------------------------------------------------------------------------

CLK_TCK = os.sysconf("SC_CLK_TCK")


def get_proc_tree_pids(root_pids: List[int]) -> List[int]:
    """Return all live PIDs in the process tree rooted at root_pids."""
    if not root_pids:
        return []
    ppid_map: Dict[int, List[int]] = {}
    alive = set()
    try:
        entries = os.listdir("/proc")
    except OSError:
        return []
    for name in entries:
        if not name.isdigit():
            continue
        pid = int(name)
        try:
            with open(f"/proc/{pid}/stat", "rb") as f:
                data = f.read()
            rp = data.rfind(b")")
            if rp < 0:
                continue
            fields = data[rp + 2:].split()
            ppid = int(fields[1])
            alive.add(pid)
            ppid_map.setdefault(ppid, []).append(pid)
        except OSError:
            continue
    res = []
    seen = set()
    stack = [p for p in root_pids if p in alive]
    while stack:
        p = stack.pop()
        if p in seen:
            continue
        seen.add(p)
        res.append(p)
        for ch in ppid_map.get(p, ()):
            if ch not in seen:
                stack.append(ch)
    return res


def sample_proc_tree(root_pids: List[int]) -> dict:
    """Sample memory, open FDs, CPU ticks, and zombie counts for root_pids tree."""
    pids = get_proc_tree_pids(root_pids)
    vm_hwm_kb = 0
    vm_rss_kb = 0
    max_pid_hwm_kb = 0
    max_pid_rss_kb = 0
    open_fds = 0
    zombies = 0
    cpu_ticks_self = 0
    cpu_ticks_children = 0

    for pid in pids:
        try:
            with open(f"/proc/{pid}/status", "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if line.startswith("State:"):
                        if "\tZ" in line or " Z " in line:
                            zombies += 1
                    elif line.startswith("VmHWM:"):
                        v = int(line.split()[1])
                        vm_hwm_kb += v
                        if v > max_pid_hwm_kb:
                            max_pid_hwm_kb = v
                    elif line.startswith("VmRSS:"):
                        v = int(line.split()[1])
                        vm_rss_kb += v
                        if v > max_pid_rss_kb:
                            max_pid_rss_kb = v
        except OSError:
            pass
        try:
            open_fds += len(os.listdir(f"/proc/{pid}/fd"))
        except OSError:
            pass
        try:
            with open(f"/proc/{pid}/stat", "rb") as f:
                data = f.read()
            rp = data.rfind(b")")
            if rp >= 0:
                fields = data[rp + 2:].split()
                # After comm: 0=state,1=ppid,...,11=utime,12=stime,13=cutime,14=cstime
                cpu_ticks_self += int(fields[11]) + int(fields[12])
                cpu_ticks_children += int(fields[13]) + int(fields[14])
        except OSError:
            pass

    return {
        "pids_alive": len(pids),
        "zombies": zombies,
        "vm_hwm_kb": vm_hwm_kb,
        "vm_rss_kb": vm_rss_kb,
        "max_pid_hwm_kb": max_pid_hwm_kb,
        "max_pid_rss_kb": max_pid_rss_kb,
        "open_fds": open_fds,
        "cpu_ticks_total": cpu_ticks_self + cpu_ticks_children,
    }


def sample_pi5_telemetry() -> dict:
    """Read Pi 5 CPU temp, CPU freq, throttle hex, and 1-min load."""
    temp_c = 0.0
    try:
        with open("/sys/class/thermal/thermal_zone0/temp", "r") as f:
            temp_c = round(int(f.read().strip()) / 1000.0, 1)
    except OSError:
        pass

    freq_mhz = 0.0
    try:
        with open("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq", "r") as f:
            freq_mhz = round(int(f.read().strip()) / 1000.0, 1)
    except OSError:
        pass

    load_1m = 0.0
    try:
        with open("/proc/loadavg", "r") as f:
            load_1m = round(float(f.read().split()[0]), 2)
    except OSError:
        pass

    throttled_hex = "n/a"
    try:
        r = subprocess.run(
            ["sudo", "-n", "vcgencmd", "get_throttled"],
            capture_output=True,
            text=True,
            timeout=0.8,
        )
        if r.returncode == 0 and "=" in r.stdout:
            throttled_hex = r.stdout.strip().split("=", 1)[1].strip()
    except Exception:
        pass

    return {
        "cpu_temp_c": temp_c,
        "cpu_freq_mhz": freq_mhz,
        "throttled_hex": throttled_hex,
        "load_1m": load_1m,
    }


# ---------------------------------------------------------------------------
# TLS context & single-request parity verification
# ---------------------------------------------------------------------------

def make_tls13_context(cafile: str, no_ticket: bool = False) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    if no_ticket and hasattr(ssl, "OP_NO_TICKET"):
        ctx.options |= ssl.OP_NO_TICKET
    ctx.load_verify_locations(cafile=cafile)
    return ctx


def verify_single_request(
    host_ip: str,
    port: int,
    sni_host: str,
    path: str,
    use_tls: bool,
    cafile: Optional[str],
    expected_sha256: Optional[str],
    expected_bytes: Optional[int],
) -> dict:
    """Perform one synchronous request to verify HTTP 200, byte count, SHA-256, and TLS cipher."""
    raw = socket.create_connection((host_ip, port), timeout=10.0)
    tls_version = None
    tls_cipher = None
    try:
        if use_tls:
            ctx = make_tls13_context(cafile)
            sock = ctx.wrap_socket(raw, server_hostname=sni_host)
            tls_version = sock.version()
            c = sock.cipher()
            tls_cipher = c[0] if c else None
        else:
            sock = raw
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {sni_host}\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode("ascii")
        sock.sendall(req)
        chunks = []
        while True:
            b = sock.recv(65536)
            if not b:
                break
            chunks.append(b)
    finally:
        try:
            sock.close()
        except Exception:
            pass
    data = b"".join(chunks)
    sep = data.find(b"\r\n\r\n")
    if sep < 0:
        raise RuntimeError(f"Malformed HTTP response (len={len(data)})")
    hdr_block = data[:sep].decode("latin-1")
    body = data[sep + 4:]
    status_line = hdr_block.split("\r\n", 1)[0]
    parts = status_line.split()
    status_code = int(parts[1]) if len(parts) >= 2 else 0
    sha = hashlib.sha256(body).hexdigest()
    ok = (status_code == 200)
    if expected_bytes is not None and len(body) != expected_bytes:
        ok = False
    if expected_sha256 is not None and sha != expected_sha256:
        ok = False
    return {
        "ok": ok,
        "status": status_code,
        "body_bytes": len(body),
        "sha256": sha,
        "tls_version": tls_version,
        "tls_cipher": tls_cipher,
    }


# ---------------------------------------------------------------------------
# Fast asyncio.Protocol HTTP/1.1 client (Keep-Alive & Cold-TLS modes)
# ---------------------------------------------------------------------------

class FastHttp11Protocol(asyncio.Protocol):
    """Low-overhead HTTP/1.1 response framer supporting Content-Length, chunked, and EOF."""

    __slots__ = (
        "transport",
        "waiter",
        "buf",
        "in_headers",
        "status_code",
        "content_length",
        "conn_close",
        "chunked",
        "body_received",
        "hdr_bytes",
        "closed",
        "expected_bytes",
        "_chunk_buf",
        "_chunk_state",
        "_chunk_rem",
    )

    def __init__(self, expected_bytes: int):
        self.transport: Optional[asyncio.Transport] = None
        self.waiter: Optional[asyncio.Future] = None
        self.buf = bytearray()
        self.in_headers = True
        self.status_code = 0
        self.content_length = -1
        self.conn_close = False
        self.chunked = False
        self.body_received = 0
        self.hdr_bytes = 0
        self.closed = False
        self.expected_bytes = expected_bytes
        self._chunk_buf = bytearray()
        self._chunk_state = 0
        self._chunk_rem = 0

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport
        sock = transport.get_extra_info("socket")
        if sock is not None:
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass

    def reset_for_request(self, loop: asyncio.AbstractEventLoop) -> asyncio.Future:
        self.in_headers = True
        self.status_code = 0
        self.content_length = -1
        self.conn_close = False
        self.chunked = False
        self.body_received = 0
        self.hdr_bytes = 0
        self.buf.clear()
        self._chunk_buf.clear()
        self._chunk_state = 0
        self._chunk_rem = 0
        self.waiter = loop.create_future()
        return self.waiter

    def _finish(self, ok: bool, reason: str = "") -> None:
        w = self.waiter
        if w is not None and not w.done():
            w.set_result((ok, self.status_code, self.body_received, self.hdr_bytes, self.conn_close, reason))
        self.waiter = None

    def _consume_chunked(self, data: bytes) -> bool:
        self._chunk_buf.extend(data)
        while True:
            if self._chunk_state == 0:
                idx = self._chunk_buf.find(b"\r\n")
                if idx < 0:
                    return False
                line = bytes(self._chunk_buf[:idx]).split(b";", 1)[0].strip()
                del self._chunk_buf[:idx + 2]
                try:
                    sz = int(line, 16)
                except ValueError:
                    self._finish(False, "bad_chunk_size")
                    return True
                if sz == 0:
                    self._chunk_state = 2
                else:
                    self._chunk_rem = sz
                    self._chunk_state = 1
            elif self._chunk_state == 1:
                if len(self._chunk_buf) < self._chunk_rem + 2:
                    return False
                self.body_received += self._chunk_rem
                del self._chunk_buf[:self._chunk_rem + 2]
                self._chunk_rem = 0
                self._chunk_state = 0
            else:
                # Trailer end
                if self._chunk_buf.startswith(b"\r\n"):
                    del self._chunk_buf[:2]
                    return True
                idx = self._chunk_buf.find(b"\r\n\r\n")
                if idx >= 0:
                    del self._chunk_buf[:idx + 4]
                    return True
                return False

    def data_received(self, data: bytes) -> None:
        if self.waiter is None or self.waiter.done():
            return

        if self.in_headers:
            self.buf.extend(data)
            sep = self.buf.find(b"\r\n\r\n")
            if sep < 0:
                if len(self.buf) > 65536:
                    self._finish(False, "hdr_overflow")
                return
            hdr_raw = bytes(self.buf[:sep])
            self.hdr_bytes = sep + 4
            rem_len = len(self.buf) - (sep + 4)
            rem_bytes = bytes(self.buf[sep + 4:]) if rem_len > 0 else b""
            self.buf.clear()
            self.in_headers = False

            lines = hdr_raw.split(b"\r\n")
            if not lines:
                self._finish(False, "empty_hdr")
                return
            parts = lines[0].split()
            if len(parts) < 2 or not parts[0].startswith(b"HTTP/"):
                self._finish(False, "bad_status_line")
                return
            try:
                self.status_code = int(parts[1])
            except ValueError:
                self._finish(False, "bad_status_code")
                return

            for ln in lines[1:]:
                col = ln.find(b":")
                if col < 0:
                    continue
                k = ln[:col].strip().lower()
                if k == b"content-length":
                    try:
                        self.content_length = int(ln[col + 1:].strip())
                    except ValueError:
                        self._finish(False, "bad_content_length")
                        return
                elif k == b"connection":
                    if b"close" in ln[col + 1:].lower():
                        self.conn_close = True
                elif k == b"transfer-encoding":
                    if b"chunked" in ln[col + 1:].lower():
                        self.chunked = True

            if rem_len > 0:
                if self.chunked:
                    self._feed_body(rem_bytes)
                else:
                    self.body_received += rem_len
                    if self.content_length >= 0 and self.body_received >= self.content_length:
                        self._check_complete()
            elif self.content_length == 0:
                self._check_complete()
        else:
            self._feed_body(data)

    def _feed_body(self, data: bytes) -> None:
        if self.chunked:
            done = self._consume_chunked(data)
            if done and self.waiter is not None and not self.waiter.done():
                self._check_complete()
            return
        self.body_received += len(data)
        if self.content_length >= 0 and self.body_received >= self.content_length:
            self._check_complete()

    def _check_complete(self) -> None:
        ok = (self.status_code == 200)
        reason = ""
        if not ok:
            reason = f"http_{self.status_code}"
        elif self.content_length >= 0 and self.body_received != self.content_length:
            ok = False
            reason = "cl_mismatch"
        elif self.expected_bytes > 0 and self.body_received != self.expected_bytes:
            ok = False
            reason = f"len_mismatch_{self.body_received}"
        self._finish(ok, reason)

    def eof_received(self) -> Optional[bool]:
        self.closed = True
        self.conn_close = True
        if self.waiter is not None and not self.waiter.done():
            if not self.in_headers and self.content_length < 0 and not self.chunked:
                self._check_complete()
            elif not self.in_headers and self.content_length >= 0 and self.body_received >= self.content_length:
                self._check_complete()
            else:
                self._finish(False, "premature_eof")
        return False

    def connection_lost(self, exc: Optional[Exception]) -> None:
        self.closed = True
        self.conn_close = True
        if self.waiter is not None and not self.waiter.done():
            if not self.in_headers and self.content_length < 0 and not self.chunked and exc is None:
                self._check_complete()
            else:
                self._finish(False, "conn_lost")


# ---------------------------------------------------------------------------
# Worker Process (Keep-Alive Saturation, Cold-TLS, and Stepped Continuous Soak)
# ---------------------------------------------------------------------------

def _raise_nofile() -> None:
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        target = min(hard, 65536)
        if soft < target:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
    except Exception:
        pass


def _worker_main(
    cfg: dict,
    out_q: mp.Queue,
    ready_ev: mp.Event,
    start_ev: mp.Event,
    warmed_ev: Optional[mp.Event] = None,
    measure_ev: Optional[mp.Event] = None,
) -> None:
    _raise_nofile()
    asyncio.run(_worker_async(cfg, out_q, ready_ev, start_ev, warmed_ev, measure_ev))


async def _worker_async(
    cfg: dict,
    out_q: mp.Queue,
    ready_ev: mp.Event,
    start_ev: mp.Event,
    warmed_ev: Optional[mp.Event] = None,
    measure_ev: Optional[mp.Event] = None,
) -> None:
    loop = asyncio.get_running_loop()
    mode = cfg["mode"]  # "keepalive", "cold_tls", "soak"
    host_ip = cfg["host_ip"]
    port = cfg["port"]
    sni_host = cfg["sni_host"]
    path = cfg["path"]
    use_tls = cfg["use_tls"]
    cafile = cfg["cafile"]
    expected_bytes = cfg["expected_bytes"]
    timeout_s = cfg["timeout_s"]
    worker_id = cfg["worker_id"]

    ssl_ctx = make_tls13_context(cafile, no_ticket=(mode == "cold_tls")) if use_tls else None

    if mode == "cold_tls":
        req_bytes = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {sni_host}\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode("ascii")
    else:
        req_bytes = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {sni_host}\r\n"
            f"Connection: keep-alive\r\n"
            f"\r\n"
        ).encode("ascii")

    # Shared mutable per-second stats in this worker
    cur_sec = {"reqs": 0, "bytes": 0, "errs": 0, "conns": 0, "reused": 0, "hist": {}, "hs_hist": {}, "err_reasons": {}}
    total = {"reqs": 0, "bytes": 0, "errs": 0, "conns": 0, "reused": 0, "hist": {}, "hs_hist": {}, "err_reasons": {}}
    stop_flag = False
    measuring = False
    init_connected = 0

    def record_ok(lat_us: int, nbytes: int, hs_us: int = -1) -> None:
        if not measuring:
            return
        b = us_to_bucket(lat_us)
        cur_sec["reqs"] += 1
        cur_sec["bytes"] += nbytes
        cur_sec["hist"][b] = cur_sec["hist"].get(b, 0) + 1
        total["reqs"] += 1
        total["bytes"] += nbytes
        total["hist"][b] = total["hist"].get(b, 0) + 1
        if hs_us >= 0:
            hb = us_to_bucket(hs_us)
            cur_sec["hs_hist"][hb] = cur_sec["hs_hist"].get(hb, 0) + 1
            total["hs_hist"][hb] = total["hs_hist"].get(hb, 0) + 1

    def record_err(reason: str) -> None:
        if not measuring:
            return
        cur_sec["errs"] += 1
        cur_sec["err_reasons"][reason] = cur_sec["err_reasons"].get(reason, 0) + 1
        total["errs"] += 1
        total["err_reasons"][reason] = total["err_reasons"].get(reason, 0) + 1

    def record_conn(reused: bool = False) -> None:
        if measuring:
            cur_sec["conns"] += 1
            total["conns"] += 1
            if reused:
                cur_sec["reused"] += 1
                total["reused"] += 1

    async def open_conn():
        t_c0 = time.perf_counter_ns()
        if use_tls:
            transport, proto = await asyncio.wait_for(
                loop.create_connection(
                    lambda: FastHttp11Protocol(expected_bytes),
                    host_ip,
                    port,
                    ssl=ssl_ctx,
                    server_hostname=sni_host,
                    ssl_handshake_timeout=timeout_s,
                ),
                timeout=timeout_s,
            )
            ssl_obj = transport.get_extra_info("ssl_object")
            reused = bool(getattr(ssl_obj, "session_reused", False)) if ssl_obj else False
        else:
            transport, proto = await asyncio.wait_for(
                loop.create_connection(
                    lambda: FastHttp11Protocol(expected_bytes),
                    host_ip,
                    port,
                ),
                timeout=timeout_s,
            )
            reused = False
        hs_us = (time.perf_counter_ns() - t_c0) // 1000
        record_conn(reused)
        return transport, proto, hs_us

    async def keepalive_slot(slot_idx: int) -> None:
        nonlocal init_connected
        transport = None
        proto = None
        need_reconnect_timed = False
        counted_init = False
        while not stop_flag:
            t_req0 = time.perf_counter_ns()
            if transport is None or proto is None or proto.closed or transport.is_closing():
                try:
                    if not need_reconnect_timed:
                        t_req0 = time.perf_counter_ns()
                    transport, proto, _ = await open_conn()
                    if not counted_init:
                        counted_init = True
                        init_connected += 1
                    if not need_reconnect_timed:
                        t_req0 = time.perf_counter_ns()
                except asyncio.CancelledError:
                    break
                except Exception as e:
                    record_err(f"connect_{type(e).__name__}")
                    transport = None
                    proto = None
                    await asyncio.sleep(0.01)
                    continue

            try:
                fut = proto.reset_for_request(loop)
                transport.write(req_bytes)
                ok, status, body_len, hdr_len, conn_close, reason = await asyncio.wait_for(fut, timeout=timeout_s)
                lat_us = (time.perf_counter_ns() - t_req0) // 1000
                if ok:
                    record_ok(lat_us, body_len)
                else:
                    record_err(reason or f"http_{status}")
                    conn_close = True
                if conn_close or proto.closed:
                    try:
                        transport.close()
                    except Exception:
                        pass
                    transport = None
                    proto = None
                    # Server closed connection -> next request honestly includes reconnect cost!
                    need_reconnect_timed = True
                else:
                    need_reconnect_timed = False
            except asyncio.CancelledError:
                break
            except asyncio.TimeoutError:
                record_err("req_timeout")
                if transport is not None:
                    try:
                        transport.close()
                    except Exception:
                        pass
                transport = None
                proto = None
                need_reconnect_timed = True
            except Exception as e:
                record_err(f"io_{type(e).__name__}")
                if transport is not None:
                    try:
                        transport.close()
                    except Exception:
                        pass
                transport = None
                proto = None
                need_reconnect_timed = True

        if transport is not None:
            try:
                transport.close()
            except Exception:
                pass

    async def cold_tls_slot(slot_idx: int) -> None:
        while not stop_flag:
            t0 = time.perf_counter_ns()
            transport = None
            try:
                transport, proto, hs_us = await open_conn()
                fut = proto.reset_for_request(loop)
                transport.write(req_bytes)
                ok, status, body_len, hdr_len, _, reason = await asyncio.wait_for(fut, timeout=timeout_s)
                lat_us = (time.perf_counter_ns() - t0) // 1000
                if ok:
                    record_ok(lat_us, body_len, hs_us=hs_us)
                else:
                    record_err(reason or f"http_{status}")
            except asyncio.CancelledError:
                break
            except asyncio.TimeoutError:
                record_err("cold_timeout")
            except Exception as e:
                record_err(f"cold_{type(e).__name__}")
                await asyncio.sleep(0.005)
            finally:
                if transport is not None:
                    try:
                        transport.close()
                    except Exception:
                        pass

    ready_ev.set()
    # Wait for synchronized start signal
    while not start_ev.is_set():
        await asyncio.sleep(0.005)

    tasks: List[asyncio.Task] = []

    if mode == "soak":
        schedule: List[Tuple[int, int]] = cfg["schedule"]  # [(duration_s, worker_conns), ...]
        measuring = True
        t_start = time.monotonic()
        sec_idx = 0
        total_dur = sum(d for d, _ in schedule)
        step_ends = []
        acc_t = 0
        for d, c_w in schedule:
            acc_t += d
            step_ends.append((acc_t, c_w))

        def set_concurrency(target_c: int) -> None:
            nonlocal tasks
            cur_c = len(tasks)
            if target_c > cur_c:
                for i in range(cur_c, target_c):
                    tasks.append(asyncio.create_task(keepalive_slot(i)))
            elif target_c < cur_c:
                for t in tasks[target_c:]:
                    t.cancel()
                tasks = tasks[:target_c]

        cur_step_idx = 0
        set_concurrency(step_ends[0][1])

        for s in range(1, total_dur + 1):
            # Step concurrency at exact boundary BEFORE sleeping for second s
            while cur_step_idx < len(step_ends) and (s - 1) >= step_ends[cur_step_idx][0]:
                cur_step_idx += 1
                if cur_step_idx < len(step_ends):
                    set_concurrency(step_ends[cur_step_idx][1])

            target_t = t_start + s
            rem = target_t - time.monotonic()
            if rem > 0:
                await asyncio.sleep(rem)

            snap = {
                "type": "tick",
                "worker_id": worker_id,
                "t_sec": s,
                "reqs": cur_sec["reqs"],
                "bytes": cur_sec["bytes"],
                "errs": cur_sec["errs"],
                "conns": cur_sec["conns"],
                "hist": cur_sec["hist"],
                "err_reasons": cur_sec["err_reasons"],
            }
            cur_sec = {"reqs": 0, "bytes": 0, "errs": 0, "conns": 0, "reused": 0, "hist": {}, "hs_hist": {}, "err_reasons": {}}
            out_q.put(snap)

        stop_flag = True
        measuring = False
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        out_q.put({"type": "done", "worker_id": worker_id, "total": total})
    else:
        worker_conns = cfg["worker_conns"]
        warmup_s = cfg["warmup_s"]
        duration_s = cfg["duration_s"]
        slot_fn = cold_tls_slot if mode == "cold_tls" else keepalive_slot
        for i in range(worker_conns):
            tasks.append(asyncio.create_task(slot_fn(i)))

        if mode == "keepalive":
            t_wait_end = time.monotonic() + max(warmup_s, 6.0)
            while init_connected < worker_conns and time.monotonic() < t_wait_end:
                await asyncio.sleep(0.02)

        if warmup_s > 0:
            await asyncio.sleep(warmup_s)

        if warmed_ev is not None:
            warmed_ev.set()
        if measure_ev is not None:
            while not measure_ev.is_set():
                await asyncio.sleep(0.005)

        measuring = True
        t0 = time.monotonic()
        await asyncio.sleep(duration_s)
        elapsed = time.monotonic() - t0
        measuring = False
        stop_flag = True

        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        out_q.put({"type": "done", "worker_id": worker_id, "elapsed": elapsed, "total": total})


# ---------------------------------------------------------------------------
# High-level Benchmark Runners
# ---------------------------------------------------------------------------

def run_point_bench(
    host_ip: str,
    port: int,
    sni_host: str,
    path: str,
    use_tls: bool,
    cafile: Optional[str],
    expected_bytes: int,
    concurrency: int,
    duration_s: float,
    warmup_s: float,
    mode: str,
    server_root_pids: List[int],
    timeout_s: float = 10.0,
    max_workers: int = 4,
) -> dict:
    """Run one saturation or cold-TLS measurement point across multiprocessing workers."""
    n_workers = min(max_workers, max(1, concurrency))
    base = concurrency // n_workers
    rem = concurrency % n_workers

    ctx = mp.get_context("fork")
    out_q = ctx.Queue()
    ready_evs = [ctx.Event() for _ in range(n_workers)]
    warmed_evs = [ctx.Event() for _ in range(n_workers)]
    start_ev = ctx.Event()
    measure_ev = ctx.Event()
    procs = []

    for wid in range(n_workers):
        wc = base + (1 if wid < rem else 0)
        cfg = {
            "worker_id": wid,
            "mode": mode,
            "host_ip": host_ip,
            "port": port,
            "sni_host": sni_host,
            "path": path,
            "use_tls": use_tls,
            "cafile": cafile,
            "expected_bytes": expected_bytes,
            "worker_conns": wc,
            "warmup_s": warmup_s,
            "duration_s": duration_s,
            "timeout_s": timeout_s,
        }
        p = ctx.Process(
            target=_worker_main,
            args=(cfg, out_q, ready_evs[wid], start_ev, warmed_evs[wid], measure_ev),
        )
        p.start()
        procs.append(p)

    for ev in ready_evs:
        if not ev.wait(timeout=20.0):
            for p in procs:
                p.terminate()
            raise RuntimeError("Worker failed to reach ready barrier within 20s")

    start_ev.set()
    for ev in warmed_evs:
        if not ev.wait(timeout=max(warmup_s, 6.0) + 20.0):
            for p in procs:
                p.terminate()
            raise RuntimeError("Worker failed to reach warmup barrier")

    proc_before = sample_proc_tree(server_root_pids) if server_root_pids else None
    t_wall0 = time.monotonic()
    measure_ev.set()

    # Poll server peak VmHWM/VmRSS/open_fds during active window
    peak_hwm_kb = proc_before["vm_hwm_kb"] if proc_before else 0
    peak_rss_kb = proc_before["vm_rss_kb"] if proc_before else 0
    peak_fds = proc_before["open_fds"] if proc_before else 0
    peak_procs = proc_before["pids_alive"] if proc_before else 0

    results = []
    deadline = time.monotonic() + duration_s + 30.0
    while len(results) < n_workers and time.monotonic() < deadline:
        try:
            msg = out_q.get(timeout=0.5)
            if msg.get("type") == "done":
                results.append(msg)
        except Exception:
            pass
        if server_root_pids:
            st = sample_proc_tree(server_root_pids)
            if st["vm_hwm_kb"] > peak_hwm_kb:
                peak_hwm_kb = st["vm_hwm_kb"]
            if st["vm_rss_kb"] > peak_rss_kb:
                peak_rss_kb = st["vm_rss_kb"]
            if st["open_fds"] > peak_fds:
                peak_fds = st["open_fds"]
            if st["pids_alive"] > peak_procs:
                peak_procs = st["pids_alive"]

    for p in procs:
        p.join(timeout=5.0)
        if p.is_alive():
            p.terminate()
            p.join(timeout=2.0)

    # Brief settle for reaped children / closed sockets
    time.sleep(0.25)
    t_wall1 = time.monotonic()
    proc_after = sample_proc_tree(server_root_pids) if server_root_pids else None

    tot_reqs = 0
    tot_bytes = 0
    tot_errs = 0
    tot_conns = 0
    tot_reused = 0
    merged_hist: Dict[int, int] = {}
    merged_hs_hist: Dict[int, int] = {}
    err_reasons: Dict[str, int] = {}
    elapsed_vals = []

    for r in results:
        elapsed_vals.append(r["elapsed"])
        t = r["total"]
        tot_reqs += t["reqs"]
        tot_bytes += t["bytes"]
        tot_errs += t["errs"]
        tot_conns += t["conns"]
        tot_reused += t.get("reused", 0)
        merge_sparse_hist(merged_hist, t["hist"])
        merge_sparse_hist(merged_hs_hist, t["hs_hist"])
        for k, v in t["err_reasons"].items():
            err_reasons[k] = err_reasons.get(k, 0) + v

    elapsed_s = sum(elapsed_vals) / len(elapsed_vals) if elapsed_vals else duration_s
    rps = round(tot_reqs / elapsed_s, 2) if elapsed_s > 0 else 0.0
    mb_s = round((tot_bytes / (1024.0 * 1024.0)) / elapsed_s, 2) if elapsed_s > 0 else 0.0
    pcts = hist_percentiles(merged_hist)
    hs_pcts = hist_percentiles(merged_hs_hist) if merged_hs_hist else None

    server_cpu_pct = 0.0
    if proc_before and proc_after:
        wall_dt = max(0.1, t_wall1 - t_wall0)
        dticks = max(0, proc_after["cpu_ticks_total"] - proc_before["cpu_ticks_total"])
        server_cpu_pct = round(100.0 * (dticks / CLK_TCK) / wall_dt, 1)
        if proc_after["vm_hwm_kb"] > peak_hwm_kb:
            peak_hwm_kb = proc_after["vm_hwm_kb"]

    telem = sample_pi5_telemetry()

    out = {
        "mode": mode,
        "concurrency": concurrency,
        "duration_s": round(elapsed_s, 2),
        "requests": tot_reqs,
        "bytes": tot_bytes,
        "connections_opened": tot_conns,
        "tls_sessions_reused": tot_reused,
        "errors": tot_errs,
        "err_reasons": err_reasons,
        "rps": rps,
        "mb_s": mb_s,
        "p50_ms": pcts["p50"],
        "p95_ms": pcts["p95"],
        "p99_ms": pcts["p99"],
        "server_peak_vm_hwm_kb": peak_hwm_kb,
        "server_peak_vm_rss_kb": peak_rss_kb,
        "server_peak_open_fds": peak_fds,
        "server_peak_procs": peak_procs,
        "server_post_open_fds": proc_after["open_fds"] if proc_after else 0,
        "server_post_zombies": proc_after["zombies"] if proc_after else 0,
        "server_cpu_pct": server_cpu_pct,
        "cpu_temp_c": telem["cpu_temp_c"],
        "cpu_freq_mhz": telem["cpu_freq_mhz"],
        "throttled_hex": telem["throttled_hex"],
    }
    if hs_pcts is not None:
        out["tls_hs_p50_ms"] = hs_pcts["p50"]
        out["tls_hs_p95_ms"] = hs_pcts["p95"]
        out["tls_hs_p99_ms"] = hs_pcts["p99"]
    return out


def run_continuous_soak(
    host_ip: str,
    port: int,
    sni_host: str,
    path: str,
    use_tls: bool,
    cafile: Optional[str],
    expected_bytes: int,
    schedule: List[Tuple[int, int]],  # [(dur_s, total_concurrency), ...]
    server_root_pids: List[int],
    csv_path: str,
    timeout_s: float = 15.0,
    max_workers: int = 4,
) -> dict:
    """Run a stepped continuous soak test and emit 1-second-resolution CSV + summary."""
    total_dur = sum(d for d, _ in schedule)
    n_workers = max_workers

    # Split concurrency schedule cleanly across n_workers
    worker_schedules: List[List[Tuple[int, int]]] = [[] for _ in range(n_workers)]
    sec_to_conc: Dict[int, int] = {}
    s_cur = 1
    for d, c_tot in schedule:
        base = c_tot // n_workers
        rem = c_tot % n_workers
        for wid in range(n_workers):
            worker_schedules[wid].append((d, base + (1 if wid < rem else 0)))
        for _ in range(d):
            sec_to_conc[s_cur] = c_tot
            s_cur += 1

    idle_before = sample_proc_tree(server_root_pids) if server_root_pids else {}
    telem_before = sample_pi5_telemetry()

    ctx = mp.get_context("fork")
    out_q = ctx.Queue()
    ready_evs = [ctx.Event() for _ in range(n_workers)]
    start_ev = ctx.Event()
    procs = []

    for wid in range(n_workers):
        cfg = {
            "worker_id": wid,
            "mode": "soak",
            "host_ip": host_ip,
            "port": port,
            "sni_host": sni_host,
            "path": path,
            "use_tls": use_tls,
            "cafile": cafile,
            "expected_bytes": expected_bytes,
            "schedule": worker_schedules[wid],
            "timeout_s": timeout_s,
        }
        p = ctx.Process(target=_worker_main, args=(cfg, out_q, ready_evs[wid], start_ev))
        p.start()
        procs.append(p)

    for ev in ready_evs:
        if not ev.wait(timeout=20.0):
            for p in procs:
                p.terminate()
            raise RuntimeError("Soak worker failed to reach ready barrier")

    t_start = time.monotonic()
    start_ev.set()

    # Collect per-second ticks from all workers + sample Pi 5 telemetry every 1.0s
    ticks_by_sec: Dict[int, List[dict]] = {}
    telem_by_sec: Dict[int, dict] = {}
    proc_by_sec: Dict[int, dict] = {}
    done_count = 0

    next_sample_sec = 1
    deadline = t_start + total_dur + 30.0

    while (done_count < n_workers or next_sample_sec <= total_dur) and time.monotonic() < deadline:
        now = time.monotonic()
        if next_sample_sec <= total_dur and now >= t_start + next_sample_sec - 0.15:
            telem_by_sec[next_sample_sec] = sample_pi5_telemetry()
            proc_by_sec[next_sample_sec] = sample_proc_tree(server_root_pids) if server_root_pids else {}
            next_sample_sec += 1
        try:
            msg = out_q.get(timeout=0.1)
            mtype = msg.get("type")
            if mtype == "tick":
                ticks_by_sec.setdefault(msg["t_sec"], []).append(msg)
            elif mtype == "done":
                done_count += 1
        except Exception:
            pass

    for p in procs:
        p.join(timeout=5.0)
        if p.is_alive():
            p.terminate()
            p.join(timeout=2.0)

    # Wait 2.0s after all client sockets close so server finishes draining & closing FDs
    time.sleep(2.0)
    idle_after = sample_proc_tree(server_root_pids) if server_root_pids else {}
    telem_after = sample_pi5_telemetry()

    os.makedirs(os.path.dirname(os.path.abspath(csv_path)), exist_ok=True)
    header = [
        "t_sec", "concurrency", "rps", "mb_s",
        "p50_ms", "p95_ms", "p99_ms", "errors",
        "cpu_temp_c", "cpu_freq_mhz", "throttled_hex",
        "vm_hwm_kb", "vm_rss_kb", "open_fds", "load_1m",
    ]

    total_reqs = 0
    total_bytes = 0
    total_errs = 0
    total_conns = 0
    all_hist: Dict[int, int] = {}
    all_err_reasons: Dict[str, int] = {}
    step_agg: Dict[int, dict] = {}
    temps = []
    freqs = []
    throttles = set()
    max_hwm = 0
    max_rss = 0
    max_fds = 0
    max_zombies = 0

    with open(csv_path, "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(header)
        for s in range(1, total_dur + 1):
            conc = sec_to_conc[s]
            tlist = ticks_by_sec.get(s, [])
            s_reqs = sum(x["reqs"] for x in tlist)
            s_bytes = sum(x["bytes"] for x in tlist)
            s_errs = sum(x["errs"] for x in tlist)
            s_conns = sum(x["conns"] for x in tlist)
            s_hist: Dict[int, int] = {}
            for x in tlist:
                merge_sparse_hist(s_hist, x["hist"])
                merge_sparse_hist(all_hist, x["hist"])
                for ek, ev in x["err_reasons"].items():
                    all_err_reasons[ek] = all_err_reasons.get(ek, 0) + ev

            pcts = hist_percentiles(s_hist)
            s_mb = round(s_bytes / (1024.0 * 1024.0), 2)
            tel = telem_by_sec.get(s, telem_after)
            pst = proc_by_sec.get(s, {})

            hwm = pst.get("vm_hwm_kb", 0)
            rss = pst.get("vm_rss_kb", 0)
            fds = pst.get("open_fds", 0)
            zmb = pst.get("zombies", 0)

            temps.append(tel["cpu_temp_c"])
            freqs.append(tel["cpu_freq_mhz"])
            throttles.add(tel["throttled_hex"])
            max_hwm = max(max_hwm, hwm)
            max_rss = max(max_rss, rss)
            max_fds = max(max_fds, fds)
            max_zombies = max(max_zombies, zmb)

            total_reqs += s_reqs
            total_bytes += s_bytes
            total_errs += s_errs
            total_conns += s_conns

            st_a = step_agg.setdefault(conc, {"secs": 0, "reqs": 0, "bytes": 0, "errs": 0, "hist": {}})
            st_a["secs"] += 1
            st_a["reqs"] += s_reqs
            st_a["bytes"] += s_bytes
            st_a["errs"] += s_errs
            merge_sparse_hist(st_a["hist"], s_hist)

            w.writerow([
                s, conc, s_reqs, s_mb,
                pcts["p50"], pcts["p95"], pcts["p99"], s_errs,
                tel["cpu_temp_c"], tel["cpu_freq_mhz"], tel["throttled_hex"],
                hwm, rss, fds, tel["load_1m"],
            ])

    overall_pcts = hist_percentiles(all_hist)
    per_step = []
    for _, c_tot in schedule:
        a = step_agg[c_tot]
        sp = hist_percentiles(a["hist"])
        per_step.append({
            "concurrency": c_tot,
            "duration_s": a["secs"],
            "requests": a["reqs"],
            "rps": round(a["reqs"] / max(1, a["secs"]), 2),
            "mb_s": round((a["bytes"] / (1024.0 * 1024.0)) / max(1, a["secs"]), 2),
            "p50_ms": sp["p50"],
            "p95_ms": sp["p95"],
            "p99_ms": sp["p99"],
            "errors": a["errs"],
        })

    soak_cpu_pct = 0.0
    if idle_before and idle_after:
        dticks = max(0, idle_after.get("cpu_ticks_total", 0) - idle_before.get("cpu_ticks_total", 0))
        soak_cpu_pct = round(100.0 * (dticks / CLK_TCK) / max(1.0, float(total_dur)), 1)

    return {
        "duration_s": total_dur,
        "schedule": [{"duration_s": d, "concurrency": c} for d, c in schedule],
        "total_requests": total_reqs,
        "total_bytes": total_bytes,
        "total_connections_opened": total_conns,
        "avg_rps": round(total_reqs / max(1, total_dur), 2),
        "avg_mb_s": round((total_bytes / (1024.0 * 1024.0)) / max(1, total_dur), 2),
        "avg_server_cpu_pct": soak_cpu_pct,
        "p50_ms": overall_pcts["p50"],
        "p95_ms": overall_pcts["p95"],
        "p99_ms": overall_pcts["p99"],
        "total_errors": total_errs,
        "err_reasons": all_err_reasons,
        "per_step": per_step,
        "thermal": {
            "start_c": telem_before["cpu_temp_c"],
            "min_c": min(temps) if temps else 0.0,
            "max_c": max(temps) if temps else 0.0,
            "end_c": telem_after["cpu_temp_c"],
            "min_freq_mhz": min(freqs) if freqs else 0.0,
            "max_freq_mhz": max(freqs) if freqs else 0.0,
            "throttled_values_seen": sorted(throttles),
        },
        "process_health": {
            "idle_before": idle_before,
            "idle_after": idle_after,
            "peak_vm_hwm_kb": max_hwm,
            "peak_vm_rss_kb": max_rss,
            "peak_open_fds": max_fds,
            "max_zombies": max_zombies,
            "fd_leak": (idle_after.get("open_fds", 0) > idle_before.get("open_fds", 0) + 4) if idle_before else False,
            "crashed": (idle_after.get("pids_alive", 0) < idle_before.get("pids_alive", 0)) if idle_before else False,
        },
        "csv_path": csv_path,
    }


def parse_schedule(spec: str) -> List[Tuple[int, int]]:
    out = []
    for part in spec.split(","):
        d_s, c_s = part.strip().split(":")
        out.append((int(d_s), int(c_s)))
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description="Pi 5 high-concurrency TLS 1.3 / HTTP benchmark & soak tool")
    ap.add_argument("--mode", choices=["verify", "keepalive", "cold_tls", "soak"], required=True)
    ap.add_argument("--host-ip", default="127.0.0.1")
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--sni", default="interplane.io")
    ap.add_argument("--path", default="/")
    ap.add_argument("--tls", action="store_true")
    ap.add_argument("--cafile", default=None)
    ap.add_argument("--expected-bytes", type=int, default=0)
    ap.add_argument("--expected-sha256", default=None)
    ap.add_argument("--concurrency", type=int, default=64)
    ap.add_argument("--duration", type=float, default=10.0)
    ap.add_argument("--warmup", type=float, default=1.0)
    ap.add_argument("--schedule", default="30:64,30:128,30:256,30:512")
    ap.add_argument("--server-pids", default="", help="Comma-separated root PIDs of sandbox server")
    ap.add_argument("--csv", default="/tmp/soak.csv")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--timeout", type=float, default=10.0)
    args = ap.parse_args()

    _raise_nofile()
    server_pids = [int(x) for x in args.server_pids.split(",") if x.strip().isdigit()]

    if args.mode == "verify":
        res = verify_single_request(
            args.host_ip, args.port, args.sni, args.path,
            args.tls, args.cafile,
            args.expected_sha256,
            args.expected_bytes if args.expected_bytes > 0 else None,
        )
        print(json.dumps(res, indent=2))
        sys.exit(0 if res["ok"] else 1)

    if args.mode in ("keepalive", "cold_tls"):
        res = run_point_bench(
            args.host_ip, args.port, args.sni, args.path,
            args.tls, args.cafile, args.expected_bytes,
            args.concurrency, args.duration, args.warmup,
            args.mode, server_pids,
            timeout_s=args.timeout, max_workers=args.workers,
        )
        print(json.dumps(res, indent=2))
        return

    if args.mode == "soak":
        sched = parse_schedule(args.schedule)
        res = run_continuous_soak(
            args.host_ip, args.port, args.sni, args.path,
            args.tls, args.cafile, args.expected_bytes,
            sched, server_pids, args.csv,
            timeout_s=args.timeout, max_workers=args.workers,
        )
        print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
