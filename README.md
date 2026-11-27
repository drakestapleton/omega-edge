# `omega-edge`

A pure seeded-OM-2 (`om2`) RFC 8446 TLS 1.3 edge server, Layer-4 SNI passthrough router, and HTTP/1.1 static & reverse-proxy stack compiled directly to static Linux AArch64 ELF binaries (`ldd: not a dynamic executable`) with **zero C, zero `gcc`, zero `libc`, zero OpenSSL, and zero heap allocation**.

Nothing here is for sale. There is no login, no email wall, no waitlist, no telemetry, and no cookies. Every `.om` source file, build script, security gate, and raw Raspberry Pi 5 benchmark receipt is in this repository so you can verify every number offline on your own hardware.

- **Full Engineering & Security Report:** [`docs/reports/pi5-soak-20261127.md`](docs/reports/pi5-soak-20261127.md) (complete Pi 5 TLS 1.3 saturation ladder, 120s stepped soak, `omega-tunnel` LAN benchmarks, `33/33` security gate, honest boundaries, and SHA-256 provenance)
- **Live Web Report (Vector Charts):** [https://interplane.io/omega/edge/](https://interplane.io/omega/edge/)
- **Primary Mirror (Interplane):** `https://interplane.io/drakestapleton/omega-edge.git`
- **Public Mirror (GitHub):** `https://github.com/drakestapleton/omega-edge`
- **Immutable Pi 5 Evidence Bundle (`2026-11-27`):** [`docs/evidence/pi5-soak-20261127/`](docs/evidence/pi5-soak-20261127/)
  - Raw machine-readable ladder + soak summary: [`bench_pi5_results.json`](docs/evidence/pi5-soak-20261127/bench_pi5_results.json)
  - 120-second 1 Hz Omega soak telemetry: [`soak_omega_pi5.csv`](docs/evidence/pi5-soak-20261127/soak_omega_pi5.csv)
  - 60-second 1 Hz Nginx reference soak telemetry: [`soak_nginx_pi5.csv`](docs/evidence/pi5-soak-20261127/soak_nginx_pi5.csv)
  - 33/33 Pi 5 security & cipher-parity gate log: [`security_gate_pi5.txt`](docs/evidence/pi5-soak-20261127/security_gate_pi5.txt)
  - Hardware, OS, Nginx, and binary SHA-256 provenance: [`env_pi5.txt`](docs/evidence/pi5-soak-20261127/env_pi5.txt)
  - Cryptographic checksums: [`SHA256SUMS.txt`](docs/evidence/pi5-soak-20261127/SHA256SUMS.txt)

---

## Executive Summary (Raspberry Pi 5 Hardware Receipts)

All head-to-head measurements ran on the exact same physical **Raspberry Pi 5 Model B Rev 1.0** (`4× Cortex-A76 @ 2.4 GHz`, `7.7 GiB` RAM, Ubuntu `7.0.0-1023-raspi` `aarch64`), on isolated loopback (`127.0.0.1`) ports, serving the exact same static files with the exact same ephemeral ECDSA P-256 SAN certificate, `4` worker processes, `access_log off`, and TLS 1.3 only, against stock **`nginx/1.28.3` built with OpenSSL 3.5.5** (which uses ARMv8 hardware `AES`/`PMULL`/`SHA2` instructions).

### Where Pure-OM-2 `omega-edge-v3-opt` Wins

1. **Sustained 2-minute stepped high-concurrency TLS 1.3 soak (`C=64 -> 128 -> 256 -> 512`, `interplane.io` `57,703 B`):**
   - `omega-edge-v3-opt`: **`3,312.61 RPS` avg (`182.29 MB/s`)**, **`397,513` requests (`21.37 GiB`)**, `p50 = 48.25 ms`, **`p99 = 290.5 ms`**, **`0` errors**, peak `VmHWM` **`13,276 KiB` (`12.96 MiB`)**, `0` FD leaks (`19 -> 19`), `0` crashes, `2,400.0 MHz` locked (`56.2°C -> 78.2°C`, `throttled=0x0`).
   - `nginx/1.28.3` (60s matched 4-step soak): `2,441.97 RPS` avg (`134.38 MB/s`), `146,518` requests, `p50 = 65.45 ms`, `p99 = 665.5 ms`, `0` errors, peak `VmHWM` `60,184 KiB` (`58.77 MiB`).
   - Delta: **`+35.7%` higher sustained RPS**, **`2.29×` lower p99 latency**, and **`4.53×` less peak RAM**.
2. **High-concurrency TLS 1.3 saturation (`C=256` and `C=1024`, `57,703 B`):**
   - At `C=256`: **`3,342.6 RPS`** (`p99 = 202.5 ms`) vs `nginx` `1,891.4 RPS` (`p99 = 593.5 ms`) — **`+76.7%` RPS**.
   - At `C=1024`: **`2,776.5 RPS`** (`p99 = 1,515 ms`, `16,380 KiB` / `16.0 MiB` HWM) vs `nginx` `2,356.3 RPS` (`p99 = 2,725 ms`, `93,776 KiB` / `91.6 MiB` HWM) — **`+17.8%` RPS**, **`1.80×` tighter p99**, **`5.72×` less RAM**, `0` errors.
3. **Large payload (`www.aienos.com` `215,003 B`) under `C=512` saturation:**
   - `omega-edge-v3-opt` holds `612.8 RPS` (`p99 = 1,745 ms`, `19,376 KiB` / `18.9 MiB` HWM) vs `nginx` `628.0 RPS` (`p99 = 2,935 ms`, `93,624 KiB` / `91.4 MiB` HWM) — within `2.4%` throughput with **`1.68×` lower p99** and **`4.83×` less RAM**.
4. **Footprint & zero-dependency attack surface:**
   - `omega-edge-v3-opt` is **`423,224 B` (`413.3 KiB`)** static AArch64 ELF; `omega-sni` is **`28,188 B` (`27.5 KiB`)**; `omega-httpd` is **`32,620 B` (`31.9 KiB`)**. Zero C, zero `libc`, zero OpenSSL, zero dynamic linker.
5. **Plaintext small-body HTTP/1.1 at `C=1..64` (`omega-httpd` vs `nginx`):**
   - `C=1`: **`20,533.7`** vs `19,184.1 RPS`; `C=64`: **`61,886.3`** vs `57,881.2 RPS` using **`660 KiB` vs `93,624 KiB` RAM (`141.9×` less RAM)**.

### Where `nginx/1.28.3` (OpenSSL 3.5.5) Wins

1. **Cold TLS 1.3 handshakes (`reused=0`, fresh X25519 + ECDSA P-256):**
   - `nginx` wins decisively: **`292.5 RPS` (`2.77 ms` handshake p50)** at `C=1` and **`826.5 RPS`** at `C=64` vs `omega-edge-v3-opt` `118.8 RPS` (`6.25 ms` handshake p50) at `C=1` and `496.0 RPS` at `C=64`. OpenSSL uses hand-tuned ARMv8 assembly P-256/X25519 and hardware `AES`/`PMULL`/`SHA2`; pure OM-2 currently executes portable integer instructions without hardware crypto intrinsics.
2. **Low-to-medium Keep-Alive TLS 1.3 bursts (`C=1..128`):**
   - On `57,703 B`: `nginx` reaches `1,734.6 RPS` (`C=1`), `4,327.8 RPS` (`C=64`, `+28.8%` over Omega's `3,361.0`), and `4,198.2 RPS` (`C=128`).
   - On `215,003 B`: `nginx` reaches `1,757.7 RPS` (`360.4 MB/s`) at `C=1` vs Omega's `410.0 RPS` (`84.1 MB/s`) via Cortex-A76 hardware AES-GCM.
3. **Plaintext static file `sendfile` & high-concurrency `/plaintext` (`C=256..1024`):**
   - `nginx` serves plaintext `57,703 B` via kernel `sendfile` up to `20,157.9 RPS` (`1,109.3 MB/s`) at `C=512`, and holds `54,005.1 RPS` on `/plaintext` at `C=1024` via `epoll` vs `omega-httpd`'s `45,272.6 RPS` via `ppoll`.
4. **Protocol breadth:** `nginx` supports HTTP/2 (`h2`), HTTP/3 (`QUIC`), TLS 1.2 fallback, TLS 1.3 session tickets, RSA/Ed25519 certificates, and dynamic config files. See [What Is NOT Built Yet](#what-is-not-built-yet-honest-boundaries).

---

## Complete Chronological Rung Progression (No Cherry-Picking)

Every rung from the initial Spark Stage 3 baseline through the final Pi 5 optimized build is kept in `om/` and built by `scripts/build.sh`.

| Rung | Binary (`omc 28fca13d...`) | Size (Static ELF) | Architectural / Crypto Change | Honest Pi 5 Outcome |
|---|---|---:|---|---|
| **Stage 3 (Spark)** | `omega-edge-v3-stage3-spark` | `333,680 B` | Passed `85/85` independent red-team checks on DGX Spark (ARMv9.2). Issued unconditional `MSR DIT`. | **Trapped `SIGILL` (exit 132) on Pi 5** because Cortex-A76 (ARMv8.2-A) lacks `FEAT_DIT`. Kept archived for provenance. |
| **Rung 0 (Baseline)** | `omega-edge-v3-rung0` | `337,240 B` | Added runtime `/proc/cpuinfo` `ts_detect_dit` guard (`dit 1` on ARMv9.2, skipped on ARMv8.2 while keeping constant-time `_core` crypto + `scrub`). Same `fork(64)` + `Connection: close` + `AES-128-GCM` first. | Portable on Pi 5 (`0` crashes, `0` errors), capped at **`347.8 RPS`** (`C=128`) because every request forked + re-handshook. |
| **Rung 1 (Architecture)** | `omega-edge-v3-rung1` | `400,580 B` | 4-core `SO_REUSEPORT` `pollfds` event loop (`512` slots/worker = `2,048` TLS conns), true HTTP/1.1 Keep-Alive + pipelining, coalesced 1-send Server Flight, `16,384 B` TLS records, auto `prlimit` `RLIMIT_NOFILE=65536`, `cpuset` pinning, `getppid` watchdog. Still `AES-128-GCM` first. | **`3.06×` faster** at `C=1` (`297.0 RPS`) and **`3.12×`** at `C=64` (`1,040.9 RPS`), scaling cleanly to **`C=1024` (`1,031.4 RPS`, `0` errs, `12.6 MiB` HWM)**. |
| **Rung 2 (Direct Opt)** | `omega-edge-v3-opt` | `423,224 B` | Preferred `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`) + register-resident `om/chacha_fast.om` (`129.0 MB/s` single-core Pi 5 = `7.04×` over `aesgcm.om`, `PARITY=EXACT`) + `O_NOFOLLOW`-verified hot static slab cache (`32` entries, `4 MiB`, `5 s` TTL). | **`13.4×` faster than Rung 0** at `C=1` (`1,306.1 RPS`), **`3,361.0 RPS` (`185.0 MB/s`)** at `C=64`, **`2,776.5 RPS`** at `C=1024` (**beats `nginx` `+17.8%` at `C=1024`** and **`+35.7%` across 120s soak**). |
| **Rung 2 (Chained SNI)** | `omega-sni` + `omega-edge-v3-opt` | `28,188 B` + `423,224 B` | 4-core `SO_REUSEPORT` L4 SNI router (`1,536` sessions, `32 KiB` relay buffers, PROXY v1 real-IP header) fronting `omega-edge-v3-opt`. | **`2,666.5 RPS`** peak (`C=32`), **`1,547.2 RPS`** at `C=1024` (`0` errs, `0` FD leaks `38 -> 38`, `56.7 MiB` combined HWM). |

---

## Full Raspberry Pi 5 Head-to-Head Saturation Tables

### 1. Keep-Alive TLS 1.3 — `interplane.io` (`57,703 B`, `0` Errors Across Every Point)

Values are `RPS` (and `p50 / p99 ms` at key tiers). `Peak VmHWM` is the sum across all server processes (master + workers). Source: [`bench_pi5_results.json`](docs/evidence/pi5-soak-20261127/bench_pi5_results.json).

| Server Arm (Pi 5, 4 Workers) | `C=1` (RPS / p50) | `C=8` | `C=32` | `C=64` (RPS / p50 / p99) | `C=128` | `C=256` | `C=512` (RPS / p99) | `C=1024` (RPS / p99) | Peak `VmHWM` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Rung 0** `omega-edge-v3-rung0` (`fork(64)`, close, AES-128) | `97.2` / `10.05ms` | `323.8` | `346.7` | `333.3` / `188.5ms` / `359.5ms` | `347.8` | — | — | — | `19,532 KiB` (`19.1 MiB`) |
| **Rung 1** `omega-edge-v3-rung1` (KA, `SO_REUSEPORT`, AES-128) | `297.0` / `3.35ms` | `1,035.3` | `1,056.5` | `1,040.9` / `56.25ms` / `111.5ms` | `1,042.5` | `1,050.7` | `1,043.0` / `593.5ms` | `1,031.4` / `1,155ms` | `12,904 KiB` (`12.6 MiB`) |
| **Rung 2 Direct** `omega-edge-v3-opt` (ChaCha20 + cache) | **`1,306.1`** / `0.76ms` | `3,195.8` | `2,532.9` | **`3,361.0`** / `16.75ms` / `54.95ms` | `3,266.4` | **`3,342.6`** | `2,850.3` / `906.5ms` | **`2,776.5`** / **`1,515ms`** | **`16,380 KiB` (`16.0 MiB`)** |
| **Rung 2 Chained** `omega-sni` -> `omega-edge-v3-opt` | `499.3` / `1.97ms` | `871.8` | `2,666.5` | `2,574.5` / `22.85ms` / `66.65ms` | `2,459.2` | `2,315.6` | `1,749.4` / `1,255ms` | `1,547.2` / `3,695ms` | `58,068 KiB` (`56.7 MiB`) |
| **Pi 5 `nginx/1.28.3`** (OpenSSL 3.5.5 HW AES-256-GCM) | **`1,734.6`** / `0.64ms` | **`4,250.5`** | **`4,008.8`** | **`4,327.8`** / `14.45ms` / `22.25ms` | **`4,198.2`** | `1,891.4` | **`3,175.2`** / `873.5ms` | `2,356.3` / `2,725ms` | `93,776 KiB` (`91.6 MiB`) |

### 2. Cold TLS 1.3 Fresh Handshakes (`reused=0`, `interplane.io` `57,703 B`, `0` Errors)

| Server Arm | `C=1` RPS | `C=1` Total p50 | `C=1` Handshake p50 | `C=16` RPS | `C=64` RPS | `C=64` p99 |
|---|---:|---:|---:|---:|---:|---:|
| **Rung 0** `omega-edge-v3-rung0` | `97.6` | `10.05 ms` | `5.78 ms` | `336.2` | `336.4` | `327.5 ms` |
| **Rung 1** `omega-edge-v3-rung1` | `98.2` | `10.05 ms` | `6.26 ms` | `367.0` | `381.7` | `480.5 ms` |
| **Rung 2 Direct** `omega-edge-v3-opt` | `118.8` | `8.49 ms` | `6.25 ms` | `469.5` | `496.0` | `401.5 ms` |
| **Rung 2 Chained** `omega-sni -> opt` | `128.4` | `7.71 ms` | `6.67 ms` | `455.6` | `459.3` | `364.5 ms` |
| **Pi 5 `nginx/1.28.3`** (OpenSSL HW crypto) | **`292.5`** | **`3.29 ms`** | **`2.77 ms`** | **`822.0`** | **`826.5`** | **`135.5 ms`** |

### 3. Large Payload TLS 1.3 — `www.aienos.com` (`215,003 B`, `0` Errors)

| Server Arm | `C=1` (RPS / MB/s) | `C=8` | `C=32` | `C=64` | `C=128` | `C=256` | `C=512` (RPS / p99) | Peak `VmHWM` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Rung 2 Direct** `omega-edge-v3-opt` | `410.0` / `84.1` | `869.7` | **`1,061.8`** (`217.7 MB/s`) | `673.5` | **`749.7`** | `561.1` | `612.8` / **`1,745 ms`** | **`19,376 KiB` (`18.9 MiB`)** |
| **Pi 5 `nginx/1.28.3`** (HW AES-256-GCM) | **`1,757.7`** / `360.4` | **`1,361.6`** | `1,221.7` (`250.5 MB/s`) | **`1,176.0`** | `623.8` | **`963.0`** | **`628.0`** / `2,935 ms` | `93,624 KiB` (`91.4 MiB`) |

*(Note: During the earlier security gate, `/var/www/aienos.com/current/index.html` was `214,733 B` (`3161cbb2...`); a concurrent live SiteHub release updated it to `215,003 B` (`bfcdd6d6...`) before the ladder ran, and both Omega and Nginx served that identical `215,003 B` SHA-256 throughout the ladder.)*

### 4. Plaintext HTTP/1.1 Ceiling (Pi 5, 4 Workers, `0` Errors)

| Server Arm | Payload | `C=1` | `C=64` | `C=256` | `C=512` | `C=1024` | Peak `VmHWM` |
|---|---|---:|---:|---:|---:|---:|---:|
| **Pure-OM-2 `omega-httpd`** (`32.6 KiB`, `4× SO_REUSEPORT`) | `13 B` (`/plaintext`) | **`20,533.7`** | **`61,886.3`** (`660 KiB`) | `51,530.6` | `48,090.2` | `45,272.6` | **`4,500 KiB` (`4.4 MiB`)** |
| **Pi 5 `nginx/1.28.3`** (`epoll`, 4 workers) | `13 B` (`/plaintext`) | `19,184.1` | `57,881.2` (`93.6 MiB`) | **`57,695.9`** | **`54,203.4`** | **`54,005.1`** | `93,624 KiB` (`91.4 MiB`) |
| **Pi 5 `nginx/1.28.3`** (`sendfile`, 4 workers) | `57,703 B` (`interplane.io`) | `8,438.4` | `13,083.6` | `15,776.4` | `20,157.9` (`1,109.3 MB/s`) | `16,116.4` | `93,624 KiB` (`91.4 MiB`) |

---

## Continuous Stepped High-Load Soak (1 Hz Telemetry on Pi 5)

Full 1-second time-series logs are committed in [`soak_omega_pi5.csv`](docs/evidence/pi5-soak-20261127/soak_omega_pi5.csv) (`120` rows) and [`soak_nginx_pi5.csv`](docs/evidence/pi5-soak-20261127/soak_nginx_pi5.csv) (`60` rows).

| Metric | Pure-OM-2 `omega-edge-v3-opt` (`120 s`) | Pi 5 `nginx/1.28.3` (`60 s`) |
|---|---:|---:|
| **Stepped Concurrency Schedule** | `30s × (C=64, 128, 256, 512)` | `15s × (C=64, 128, 256, 512)` |
| **Total Requests / Bytes / Errors** | **`397,513`** / `21.37 GiB` / **`0` err** | `146,518` / `7.87 GiB` / `0` err |
| **Average Throughput** | **`3,312.61 RPS` (`182.29 MB/s`)** | `2,441.97 RPS` (`134.38 MB/s`) |
| **Overall Latency (`p50` / `p95` / `p99`)** | **`48.25 ms` / `192.5 ms` / `290.5 ms`** | `65.45 ms` / `260.5 ms` / `665.5 ms` |
| **Step `C=64` (RPS / p99)** | **`3,355.8`** / **`48.95 ms`** | `1,344.3` / `178.5 ms` |
| **Step `C=128` (RPS / p99)** | **`3,322.6`** / **`104.5 ms`** | `2,239.9` / `214.5 ms` |
| **Step `C=256` (RPS / p99)** | `3,376.3` / `202.5 ms` | **`3,952.1`** / **`137.5 ms`** |
| **Step `C=512` (RPS / p99)** | **`3,195.7`** / **`415.5 ms`** | `2,231.5` / `918.5 ms` |
| **Peak `VmHWM` RAM (all 5 procs)** | **`13,276 KiB` (`12.96 MiB`)** | `60,184 KiB` (`58.77 MiB`) |
| **Open FDs (idle before -> peak -> idle after)** | **`19 -> 531 -> 19`** (`0` leak) | `62 -> 578 -> 62` (`0` leak) |
| **Crashes / Zombies** | **`0` / `0`** | `0` / `0` |
| **Pi 5 Thermal Curve & CPU Clock** | `56.2°C -> 78.2°C` max (`68.3°C` end), **`2,400.0 MHz` locked** (`120/120 s`)* | `57.9°C -> 74.9°C` max (`68.3°C` end), `2,400.0 MHz` locked (`60/60 s`) |

*\*`vcgencmd get_throttled` returned `0x0` on `119/120` 1-second ticks plus post-soak (`1` subprocess `0.8 s` timeout at `t=5s` recorded honestly as `n/a` in CSV); CPU clock stayed `2,400.0 MHz` on all `120/120` ticks.*

```text
Stepped TLS 1.3 Soak Throughput on Raspberry Pi 5 (interplane.io 57.7 KB, 0 errors)
Concurrency   omega-edge-v3-opt (120s, 13.0 MiB)              nginx/1.28.3 (60s, 58.8 MiB)
-----------   ---------------------------------------------   ---------------------------------------------
C =  64       ##################################  3,355.8 RPS #############                      1,344.3 RPS
C = 128       #################################   3,322.6 RPS ######################             2,239.9 RPS
C = 256       ##################################  3,376.3 RPS ######################################## 3,952.1
C = 512       ################################    3,195.7 RPS ######################             2,231.5 RPS
```

---

## Security Verification (`33/33` Pi 5 + `85/85` Spark Stage 3)

Verified on both Raspberry Pi 5 ([`security_gate_pi5.txt`](docs/evidence/pi5-soak-20261127/security_gate_pi5.txt), **`33/33 PASS`**) and DGX Spark Stage 3 (`85/85 PASS`):

- **Root-Contained Component-Wise `O_NOFOLLOW` Static Serving (`10/10 PASS`):** Opens configured docroot once (`O_DIRECTORY|O_CLOEXEC`), then walks every intermediate path segment via `fchdir` + `O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC` + `fstat(S_IFDIR)`. Blocks leaf symlinks (`/leaf_sym.txt`), intermediate directory symlinks (`/symdir/hostname`, `//symdir//hostname`), nested symlinks (`/realdir/deep_sym/hostname`), and symlinked `index.html` (`/idx_sym_dir/`) fail-closed with `HTTP 403`.
- **Bounded-Loop Omega Trap-4 Guards (`3/3 PASS`):** Long path segments (`300 B` -> `403`), deep nested paths (`70` segments -> `302`/`403`/`404`), and oversized request lines (`1,100 B` -> `400`) return clean HTTP errors with zero Trap-4 drops or empty replies.
- **Strict TLS 1.3 & SNI Enforcement (`4/4 PASS`):** Refuses TLS 1.2 (`handshake_failure`) and unknown SNI hostnames (`unrecognized_name` / immediate close in `omega-sni`).
- **RFC 9112 Request Smuggling & Traversal Defense (`8/8 PASS`):** Rejects `CL.TE`, `TE.CL`, duplicate `Content-Length`, `GET`+`Transfer-Encoding`, `/../etc/passwd`, missing `Host`, duplicate `Host`, and malformed request lines with `400`/`403`.
- **3/3 RFC 8446 Cipher Suite Bit-Exact Parity (`6/6 PASS`):** `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256`, and `TLS_AES_256_GCM_SHA384` verified bit-for-bit SHA-256 exact on multi-record payloads.
- **RFC 6979 Constant-Time ECDSA P-256 (`ecdsa-sign-test`):** Passes official RFC 6979 Appendix A.2.5 KATs (`sample` and `test`), OpenSSL `CertificateVerify` cross-interop, and 1-bit tamper rejection; wipes secret key workspace (`scrub`) after signing.

---

## Verify It Yourself Today

### 1. Check Cryptographic Integrity of the Pi 5 Receipts (Any OS, Offline)

Run from the repository root:

```bash
shasum -a 256 -c docs/evidence/pi5-soak-20261127/SHA256SUMS.txt
```

### 2. Compile All Pure-OM-2 Static AArch64 Binaries (Linux AArch64)

Zero C compiler (`gcc`/`clang`) is invoked or required. Requires the pinned Linux AArch64 seeded `omc` compiler (`sha256: 28fca13d44054e26f78c33d1753fd5c005d08e9144d95985c90bd75b60885072`, or pass `ALLOW_UNPINNED_OMC=1` for another compatible `omc` build):

```bash
OMC=/path/to/omc bash scripts/build.sh
```

Verify zero dynamic library dependencies:

```bash
ldd bin/omega-edge-v3-opt bin/omega-sni bin/omega-httpd
# Expected: "not a dynamic executable" for every binary
```

### 3. Run the Self-Contained Security & 3-Cipher Parity Gate (Ephemeral Cert)

Generates an ephemeral ECDSA P-256 SAN cert in a temporary directory, tests all symlink/Trap-4/TLS-1.2/SNI/smuggling/cipher-parity gates on loopback sandbox ports, and cleans up automatically:

```bash
bash scripts/verify_security.sh
```

### 4. Reproduce High-Concurrency Saturation & 1 Hz Soak Locally

```bash
# Generate an ephemeral self-signed ECDSA P-256 cert + sample 57,703 B docroot
TMP=$(mktemp -d)
openssl ecparam -name prime256v1 -genkey -noout -out "$TMP/test.key"
openssl req -new -x509 -key "$TMP/test.key" -out "$TMP/test.crt" -days 1 \
  -subj "/CN=omega-edge-bench" -addext "subjectAltName=DNS:hopbot.org,DNS:localhost,IP:127.0.0.1"
python3 -c 'open("'"$TMP"'/index.html","wb").write(b"A"*57703)'

# Start omega-edge-v3-opt on sandbox port 18552
./bin/omega-edge-v3-opt hopbot 18552 "$TMP/test.crt" "$TMP/test.key" --no-proxy --bench --workers 4 "$TMP" &
SRV_PID=$!

# Raise client fd ceiling and run stepped soak
ulimit -n 8192
python3 scripts/bench_pi5_soak.py \
  --mode soak --port 18552 --sni hopbot.org --path / --tls --cafile "$TMP/test.crt" \
  --expected-bytes 57703 --schedule 30:64,30:128,30:256,30:512 \
  --server-pids "$SRV_PID" --csv "$TMP/soak.csv"

kill "$SRV_PID" && rm -rf "$TMP"
```

---

## What Is NOT Built Yet (Honest Boundaries)

1. **No HTTP/2 (`h2`) or HTTP/3 (`QUIC`):** ALPN negotiates `http/1.1` only. Multi-asset browser loads rely on HTTP/1.1 Keep-Alive connections rather than multiplexed `h2` streams.
2. **No TLS 1.2 fallback:** Intentionally TLS 1.3 only (`RFC 8446`). Legacy TLS 1.2-only clients receive a fatal `handshake_failure` alert.
3. **No TLS 1.3 session resumption / PSK / 0-RTT:** Every new TCP connection performs a full ephemeral X25519 + ECDSA P-256 handshake.
4. **ECDSA P-256 certificates only:** `om/ecdsa_sign.om` implements `ecdsa_secp256r1_sha256` (`0x0403`). RSA-PSS and Ed25519 server certificates are not implemented yet.
5. **No ARMv8 hardware crypto intrinsics (`AESE`/`PMULL`/`SHA2`) in `omc` yet:** Symmetric and asymmetric crypto runs in portable pure-OM-2 scalar code (`chacha_fast.om` reaches `129.0 MB/s` per Cortex-A76 core), which is why OpenSSL's hardware-accelerated path wins cold handshakes and `C=1` bursts.
6. **Bounded `ppoll` (`pollfds`) event loop rather than `epoll`:** Fixed-capacity static tables cap each `omega-edge-v3-opt` worker at `512` concurrent connections (`2,048` across 4 workers) and each `omega-sni` worker at `384` sessions (`1,536` across 4 workers).
7. **Compiled vhost routes:** Production vhost routing tables live directly in `om/edge_v3_vhosts*.om` and `om/omega_sni*.om` rather than an external config parser (arbitrary static directories can be tested via the trailing `[custom_docroot]` CLI argument).
8. **Not swapped onto public `:443` yet:** All verification and soak receipts were run on isolated loopback sandbox ports; live production `:443` remains untouched until Stage 4 cutover.

---

## Repository Layout

```text
omega-edge/
├── LICENSE                                      # Apache-2.0
├── README.md                                    # This document
├── om/
│   ├── tls/{sha2,hkdf,x25519,aesgcm,chacha,ec,ecdh}.om  # Pure-OM-2 TLS 1.3 crypto primitives
│   ├── chacha_fast.om                           # Register-resident ChaCha20-Poly1305 (129 MB/s Pi 5)
│   ├── ecdsa_sign.om, ecdsa_sign_test.om        # Constant-time RFC 6979 P-256 signer + KATs
│   ├── tls_cipher_r1.om, tls_cipher_r2.om       # Rung 1 (AES-GCM) vs Rung 2 (ChaCha20) order
│   ├── tls_server*.om                           # RFC 8446 server handshake + PEM loader + AEAD records
│   ├── edge_v3_rl.om                            # Parent-brokered per-IP rate limiter
│   ├── edge_v3_http.om, edge_v3_http_opt.om     # PROXY v1, HTTP/1.1 parser, O_NOFOLLOW, SSE, hot cache
│   ├── edge_v3_vhosts.om, edge_v3_vhosts_opt.om # Vhost routing & CLI
│   ├── edge_v3_worker_opt.om                    # 4-core SO_REUSEPORT pollfds worker loop
│   ├── omega_sni.om, omega_sni_opt.om           # L4 TLS SNI router + PROXY v1 + per-IP cap
│   ├── hopbot_edge.om                           # Stage 2b minimal single-vhost TLS 1.3 server
│   └── sha256.om, omega_httpd.om, httpd_gate.om # Plaintext HTTP/1.1 reference server + 9-gate test
├── scripts/
│   ├── build.sh                                 # Pure-OM-2 static AArch64 build (zero C / zero gcc)
│   ├── verify_security.sh                       # Self-contained ephemeral-cert security & parity gate
│   └── bench_pi5_soak.py                        # Zero-dep Python 3 saturation & 1 Hz soak harness
└── docs/
    ├── reports/
    │   └── pi5-soak-20261127.md                 # Full Pi 5 saturation, 120s soak & security report
    └── evidence/pi5-soak-20261127/
        ├── bench_pi5_results.json               # Complete Pi 5 ladder + soak JSON
        ├── soak_omega_pi5.csv                   # 120s 1 Hz Omega soak telemetry
        ├── soak_nginx_pi5.csv                   # 60s 1 Hz Nginx soak telemetry
        ├── security_gate_pi5.txt                # 33/33 Pi 5 security gate log
        ├── env_pi5.txt                          # Pi 5 hardware, OS, nginx, binary SHA-256s
        └── SHA256SUMS.txt                       # Repo-root-relative SHA-256 manifest
```

## License

Apache License 2.0 — see [`LICENSE`](LICENSE).
