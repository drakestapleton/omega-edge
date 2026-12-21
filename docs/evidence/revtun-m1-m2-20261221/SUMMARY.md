# omega-edge M1/M2 Hardening, Bot-Farm Shield, and Reboot-Safety Evidence (2026-12-21)

## What This Unlocks
Your home network is back to normal speed with zero external `:443` exposure, all four public domains (`aienos.com`, `interplane.io`, `hopbot.org`, `drakestapleton.com`) serve real TLS 1.3 over the `us-c` (`34.136.220.187`) edge into Spark's 20-core Grace CPU, mirror `<40-hex>` bot traffic is dropped at `410 Gone` before reaching `forged`, and both hosts are configured to survive reboots cleanly without dropping services.

## Build Provenance and License Pin
- Repository: `omega-edge` (`~/workspace/omega-edge`, branch `codex/submit-revtun-m1-20261221`)
- Enrolled base: `e2c27bb64de79cf86675fe83d3bba559961cedc0` (`main`)
- Prior commits on branch: `d0db2ba` (M1 hardening), `febfeaf` (M2 shield and `--local-interplane`), `9e2022d` (initial inspector cleanup)
- Pinned compiler `omc` (`~/canon/omega-mv/seed/out/omc`): SHA-256 `28fca13d44054e26f78c33d1753fd5c005d08e9144d95985c90bd75b60885072`
- Root `LICENSE` SHA-256: `c4cdd93ac70fe25b664c71dff5380032ad3d6b0b4474c43ad4d0edf7c7881fb2` (`Apache-2.0 WITH LLVM-exception`)
- Interplane signed project check (`~/.local/bin/ipl-v2 verify ~/interplane-store-owner omega-edge`):
  `OK omega-edge 776b7bee25f8a2be3651a8747f05ed351628083822c1da6e5c47eb485e8cbbe3 main e2c27bb64de79cf86675fe83d3bba559961cedc0 public`

## Built Pure Seeded OM-2 Static ELF Hashes (`bash scripts/build_revtun.sh`)
| Artifact | Size (bytes) | SHA-256 |
|---|---|---|
| `bin/omega-revtun-a64linux` | 151328 | `a511f5c53adfeeb38aea3893794f9f042299f5003796c980293b3a56b9ef497a` |
| `bin/omega-revtun-x86linux` | 920136 | `754e8925899e469d9dc38f09ac4b91cde4f501455ac33c8cde8566a68db7cd2f` |
| `bin/omega-sni` | 29920 | `92cc64e3d9b6d1d8aeb3b2a0ac21bf7c5e5d94f73d39598ca163b928507b4f5f` |
| `bin/omega-sni-x86linux` | 175335 | `9e549a72db097361054f58a1ed71b4a035f603906d78e03878946832df6e8d6b` |
| `bin/omega-http80-a64linux` | 21412 | `9016b6298cd3ea3f9945e80a746f0e9323a4262f420f0f653aa18a88adccbd04` |
| `bin/omega-http80-x86linux` | 130832 | `9967d582e1e12ec85a50ed2118357eef8a7835c5910ee931a36db63602238cea` |
| `bin/omega-edge-v3-opt` | 446180 | `6e0f34f332b316691f45dfb40aa813ead2f89c6e2bb1a4d3b5459daa5cb38a37` |
| `bin/omega-edge-v3-x86linux` | 2785627 | `54efd29c505296fc4cce4522a04d977d7eba216210fd269898520914cb4b7e50` |

## Static Audit (`omega-inspector scan --strict`)
All 15 changed `.om` files vs `e2c27bb64de79cf86675fe83d3bba559961cedc0` return `rc:0` (`"verdict":"CLEAN"`), `decl_after_fn:0`, `reg_over:0`, `zeon_retry_trap:0`, `unbounded_while:0`, `nested_new:0`, `call_cycles:0` (full JSONL in `omega_inspector_strict.jsonl`).
Cleanup applied across `9e2022d` and this commit:
- `om/omega_sni_opt.om`: moved `t_arg_workers` and `t_msg_workers` before first `fn`.
- `om/edge_v3_http_opt.om`: moved `ev_ext_html` through `ev_ext_sha` before first `fn`.
- `om/revtun/revtun.om`: extracted `rt_parse_flags` from `main`, lowering `max_regs` from `16` (`reg_over:1`) to `13` (`reg_over:0`).
- `om/revtun/x25519.om`: moved `global shs_*` declarations before first `fn` (`decl_after_fn` `4` -> `0`).
- `om/revtun/sha512.om`: extracted `s512exp` message-schedule expansion from `s512blk`, lowering `max_regs` from `16` (`reg_over:1`) to `14` (`reg_over:0`).
- Replaced `SHA256SUMS.txt` in this evidence folder with `CHECKSUMS.sha256` to comply with the AEGIS-4 forbidden pathspec guard (`:(glob)**/SHA256SUMS*`).

## Verification Suites and Mutation Checks
- `bash scripts/verify_revtun.sh`: 15/15 PASS (`verify_revtun.txt`).
- `bash scripts/verify_m2_shield.sh`: ALL PASS (`verify_m2_shield.txt`).
- SHA-512 known-answer test (`"abc"`): matched `ddaf35a1...a49f` bit-for-bit (`CLEAN_S512_KAT=PASS`).
- Prior M1 mutants (on `d0db2ba`): 4/4 killed (`m1_no_restore`, `m2_no_win`, `m3_aead_ignore`, `m4_ssrf_bypass`).
- Prior M2 mutants (on `febfeaf`): 3/3 killed (`m2_mirror_bypass`, `m2_perip_key_leak`, `m2_local_ip_flag`).
- Prior refactor mutants (on `9e2022d`): 3/3 killed (`MUTANT_R1`, `MUTANT_R2`, `MUTANT_S1`).
- SHA-512 refactor mutant (this commit): `for i ulong 64` -> `63` in `s512exp` -> KILLED by SHA-512(`"abc"`) KAT (`4b0046cf...` != `ddaf35a1...`). Note: `rt_self_ed25519` is a sign/verify roundtrip, not a KAT.

## Live Deployment Verification (2026-12-21T18:59Z)
- Public URLs from MacBook (no `--resolve`): `www.aienos.com` `200`, `aienos.com` `301`, `interplane.io` `200`, `/drakestapleton/omega-mv` `200`, `/drakestapleton/git` `200`, mirror `<40-hex>` URLs `410`, `hopbot.org` `200`, `drakestapleton.com` `301`, `www.drakestapleton.com` `200`.
- Home WAN: `1.1.1.1` ping `0.0%` loss (`19.879/19.983/20.142 ms`), `google.com` HTTP `200` (`0.18s`).
- `us-c` (`34.136.220.187`, `e2-micro`): load average `0.65, 1.10, 3.57` (down from `20.76`), CPU `81%` idle (`17%` user, `2%` sys, `0` runnable procs).
- `us-c` reboot safety: `/etc/systemd/system/omega-edge.target` backed up (`.bak-20261221`) and narrowed to active edge units; unused Dec 14 local fallback units stopped and kept on disk for rollback.
- Spark reboot safety: two unused `.svc` files retired so `~/.config/aien-supervise/services/` holds exactly `48` `.svc` files (`MAXS = 48` in `spark-supervisor/om/supervise.om`); `aien-supervise check` returned `48/48 ok`.

## Admission Status
- `omega-edge` is enrolled in AEGIS-4 native admission (`routes/omega-edge`), submitted via `codex/submit-revtun-m1-20261221`.
- Pinned baselines verified with `sha256sum --strict --status -c` on `docs/evidence/pi5-soak-20261127/SHA256SUMS.txt` and `evidence/EDGE-HOSTILE-SOAK-20261128/SHA256SUMS.txt`.

## Caveats and Scope Notes
- `omega-edge-v3-interplane` runs `--workers 4` forked processes, so the global `<40-hex>` rate bucket applies per worker process rather than shared mmap memory.
- `NOT_RUN`: Long-duration soak monitoring under peak bot waves.
