# omega-edge M1/M2 Hardening, Bot-Farm Shield, and Reboot-Safety Evidence (2026-12-21)

## What This Unlocks
Your home network is back to normal speed with zero external `:443` exposure, all four public domains (`aienos.com`, `interplane.io`, `hopbot.org`, `drakestapleton.com`) serve real TLS 1.3 over the `us-c` (`34.136.220.187`) edge into Spark's 20-core Grace CPU, mirror `<40-hex>` bot traffic is dropped at `410 Gone` before reaching `forged`, and both hosts are configured to survive reboots cleanly without dropping services.

## Build Provenance and License Pin
- Repository: `omega-edge` (`~/workspace/omega-edge`, branch `codex/submit-revtun-m1-20261221`)
- Base commits on branch: `d0db2ba` (M1 hardening), `febfeaf` (M2 shield and `--local-interplane`)
- Pinned compiler `omc` (`~/canon/omega-mv/seed/out/omc`): SHA-256 `28fca13d44054e26f78c33d1753fd5c005d08e9144d95985c90bd75b60885072`
- Root `LICENSE` SHA-256: `c4cdd93ac70fe25b664c71dff5380032ad3d6b0b4474c43ad4d0edf7c7881fb2` (`Apache-2.0 WITH LLVM-exception`)
- Interplane signed project check (`~/.local/bin/ipl-v2 verify ~/interplane-store-owner omega-edge`):
  `OK omega-edge 776b7bee25f8a2be3651a8747f05ed351628083822c1da6e5c47eb485e8cbbe3 main e2c27bb64de79cf86675fe83d3bba559961cedc0 public`

## Built Pure Seeded OM-2 Static ELF Hashes (`bash scripts/build_revtun.sh`)
| Artifact | Size (bytes) | SHA-256 |
|---|---|---|
| `bin/omega-revtun-a64linux` | 151272 | `753ba420abce44fbec62bef5f444fe6a26697f7042d96c26a1cd7342ec4bfbca` |
| `bin/omega-revtun-x86linux` | 919440 | `565ff5acbffba56cf1e24b17a1f263a13acbecd6c3ff86d33eded8de53b06ce2` |
| `bin/omega-sni` | 29920 | `92cc64e3d9b6d1d8aeb3b2a0ac21bf7c5e5d94f73d39598ca163b928507b4f5f` |
| `bin/omega-sni-x86linux` | 175335 | `9e549a72db097361054f58a1ed71b4a035f603906d78e03878946832df6e8d6b` |
| `bin/omega-http80-a64linux` | 21412 | `9016b6298cd3ea3f9945e80a746f0e9323a4262f420f0f653aa18a88adccbd04` |
| `bin/omega-http80-x86linux` | 130832 | `9967d582e1e12ec85a50ed2118357eef8a7835c5910ee931a36db63602238cea` |
| `bin/omega-edge-v3-opt` | 446180 | `6e0f34f332b316691f45dfb40aa813ead2f89c6e2bb1a4d3b5459daa5cb38a37` |
| `bin/omega-edge-v3-x86linux` | 2785627 | `54efd29c505296fc4cce4522a04d977d7eba216210fd269898520914cb4b7e50` |

## Static Audit (`omega-inspector scan --strict`)
All 7 modified/active `.om` files return `rc:0` (`"verdict":"CLEAN"`), `decl_after_fn:0`, `reg_over:0`, `zeon_retry_trap:0`, `unbounded_while:0`, `nested_new:0`, `call_cycles:0` (full JSONL in `omega_inspector_strict.jsonl`).
Cleanup applied in this commit:
- `om/omega_sni_opt.om`: moved `t_arg_workers` and `t_msg_workers` before first `fn`.
- `om/edge_v3_http_opt.om`: moved `ev_ext_html` through `ev_ext_sha` before first `fn`.
- `om/revtun/revtun.om`: extracted `rt_parse_flags` from `main`, lowering `max_regs` from `16` (`reg_over:1`) to `13` (`reg_over:0`).

## Verification Suites and Mutation Checks
- `bash scripts/verify_revtun.sh`: 15/15 PASS (`verify_revtun.txt`).
- `bash scripts/verify_m2_shield.sh`: ALL PASS (`verify_m2_shield.txt`).
- Prior M1 mutants (on `d0db2ba`): 4/4 killed (`m1_no_restore`, `m2_no_win`, `m3_aead_ignore`, `m4_ssrf_bypass`).
- Prior M2 mutants (on `febfeaf`): 3/3 killed (`m2_mirror_bypass`, `m2_perip_key_leak`, `m2_local_ip_flag`).
- Refactor mutants (this commit): 3/3 killed:
  - `MUTANT_R1`: skipped `rt_parse_allow_ports` in `rt_parse_flags` -> KILLED (`omega-revtun: FAIL code=2`).
  - `MUTANT_R2`: cleared `has_peer` flag (`put st 1 0`) in `rt_parse_flags` -> KILLED (`omega-revtun: FAIL code=4`).
  - `MUTANT_S1`: renamed `t_arg_workers` to `--workersX` -> KILLED (clean `--workers 1` bound `1` listener vs mutant `4` listeners).

## Live Deployment Verification (2026-12-21T18:59Z)
- Public URLs from MacBook (no `--resolve`):
  - `https://www.aienos.com/`: HTTP `200` (`111537 B`, `1.20s`)
  - `https://aienos.com/`: HTTP `301` (`12 B`, `0.32s`)
  - `https://interplane.io/`: HTTP `200` (`17152 B`, `0.25s`)
  - `https://interplane.io/drakestapleton/omega-mv`: HTTP `200` (`63046 B`, `0.32s`)
  - `https://interplane.io/drakestapleton/git`: HTTP `200` (`116151 B`, `1.20s`)
  - `https://interplane.io/drakestapleton/git/blob/6bcbdfb277bdc81b5ad6996b3fb005382a35c2ee/t/t3031-merge-criscross.sh`: HTTP `410` (`9 B`, `0.74s`)
  - `https://interplane.io/drakestapleton/CUDApp/blob/cfe378f671bd5da85e044d5efcc7c78b41f3fbf3/src/cudapp_om_dag_parse.c`: HTTP `410` (`9 B`, `0.68s`)
  - `https://hopbot.org/`: HTTP `200` (`18557 B`, `1.01s`)
  - `https://drakestapleton.com/`: HTTP `301` (`12 B`, `0.97s`)
  - `https://www.drakestapleton.com/`: HTTP `200` (`80301 B`, `0.94s`)
- Home WAN: `1.1.1.1` ping `0.0%` loss (`19.879/19.983/20.142 ms`), `google.com` HTTP `200` (`0.18s`).
- `us-c` (`34.136.220.187`, `e2-micro`): load average `0.65, 1.10, 3.57` (down from `20.76`), CPU `81%` idle (`17%` user, `2%` sys, `0` runnable procs), `:18448` `54 ESTAB` out of `256` tunnel streams, `:443` `36 ESTAB` / `9 SYN-RECV`.
- `us-c` reboot safety: `/etc/systemd/system/omega-edge.target` backed up (`.bak-20261221`) and updated to want only `omega-revtun-vps.service omega-http80.service omega-sni.service omega-aien-chat.service omega-now.service`. Unused Dec 14 local fallback units (`omega-edge-interplane`, `omega-edge-aienos`, `omega-edge-apex`, `omega-edge-hopbot`) are stopped and intact on disk for rollback.
- Spark (`192.168.1.108`): `omega-edge-interplane` (`6e0f34f3...`, `pid=2582673`, `healthy=1`) and `omega-revtun-home` (`753ba420...`, `pid=2583836`, `healthy=1`, isolated `aien-revtun` supervisor `pid=2002113`). `forged.log` measured `8` lines in `5s` (`total=775378`), down from `~22` lines in `5s`.
- Spark reboot safety: `spark-supervisor/om/supervise.om` has `const MAXS ulong 48`. Two unused `.svc` files (`repo-history-reconcile.svc`, `omega-http80-spark.svc`) were retired with `.retired-20261221` suffixes, bringing `~/.config/aien-supervise/services/` to exactly `48` `.svc` files. `aien-supervise check` returned `48/48 ok`, including `omega-revtun-home`, `omega-embed-worker`, and `torn-war-engine`.

## Admission Status (HOLD)
- Branch `codex/submit-revtun-m1-20261221` is held cleanly in `~/workspace/omega-edge` on Spark.
- `omega-edge` is not yet inside AEGIS-4's fixed 5-repo pilot scope (`omega-mv`, `omega-harness`, `interplane-forge`, `omega-principia`, `omega-fleet`). Per `interplane-git-landing`, no direct push to `main`, staging ref, owner store mutation, or routine PR was performed.

## Caveats and Scope Notes
- `omega-edge-v3-interplane` runs `--workers 4` forked processes, so the global `<40-hex>` rate bucket applies per worker process rather than shared mmap memory. Spark absorbs the current load (`forged.log` `4-8 req / 5s`).
- `NOT_RUN`: Long-duration soak monitoring under peak bot waves; full native Interplane admission/AEGIS-4 enrollment for `omega-edge`.
