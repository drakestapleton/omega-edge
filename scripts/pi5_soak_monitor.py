#!/usr/bin/env python3
"""
pi5_soak_monitor.py — Zero-dependency 1s-resolution Pi 5 process-tree, memory,
FD, and thermal monitor for hostile soak verification.
"""

import argparse
import csv
import datetime
import json
import os
import sys
import time
from typing import Dict, List, Set


def list_tree_pids(root_pids: List[int]) -> Dict[int, dict]:
    ppid_map: Dict[int, List[int]] = {}
    info: Dict[int, dict] = {}
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        pid = int(name)
        try:
            with open(f"/proc/{pid}/stat", "rb") as f:
                data = f.read()
            rp = data.rfind(b")")
            if rp < 0:
                continue
            comm = data[data.find(b"(") + 1 : rp].decode("latin-1", "replace")
            fields = data[rp + 2 :].split()
            state = fields[0].decode("latin-1", "replace")
            ppid = int(fields[1])
            info[pid] = {"comm": comm, "state": state, "ppid": ppid}
            ppid_map.setdefault(ppid, []).append(pid)
        except OSError:
            continue

    tree: Dict[int, dict] = {}
    stack = [p for p in root_pids if p in info]
    while stack:
        p = stack.pop()
        if p in tree:
            continue
        tree[p] = info[p]
        for ch in ppid_map.get(p, ()):
            if ch not in tree:
                stack.append(ch)
    return tree


def read_pid_mem_fds(pid: int) -> dict:
    rss_kb = 0
    hwm_kb = 0
    data_kb = 0
    fds = 0
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    rss_kb = int(line.split()[1])
                elif line.startswith("VmHWM:"):
                    hwm_kb = int(line.split()[1])
                elif line.startswith("VmData:"):
                    data_kb = int(line.split()[1])
    except OSError:
        pass
    try:
        fds = len(os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        pass
    return {"rss_kb": rss_kb, "hwm_kb": hwm_kb, "data_kb": data_kb, "fds": fds}


def sample_pi5_hw() -> dict:
    temp_c = 0.0
    freq_mhz = 0.0
    load_1m = 0.0
    try:
        with open("/sys/class/thermal/thermal_zone0/temp", "r") as f:
            temp_c = round(int(f.read().strip()) / 1000.0, 1)
    except OSError:
        pass
    try:
        with open("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq", "r") as f:
            freq_mhz = round(int(f.read().strip()) / 1000.0, 1)
    except OSError:
        pass
    try:
        with open("/proc/loadavg", "r") as f:
            load_1m = round(float(f.read().split()[0]), 2)
    except OSError:
        pass
    return {"temp_c": temp_c, "freq_mhz": freq_mhz, "load_1m": load_1m}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pids", required=True, help="Comma-separated root PIDs")
    ap.add_argument("--duration", type=int, default=315)
    ap.add_argument("--interval", type=float, default=1.0)
    ap.add_argument("--out", required=True)
    ap.add_argument("--summary", required=True)
    args = ap.parse_args()

    root_pids = [int(x) for x in args.pids.split(",") if x.strip()]
    init_tree = list_tree_pids(root_pids)
    baseline_pids: Set[int] = {
        pid for pid, meta in init_tree.items() if meta["state"] != "Z"
    }
    if not baseline_pids:
        print("ERROR: no baseline PIDs alive", file=sys.stderr)
        return 2

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    t0 = time.monotonic()
    rows = []

    with open(args.out, "w", newline="", encoding="utf-8") as cf:
        w = csv.writer(cf)
        w.writerow([
            "t_sec", "ts_utc", "baseline_expected", "baseline_alive",
            "tree_pids", "zombies", "base_rss_kb", "base_hwm_kb",
            "base_data_kb", "base_open_fds", "tree_rss_kb", "tree_open_fds",
            "cpu_temp_c", "cpu_freq_mhz", "load_1m",
        ])

        next_tick = t0
        while True:
            now = time.monotonic()
            elapsed = now - t0
            if elapsed > args.duration + 0.05:
                break

            tree = list_tree_pids(root_pids)
            zombies = sum(1 for m in tree.values() if m["state"] == "Z")
            base_alive = sum(
                1 for p in baseline_pids if p in tree and tree[p]["state"] != "Z"
            )

            base_rss = base_hwm = base_data = base_fds = 0
            tree_rss = tree_fds = 0
            for pid in tree:
                m = read_pid_mem_fds(pid)
                tree_rss += m["rss_kb"]
                tree_fds += m["fds"]
                if pid in baseline_pids:
                    base_rss += m["rss_kb"]
                    base_hwm += m["hwm_kb"]
                    base_data += m["data_kb"]
                    base_fds += m["fds"]

            hw = sample_pi5_hw()
            row = [
                round(elapsed, 2),
                datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                len(baseline_pids),
                base_alive,
                len(tree),
                zombies,
                base_rss,
                base_hwm,
                base_data,
                base_fds,
                tree_rss,
                tree_fds,
                hw["temp_c"],
                hw["freq_mhz"],
                hw["load_1m"],
            ]
            w.writerow(row)
            cf.flush()
            rows.append(row)

            next_tick += args.interval
            sleep_s = next_tick - time.monotonic()
            if sleep_s > 0:
                time.sleep(sleep_s)

    summary = {
        "samples": len(rows),
        "duration_s": round(rows[-1][0], 2) if rows else 0.0,
        "baseline_pids": sorted(baseline_pids),
        "baseline_expected": len(baseline_pids),
        "min_baseline_alive": min(r[3] for r in rows) if rows else 0,
        "crashes": len(baseline_pids) - (min(r[3] for r in rows) if rows else 0),
        "max_zombies": max(r[5] for r in rows) if rows else 0,
        "base_rss_start_kb": rows[0][6] if rows else 0,
        "base_rss_max_kb": max(r[6] for r in rows) if rows else 0,
        "base_rss_end_kb": rows[-1][6] if rows else 0,
        "base_hwm_max_kb": max(r[7] for r in rows) if rows else 0,
        "base_data_start_kb": rows[0][8] if rows else 0,
        "base_data_max_kb": max(r[8] for r in rows) if rows else 0,
        "base_data_end_kb": rows[-1][8] if rows else 0,
        "vm_data_delta_kb": (rows[-1][8] - rows[0][8]) if rows else 0,
        "base_fds_start": rows[0][9] if rows else 0,
        "base_fds_max": max(r[9] for r in rows) if rows else 0,
        "base_fds_end": rows[-1][9] if rows else 0,
        "fd_delta_end": (rows[-1][9] - rows[0][9]) if rows else 0,
        "max_cpu_temp_c": max(r[12] for r in rows) if rows else 0.0,
    }
    with open(args.summary, "w", encoding="utf-8") as jf:
        json.dump(summary, jf, indent=2)
    print(json.dumps(summary, indent=2))
    return 0 if summary["crashes"] == 0 and summary["vm_data_delta_kb"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
