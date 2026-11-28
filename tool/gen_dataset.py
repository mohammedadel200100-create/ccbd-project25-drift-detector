#!/usr/bin/env python3
"""Synthetic generator: vulnerability scan findings + cloud resource configurations (Project 25).
Deterministic: same --seed and --rows give identical files. Synthetic only, no personal data."""
import argparse, os
import numpy as np
import pandas as pd

PROFILES = {"vuln_drift": "Project 25 - scan findings + resource configurations"}
SEV = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEV_P = [0.05, 0.20, 0.35, 0.30, 0.10]
RTYPES = ["ec2_instance", "s3_bucket", "rds_instance", "lambda_function", "security_group"]
REGIONS = ["us-east-1", "us-west-2"]
SCANNERS = ["inspector", "nessus", "trivy"]
BASE = pd.Timestamp("2026-10-01T00:00:00Z")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--profile", default="vuln_drift")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--rows", type=int, default=100000)
    ap.add_argument("--out", default="raw")
    a = ap.parse_args()
    if a.list:
        for k, v in PROFILES.items(): print(k, "-", v)
        return
    if a.profile not in PROFILES: raise SystemExit("unknown profile; use --list")
    if a.rows > 100000: raise SystemExit("rows must be <= 100000")
    rng = np.random.default_rng(a.seed)
    os.makedirs(a.out, exist_ok=True)

    n_res = 2000
    res_ids = np.array([f"res-{i:05d}" for i in range(n_res)])
    res_type = rng.choice(RTYPES, n_res)
    res_region = rng.choice(REGIONS, n_res)

    n_scan = int(a.rows * 0.7); n_cfg = a.rows - n_scan
    d_scan, d_cfg = int(n_scan * 0.005), int(n_cfg * 0.005)
    ns, nc = n_scan - d_scan, n_cfg - d_cfg

    # scan findings
    ix = rng.integers(0, n_res, ns)
    sev = rng.choice(SEV, ns, p=SEV_P)
    cvss = np.round(np.select([sev == "CRITICAL", sev == "HIGH", sev == "MEDIUM", sev == "LOW"],
        [rng.uniform(9, 10, ns), rng.uniform(7, 8.9, ns), rng.uniform(4, 6.9, ns), rng.uniform(0.1, 3.9, ns)],
        0.0), 1)
    sev = np.where(rng.random(ns) < 0.03, np.char.capitalize(np.char.lower(sev.astype(str))), sev)  # messy casing
    scans = pd.DataFrame({
        "finding_id": [f"F{i:07d}" for i in range(ns)],
        "scan_time": (BASE + pd.to_timedelta(rng.integers(0, 30 * 86400, ns), unit="s")).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "resource_id": res_ids[ix], "resource_type": res_type[ix], "region": res_region[ix],
        "scanner": rng.choice(SCANNERS, ns),
        "cve_id": [f"CVE-{y}-{n:04d}" for y, n in zip(rng.integers(2019, 2027, ns), rng.integers(1000, 9999, ns))],
        "severity": sev, "cvss_score": cvss,
        "status": rng.choice(["OPEN", "FIXED", "ACCEPTED"], ns, p=[0.6, 0.3, 0.1]),
    })
    scans = pd.concat([scans, scans.iloc[rng.choice(ns, d_scan, replace=False)]], ignore_index=True)

    # resource configurations
    jx = rng.integers(0, n_res, nc)
    base_hash = np.array([f"{h:08x}" for h in rng.integers(0, 2**32, n_res, dtype=np.uint64)])
    drifted = rng.random(nc) < 0.12
    cfg_hash = np.where(drifted, [f"{h:08x}" for h in rng.integers(0, 2**32, nc, dtype=np.uint64)], base_hash[jx])
    cfgs = pd.DataFrame({
        "config_id": [f"C{i:07d}" for i in range(nc)],
        "snapshot_time": (BASE + pd.to_timedelta(rng.integers(0, 30 * 86400, nc), unit="s")).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "resource_id": res_ids[jx], "resource_type": res_type[jx], "region": res_region[jx],
        "os_version": rng.choice(["AL2023", "Ubuntu22.04", "WinSrv2022", "n/a"], nc),
        "open_ports": rng.choice(["22", "443", "22;443", "80;443", "3306", "none"], nc),
        "public_access": rng.random(nc) < 0.08,
        "encryption_enabled": rng.random(nc) < 0.9,
        "baseline_hash": base_hash[jx], "config_hash": cfg_hash, "drifted": drifted,
    })
    cfgs = pd.concat([cfgs, cfgs.iloc[rng.choice(nc, d_cfg, replace=False)]], ignore_index=True)

    scans.to_csv(os.path.join(a.out, "scan_findings.csv"), index=False)
    cfgs.to_csv(os.path.join(a.out, "resource_configs.csv"), index=False)
    print(f"profile={a.profile} seed={a.seed} scan_rows={len(scans)} config_rows={len(cfgs)} total={len(scans)+len(cfgs)}")

if __name__ == "__main__":
    main()
