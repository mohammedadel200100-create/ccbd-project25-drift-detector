#!/usr/bin/env python3
"""Phase 2 analysis - Project 25. Reads the curated Parquet and writes the KPI tables.

Q1  findings by severity and service
Q2  configuration drift between two snapshots (A = 15 Oct, B = 30 Oct)
Q3  top 10 resources by open-finding risk score (with their drift state)
"""
import argparse, json
from pathlib import Path
import numpy as np
import pandas as pd

SEV = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SERVICES = ["EC2", "S3", "RDS", "Lambda", "VPC"]
STATES = ["stable", "newly_drifted", "resolved", "still_drifted"]
CUT_A, CUT_B = "2026-10-15T23:59:59Z", "2026-10-30T23:59:59Z"

ap = argparse.ArgumentParser()
ap.add_argument("--curated", default="out/curated")
ap.add_argument("--results", default="out/results")
a = ap.parse_args()
scans = pd.read_parquet(Path(a.curated) / "scan_findings")
cfg = pd.read_parquet(Path(a.curated) / "resource_configs")
res = Path(a.results)

# ---- QUERIES -------------------------------------------------------------------------------
# Q1  findings by severity and service
q1 = scans.groupby(["service", "severity"]).size().unstack("severity", fill_value=0)
q1 = q1.reindex(index=SERVICES, columns=SEV, fill_value=0)
q1["TOTAL"] = q1.sum(axis=1)
q1.loc["TOTAL"] = q1.sum()

# Q2  drift between two snapshots = newest config record per resource at or before each cut-off
def snapshot(cut):
    s = cfg[cfg["snapshot_time"] <= pd.Timestamp(cut)]
    return s.sort_values(["snapshot_time", "config_id"]).groupby("resource_id").tail(1).set_index("resource_id")

A, B = snapshot(CUT_A), snapshot(CUT_B)
j = A[["service", "drifted", "config_hash"]].rename(columns={"drifted": "drifted_A", "config_hash": "config_hash_A"}).join(
    B[["drifted", "config_hash"]].rename(columns={"drifted": "drifted_B", "config_hash": "config_hash_B"}), how="inner")
j["state"] = np.select([~j.drifted_A & ~j.drifted_B, ~j.drifted_A & j.drifted_B, j.drifted_A & ~j.drifted_B],
                       STATES[:3], STATES[3])          # drifted = config hash differs from the approved baseline
q2 = j["state"].value_counts().reindex(STATES, fill_value=0)
q2_by = j.groupby(["service", "state"]).size().unstack("state", fill_value=0).reindex(index=SERVICES, columns=STATES, fill_value=0)
q2_by["drifted_A"] = j.groupby("service")["drifted_A"].sum().reindex(SERVICES)
q2_by["drifted_B"] = j.groupby("service")["drifted_B"].sum().reindex(SERVICES)

# Q3  top 10 resources by open-finding risk (score = sum of CVSS of OPEN findings), ties by resource_id
o = scans[scans["status"] == "OPEN"].assign(x10=lambda d: (d["cvss_score"] * 10).round().astype(int),
                                            crit=lambda d: d["severity"] == "CRITICAL", high=lambda d: d["severity"] == "HIGH")
risk = o.groupby("resource_id").agg(service=("service", "first"), open_findings=("finding_id", "size"),
                                    critical=("crit", "sum"), high=("high", "sum"), risk_x10=("x10", "sum"))
top = risk.sort_values(["risk_x10", "resource_id"], ascending=[False, True]).head(10).copy()
top["risk_score"] = top["risk_x10"] / 10
top["drift_A_to_B"] = j["state"].reindex(top.index).fillna("no_snapshot")
# ---- END QUERIES ---------------------------------------------------------------------------

top = top[["service", "open_findings", "critical", "high", "risk_score", "risk_x10", "drift_A_to_B"]]
q2_tab = pd.DataFrame({"resources": q2, "pct": (100 * q2 / q2.sum()).round(1)})
kpi = {
    "findings_total": int(q1.loc["TOTAL", "TOTAL"]), "findings_open": int(len(o)),
    "open_critical": int(o["crit"].sum()), "open_high": int(o["high"].sum()),
    "resources_in_both_snapshots": int(len(j)), "resources_missing_snapshot_A": int(cfg["resource_id"].nunique() - len(A)),
    "drifted_A": int(j["drifted_A"].sum()), "drifted_B": int(j["drifted_B"].sum()),
    "drift_rate_A_pct": round(100 * float(j["drifted_A"].mean()), 2), "drift_rate_B_pct": round(100 * float(j["drifted_B"].mean()), 2),
    "config_hash_changed": int((j["config_hash_A"] != j["config_hash_B"]).sum()),
    "transitions": {k: int(v) for k, v in q2.items()},
    "top10_resources": list(top.index), "top1_risk_score": float(top["risk_score"].iloc[0]),
}
res.mkdir(parents=True, exist_ok=True)
q1.to_csv(res / "q1_findings_by_severity_service.csv", lineterminator="\n")
q2_tab.to_csv(res / "q2_drift_transitions.csv", lineterminator="\n")
q2_by.to_csv(res / "q2_drift_by_service.csv", lineterminator="\n")
top.to_csv(res / "q3_top10_resources.csv", lineterminator="\n")
json.dump(kpi, open(res / "kpi.json", "w"), indent=2)

pd.set_option("display.width", 160)
print("Q1  FINDINGS BY SEVERITY AND SERVICE (all statuses)")
print(q1.rename_axis(index=None, columns=None).to_string())
print(f"\nQ2  DRIFT BETWEEN SNAPSHOT A ({CUT_A[:10]}) AND B ({CUT_B[:10]})   resources compared: {len(j)}")
print(q2_tab.rename_axis(None).to_string())
print(q2_by.rename_axis(index=None, columns=None).to_string())
print(f"drift rate A = {kpi['drift_rate_A_pct']}%   drift rate B = {kpi['drift_rate_B_pct']}%   config hash changed: {kpi['config_hash_changed']}")
print("\nQ3  TOP 10 RESOURCES BY OPEN-FINDING RISK (sum of CVSS over OPEN findings)")
print(top.drop(columns="risk_x10").to_string())
print(f"\nwritten to {res}/: q1_*.csv  q2_*.csv  q3_top10_resources.csv  kpi.json")
