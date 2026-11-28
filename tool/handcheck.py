#!/usr/bin/env python3
"""Hand-check: recompute the Q3 top-10 from the RAW csv files with plain Python (no pandas, no curated data)
and put the expected value next to the value the query returned."""
import argparse, csv, sys
from decimal import Decimal
from pathlib import Path

CUT_A, CUT_B = "2026-10-15T23:59:59Z", "2026-10-30T23:59:59Z"
ap = argparse.ArgumentParser()
ap.add_argument("--raw", default="raw")
ap.add_argument("--results", default="out/results")
a = ap.parse_args()

def rows(path):
    seen = set()
    for r in csv.DictReader(open(path, newline="")):
        k = tuple(r.values())
        if k not in seen:                      # drop exact duplicate rows, keep the first
            seen.add(k)
            yield r

scores, findings = {}, 0
for r in rows(Path(a.raw) / "scan_findings.csv"):
    findings += 1
    if r["status"] == "OPEN":
        scores[r["resource_id"]] = scores.get(r["resource_id"], 0) + int(Decimal(r["cvss_score"]) * 10)   # tenths of a point: exact

latest = {}                                    # (resource, cut-off) -> newest config record
for r in rows(Path(a.raw) / "resource_configs.csv"):
    for cut in (CUT_A, CUT_B):
        if r["snapshot_time"] <= cut:          # ISO-8601 UTC strings sort in time order
            k = (r["resource_id"], cut)
            if k not in latest or (r["snapshot_time"], r["config_id"]) > (latest[k]["snapshot_time"], latest[k]["config_id"]):
                latest[k] = r

def drifted(res, cut):
    r = latest.get((res, cut))
    return None if r is None else r["config_hash"] != r["baseline_hash"]

def state(res):
    da, db = drifted(res, CUT_A), drifted(res, CUT_B)
    if da is None or db is None: return "no_snapshot"
    return {(False, False): "stable", (False, True): "newly_drifted", (True, False): "resolved", (True, True): "still_drifted"}[(da, db)]

ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
got = list(csv.DictReader(open(Path(a.results) / "q3_top10_resources.csv")))
q1_total = int(list(csv.DictReader(open(Path(a.results) / "q1_findings_by_severity_service.csv")))[-1]["TOTAL"])

print("HAND-CHECK: top-10 recomputed from raw/*.csv with plain Python  vs  the Q3 query result")
print(f"{'rank':<5}{'resource':<11}{'expected':>9}{'query':>9}{'expected drift A->B':>22}{'query drift A->B':>19}  result")
ok = 0
out = []
for i, ((res, x10), g) in enumerate(zip(ranked, got), 1):
    exp_score, exp_state = x10 / 10, state(res)
    good = g["resource_id"] == res and abs(float(g["risk_score"]) - exp_score) < 1e-9 and g["drift_A_to_B"] == exp_state
    ok += good
    out.append([i, res, exp_score, g["risk_score"], exp_state, g["drift_A_to_B"], "MATCH" if good else "MISMATCH"])
    print(f"{i:<5}{res:<11}{exp_score:>9.1f}{float(g['risk_score']):>9.1f}{exp_state:>22}{g['drift_A_to_B']:>19}  {'MATCH' if good else 'MISMATCH'}")
print(f"\nrows matching: {ok}/10     Q1 grand total {q1_total} vs independent count of unique raw findings {findings}: "
      f"{'MATCH' if q1_total == findings else 'MISMATCH'}")
with open(Path(a.results) / "handcheck.csv", "w", newline="") as f:
    w = csv.writer(f, lineterminator="\n")
    w.writerow(["rank", "resource_id", "expected_score", "query_score", "expected_drift", "query_drift", "result"])
    w.writerows(out)
sys.exit(0 if ok == 10 and q1_total == findings else 1)
