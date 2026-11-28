#!/usr/bin/env python3
"""CSV vs Parquet: time the same query (findings by resource_type and severity) on the raw CSV and on the curated Parquet,
for a full scan and for a one-day query (where the date partitions let Parquet read one file instead of everything)."""
import argparse, json, statistics, time
from pathlib import Path
import pandas as pd

ap = argparse.ArgumentParser()
ap.add_argument("--raw", default="raw")
ap.add_argument("--curated", default="out/curated")
ap.add_argument("--day", default="2026-10-15")
ap.add_argument("--runs", type=int, default=9)
a = ap.parse_args()
csv_path, pq_dir = Path(a.raw) / "scan_findings.csv", Path(a.curated) / "scan_findings"
Q = ["resource_type", "severity"]
count = lambda df: df.groupby(Q).size()

variants = [   # (scope, format, function)
    ("full scan", "CSV (all columns)",         lambda: count(pd.read_csv(csv_path))),
    ("full scan", "Parquet (all columns)",     lambda: count(pd.read_parquet(pq_dir))),
    ("full scan", "Parquet (2 columns)",       lambda: count(pd.read_parquet(pq_dir, columns=Q))),
    ("one day",   "CSV (read all, filter)",    lambda: count((lambda d: d[d["scan_time"].str.startswith(a.day)])(pd.read_csv(csv_path)))),
    ("one day",   "Parquet (that partition)",  lambda: count(pd.read_parquet(pq_dir / f"date={a.day}", columns=Q))),
]
rows, base = [], {}
for scope, fmt, fn in variants:
    fn()                                                       # warm-up run, not counted
    t = []
    for _ in range(a.runs):
        s = time.perf_counter(); fn(); t.append((time.perf_counter() - s) * 1000)
    med = statistics.median(t)
    base.setdefault(scope, med)                                # the first row of each scope is the CSV baseline
    rows.append({"scope": scope, "format": fmt, "median_ms": round(med, 1), "best_ms": round(min(t), 1), "vs_csv": round(base[scope] / med, 2)})

csv_mb = csv_path.stat().st_size / 1e6
pq_mb = sum(f.stat().st_size for f in pq_dir.rglob("*.parquet")) / 1e6
print(f"CSV vs PARQUET   query: findings by {' and '.join(Q)}   ({a.runs} timed runs after 1 warm-up, one day = {a.day})")
print(f"{'scope':<11}{'format':<28}{'median ms':>10}{'best ms':>10}{'vs CSV':>9}")
for r in rows:
    print(f"{r['scope']:<11}{r['format']:<28}{r['median_ms']:>10.1f}{r['best_ms']:>10.1f}{r['vs_csv']:>8.1f}x")
print(f"\nfile size: CSV {csv_mb:.2f} MB   Parquet {pq_mb:.2f} MB   (Parquet is {100 * pq_mb / csv_mb:.0f}% of the CSV)")
Path("bench").mkdir(exist_ok=True)
json.dump({"rows": rows, "csv_mb": round(csv_mb, 2), "parquet_mb": round(pq_mb, 2)}, open("bench/bench.json", "w"), indent=2)
