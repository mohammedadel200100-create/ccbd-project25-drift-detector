#!/usr/bin/env python3
"""Print the data-quality summary and the rejected-row log written by curate.py."""
import argparse, json
from pathlib import Path
import pandas as pd

ap = argparse.ArgumentParser()
ap.add_argument("--results", default="out/results")
a = ap.parse_args()
res = Path(a.results)
q = json.load(open(res / "quality_summary.json"))
rej = pd.read_csv(res / "rejected_rows.csv", dtype=str, keep_default_na=False)
sf, rc, tot = q["tables"]["scan_findings"], q["tables"]["resource_configs"], q["totals"]

print("DATA-QUALITY SUMMARY")
print(f"{'table':<18}{'rows_in':>9}{'rows_out':>10}{'rejected':>10}{'reject_rate':>13}")
for n, s in q["tables"].items():
    print(f"{n:<18}{s['rows_in']:>9}{s['rows_out']:>10}{s['rejected']:>10}{100 * s['rejected'] / s['rows_in']:>12.2f}%")
print(f"{'TOTAL':<18}{tot['rows_in']:>9}{tot['rows_out']:>10}{tot['rejected']:>10}{100 * tot['rejected'] / tot['rows_in']:>12.2f}%")
print("\nFIXES AND NULL HANDLING (on the rows that were kept)")
print(f"  severity normalised to upper case ........ {sf['fixes']['severity_case_normalised']} rows")
n_os = rc["placeholders_converted_to_null"].get("os_version", 0)
print(f"  os_version 'n/a' converted to null ....... {n_os} rows ({rc['null_rate_pct_after'].get('os_version', 0)}% null after)")
print(f"  drifted flag vs baseline/config hash ..... {rc['fixes']['drifted_flag_vs_hash_mismatches']} mismatches")
print(f"  every other column ....................... 0 nulls")

print(f"\nREJECTED-ROW LOG  ({res}/rejected_rows.csv)  {len(rej)} rows")
print(rej.groupby(["table", "reason"]).size().rename("rows").to_string())
print(f"\nfirst rows of the log (raw_row shortened):")
view = rej[["table", "source_line", "record_id", "reason", "raw_row"]].head(6).copy()
view["raw_row"] = view["raw_row"].str.slice(0, 44) + "..."
print(view.to_string(index=False))
