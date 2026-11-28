#!/usr/bin/env python3
"""Phase 2 curation job - Project 25 (vulnerability findings + resource configurations).

RULES, applied in this order to every raw table
  1 DEDUPLICATE  drop exact duplicate rows, then repeated keys (finding_id / config_id); keep the first
  2 VALIDATE     reject a row with a missing key, bad timestamp, severity, CVSS score, flag or hash
  3 NORMALISE    severity -> UPPER CASE, strip spaces
  4 NULLS        blank or "n/a" -> real null (counted, never filled with a guess)
  5 CAST TYPES   timestamps -> UTC datetime, cvss_score -> float, flags -> boolean, ids -> string
  6 PARTITION    one Parquet file per day: <out>/<table>/date=YYYY-MM-DD/part-0.parquet
  7 LOG          every rejected row -> results/rejected_rows.csv (table, line, key, reason, raw row)
"""
import argparse, json, shutil
from pathlib import Path
import pandas as pd

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SERVICE = {"ec2_instance": "EC2", "s3_bucket": "S3", "rds_instance": "RDS",
           "lambda_function": "Lambda", "security_group": "VPC"}
NULL_TOKENS = {"", "n/a"}
TS = "%Y-%m-%dT%H:%M:%SZ"
FLAGS = ["public_access", "encryption_enabled", "drifted"]
TABLES = {
    "scan_findings": dict(file="scan_findings.csv", key="finding_id", time="scan_time",
                          cols=["finding_id", "scan_time", "resource_id", "resource_type", "service", "region",
                                "scanner", "cve_id", "severity", "cvss_score", "status"]),
    "resource_configs": dict(file="resource_configs.csv", key="config_id", time="snapshot_time",
                             cols=["config_id", "snapshot_time", "resource_id", "resource_type", "service", "region",
                                   "os_version", "open_ports", "public_access", "encryption_enabled",
                                   "baseline_hash", "config_hash", "drifted"]),
}


def validate(name, df):
    """Return {reason: boolean mask}; the first reason that matches a row wins."""
    t = TABLES[name]
    data = [c for c in df.columns if c != "_line"]
    m = {
        "duplicate_row": df.duplicated(subset=data, keep="first"),
        "duplicate_key": df.duplicated(subset=[t["key"]], keep="first"),
        "missing_key": (df[t["key"]].str.strip() == "") | (df["resource_id"].str.strip() == ""),
        "bad_timestamp": pd.to_datetime(df[t["time"]], format=TS, errors="coerce", utc=True).isna(),
    }
    if name == "scan_findings":
        m["bad_severity"] = ~df["severity"].str.strip().str.upper().isin(SEVERITIES)
        m["bad_cvss"] = ~pd.to_numeric(df["cvss_score"], errors="coerce").between(0, 10)
    else:
        m["bad_boolean"] = ~df[FLAGS].isin(["True", "False"]).all(axis=1)
        m["bad_hash"] = ~(df["baseline_hash"].str.fullmatch(r"[0-9a-f]{8}") & df["config_hash"].str.fullmatch(r"[0-9a-f]{8}"))
    return m


def curate(name, raw_dir, out_dir):
    t = TABLES[name]
    df = pd.read_csv(Path(raw_dir) / t["file"], dtype=str, keep_default_na=False)
    rows_in = len(df)
    df.insert(0, "_line", range(2, rows_in + 2))                      # CSV line number (header = line 1)

    reasons, counts = pd.Series("", index=df.index), {}
    for reason, mask in validate(name, df).items():                    # steps 1-2
        hit = mask & (reasons == "")
        reasons[hit] = reason
        counts[reason] = int(hit.sum())
    bad, good = df[reasons != ""], df[reasons == ""].drop(columns="_line").copy()
    log = pd.DataFrame({"table": name, "source_file": t["file"], "source_line": bad["_line"],
                        "record_id": bad[t["key"]], "reason": reasons[reasons != ""],
                        "raw_row": bad.drop(columns="_line").agg(",".join, axis=1)})

    fixes, placeholders = {}, {}
    if name == "scan_findings":                                        # step 3
        sev = good["severity"].str.strip().str.upper()
        fixes["severity_case_normalised"] = int((sev != good["severity"]).sum())
        good["severity"] = sev
    for c in good.columns:                                             # step 4
        is_null = good[c].str.strip().str.lower().isin(NULL_TOKENS)
        if is_null.any():
            placeholders[c] = int(is_null.sum())
            good[c] = good[c].mask(is_null, pd.NA)

    good[t["time"]] = pd.to_datetime(good[t["time"]], format=TS, utc=True)   # step 5
    good["service"] = good["resource_type"].map(SERVICE).fillna("OTHER")
    if name == "scan_findings":
        good["cvss_score"] = good["cvss_score"].astype("float64")
    else:
        for c in FLAGS:
            good[c] = good[c].eq("True")
        fixes["drifted_flag_vs_hash_mismatches"] = int(((good["config_hash"] != good["baseline_hash"]) != good["drifted"]).sum())
    good = good[t["cols"]].sort_values([t["time"], t["key"]]).reset_index(drop=True)

    day, nbytes = good[t["time"]].dt.strftime("%Y-%m-%d"), 0           # step 6
    for d, part in good.groupby(day, sort=True):
        p = Path(out_dir) / name / f"date={d}"
        p.mkdir(parents=True, exist_ok=True)
        part.to_parquet(p / "part-0.parquet", index=False, engine="pyarrow", compression="snappy")
        nbytes += (p / "part-0.parquet").stat().st_size
    summary = {"rows_in": rows_in, "rows_out": len(good), "rejected": int(len(bad)), "rejected_by_reason": counts,
               "fixes": fixes, "placeholders_converted_to_null": placeholders,
               "null_rate_pct_after": {c: round(100 * float(good[c].isna().mean()), 2) for c in good.columns if good[c].isna().any()},
               "partitions": int(day.nunique()), "parquet_bytes": nbytes,
               "csv_bytes": (Path(raw_dir) / t["file"]).stat().st_size}
    return summary, log


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw", default="raw")
    ap.add_argument("--out", default="out/curated")
    ap.add_argument("--results", default="out/results")
    a = ap.parse_args()
    shutil.rmtree(a.out, ignore_errors=True)                           # a rerun always starts clean
    Path(a.results).mkdir(parents=True, exist_ok=True)

    summaries, logs = {}, []
    for name in TABLES:
        summaries[name], log = curate(name, a.raw, a.out)
        logs.append(log)
    rejected = pd.concat(logs).sort_values(["table", "source_line"])
    rejected.to_csv(Path(a.results) / "rejected_rows.csv", index=False, lineterminator="\n")
    tot = {k: sum(s[k] for s in summaries.values()) for k in ("rows_in", "rows_out", "rejected")}
    json.dump({"tables": summaries, "totals": tot}, open(Path(a.results) / "quality_summary.json", "w"), indent=2)

    print(f"CURATION JOB   raw={a.raw}  ->  {a.out}")
    print(f"{'table':<18}{'rows_in':>9}{'rows_out':>10}{'rejected':>10}")
    for n, s in summaries.items():
        print(f"{n:<18}{s['rows_in']:>9}{s['rows_out']:>10}{s['rejected']:>10}")
    print(f"{'TOTAL':<18}{tot['rows_in']:>9}{tot['rows_out']:>10}{tot['rejected']:>10}\n")
    print(f"rejected rows by reason (all logged in {a.results}/rejected_rows.csv)")
    print(f"{'reason':<16}{'scan_findings':>15}{'resource_configs':>18}")
    for r in dict.fromkeys(r for s in summaries.values() for r in s["rejected_by_reason"]):
        cells = [str(s["rejected_by_reason"].get(r, "-")) for s in summaries.values()]
        print(f"{r:<16}{cells[0]:>15}{cells[1]:>18}")
    sf, rc = summaries["scan_findings"], summaries["resource_configs"]
    print(f"\nfixes: severity upper-cased in {sf['fixes']['severity_case_normalised']} rows; "
          f"os_version 'n/a' -> null in {rc['placeholders_converted_to_null'].get('os_version', 0)} rows")
    print(f"partitions: scan_findings={sf['partitions']}  resource_configs={rc['partitions']}  "
          f"parquet files={sf['partitions'] + rc['partitions']}")


if __name__ == "__main__":
    main()
