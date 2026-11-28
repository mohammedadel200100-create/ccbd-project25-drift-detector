# Project 25 - Vulnerability Scanning & Cloud Infrastructure Drift Detector (CCBD PBL)

Phase 1 lands the data in S3; Phase 2 curates it and publishes KPI results. Everything runs on one EC2 t3.small
(Amazon Linux 2023, LabInstanceProfile, us-east-1) with Python 3.11, pandas and pyarrow. Dataset: synthetic, seed 42, 100,000 rows.

| file | purpose |
|---|---|
| `tool/gen_dataset.py` | seeded generator (`--profile vuln_drift --seed 42 --rows 100000 --out raw/`), Phase 1 |
| `tool/curate.py` | Phase 2 curation: deduplicate, validate, normalise, nulls, cast, partition by date, log rejects |
| `tool/qc_report.py` | prints the data-quality summary and the rejected-row log |
| `tool/analyze.py` | Q1 findings by severity and service, Q2 drift between two snapshots, Q3 top 10 by open risk |
| `tool/handcheck.py` | recomputes the Q3 top 10 from the raw CSV with plain Python and compares |
| `tool/layout.py` | shows the Parquet partitions, file names and sizes |
| `tool/bench.py` | CSV vs Parquet timing (full scan and one-day query) |
| `tool/run_all.sh` | reruns curate -> analyze -> hand-check into `out_rerun/` and diffs it against `out/` |

## Run

```bash
export BUCKET=<your-bucket>
aws s3 sync s3://$BUCKET/raw/ raw/
python3.11 tool/curate.py
python3.11 tool/qc_report.py
python3.11 tool/analyze.py
python3.11 tool/handcheck.py
python3.11 tool/layout.py
python3.11 tool/bench.py
bash tool/run_all.sh
aws s3 sync out/curated s3://$BUCKET/curated/phase2/
aws s3 sync out/results s3://$BUCKET/results/phase2/
```

Definitions: drift = the resource's `config_hash` differs from its approved `baseline_hash`; snapshots = the newest
configuration record per resource at or before 2026-10-15T23:59:59Z (A) and 2026-10-30T23:59:59Z (B);
risk score = sum of CVSS scores of OPEN findings per resource; service = mapping of `resource_type` (EC2, S3, RDS, Lambda, VPC).
