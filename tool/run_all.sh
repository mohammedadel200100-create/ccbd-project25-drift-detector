#!/usr/bin/env bash
# "Run All": rerun curate -> analyze -> hand-check from the raw files into out_rerun/ and compare with out/.
set -euo pipefail
cd "$(dirname "$0")/.."
PY=${PY:-python3.11}
rm -rf out_rerun
echo "== RUN ALL: curate -> analyze -> hand-check, from raw/ into out_rerun/ =="
$PY tool/curate.py   --raw raw --out out_rerun/curated --results out_rerun/results | sed -n '1,5p'
$PY tool/analyze.py  --curated out_rerun/curated --results out_rerun/results | sed -n '1,1p;/^Q2/p;/^Q3/p'
$PY tool/handcheck.py --raw raw --results out_rerun/results | tail -1
echo
echo "== COMPARE: diff -rq out out_rerun  (every Parquet file and every result file) =="
if diff -rq out out_rerun; then
  echo "no differences: $(find out -type f | wc -l) files identical in both runs"
  echo "RERUN RESULT: IDENTICAL"
else
  echo "RERUN RESULT: DIFFERENT"; exit 1
fi
echo "sha256 of the KPI file in both runs:"; sha256sum out/results/kpi.json out_rerun/results/kpi.json
