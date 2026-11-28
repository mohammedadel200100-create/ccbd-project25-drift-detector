#!/usr/bin/env python3
"""Show the Parquet layout: partitions, file names and file sizes."""
import argparse
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--curated", default="out/curated")
a = ap.parse_args()
root = Path(a.curated)
print(f"PARQUET LAYOUT  {root}/")
total = 0
for table in sorted(p for p in root.iterdir() if p.is_dir()):
    files = sorted(table.rglob("*.parquet"))
    sizes = [f.stat().st_size for f in files]
    total += sum(sizes)
    print(f"\n{table.name}/   {len(files)} date partitions, {sum(sizes) / 1e6:.2f} MB, average file {sum(sizes) / len(files) / 1024:.0f} KB")
    show = files[:3] + files[-2:] if len(files) > 5 else files
    for f in show:
        print(f"  {f.relative_to(table)}   {f.stat().st_size / 1024:>7.1f} KB")
        if f is files[2] and len(files) > 5:
            print("  ...")
print(f"\ntotal curated Parquet: {total / 1e6:.2f} MB in {sum(1 for _ in root.rglob('*.parquet'))} files")
