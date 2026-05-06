from __future__ import annotations

import argparse
import json
import os
import random
import shutil
from pathlib import Path
from collections import defaultdict


# Target counts per DASP-10 category. Aim ~60 contracts total.
# Capped by what's available in the source dataset.
TARGET_PER_CATEGORY = {
    "reentrancy": 8,
    "access_control": 8,
    "arithmetic": 8,
    "unchecked_low_level_calls": 8,
    "denial_of_service": 6,
    "bad_randomness": 8,
    "front_running": 4,
    "time_manipulation": 5,
    "short_addresses": 1,
    # 'other' excluded — it's a catch-all, not a DASP-10 category proper.
}

RANDOM_SEED = 42


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--smartbugs-dir", default="/home/claude/smartbugs-curated")
    parser.add_argument("--out", default="/home/claude/llm-audit-eval/data/manifest.json")
    parser.add_argument("--copy-to", default="/home/claude/llm-audit-eval/data/contracts")
    args = parser.parse_args()

    sb_dir = Path(args.smartbugs_dir)
    vulns_path = sb_dir / "vulnerabilities.json"

    with vulns_path.open() as f:
        all_entries = json.load(f)

    # Bucket contracts by category.
    by_category: dict[str, list[dict]] = defaultdict(list)
    for entry in all_entries:
        # Each contract in this dataset has exactly one category.
        cats = {v["category"] for v in entry["vulnerabilities"]}
        if len(cats) != 1:
            continue
        cat = next(iter(cats))
        by_category[cat].append(entry)

    rng = random.Random(RANDOM_SEED)
    selected: list[dict] = []

    for cat, target in TARGET_PER_CATEGORY.items():
        pool = by_category.get(cat, [])
        n = min(target, len(pool))
        sample = rng.sample(pool, n) if n < len(pool) else list(pool)
        for entry in sample:
            # Preserve essentials and add the joined line set.
            lines: set[int] = set()
            for v in entry["vulnerabilities"]:
                lines.update(v["lines"])
            selected.append({
                "id": Path(entry["path"]).stem,
                "name": entry["name"],
                "category": cat,
                "vulnerable_lines": sorted(lines),
                "source_path": entry["path"],
                "pragma": entry.get("pragma", "unknown"),
            })

    # Copy the .sol files into our project so the pipeline is self-contained.
    out_dir = Path(args.copy_to)
    out_dir.mkdir(parents=True, exist_ok=True)
    for item in selected:
        src = sb_dir / item["source_path"]
        dst = out_dir / f"{item['category']}__{item['name']}"
        shutil.copy(src, dst)
        item["local_path"] = str(dst.relative_to(out_dir.parent.parent))

    manifest_path = Path(args.out)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    with manifest_path.open("w") as f:
        json.dump({
            "n_contracts": len(selected),
            "categories": list(TARGET_PER_CATEGORY.keys()),
            "random_seed": RANDOM_SEED,
            "contracts": selected,
        }, f, indent=2)

    # Print a summary.
    counts = defaultdict(int)
    for item in selected:
        counts[item["category"]] += 1
    print(f"Wrote {len(selected)} contracts to {manifest_path}")
    print("Per-category breakdown:")
    for cat in TARGET_PER_CATEGORY:
        print(f"  {cat:30s} {counts[cat]}")


if __name__ == "__main__":
    main()
