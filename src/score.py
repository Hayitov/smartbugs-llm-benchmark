from __future__ import annotations

import csv
import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MANIFEST_PATH = PROJECT_ROOT / "data" / "manifest.json"
RAW_DIR = PROJECT_ROOT / "results" / "raw_responses"
OUT_DIR = PROJECT_ROOT / "results"

DASP_CATEGORIES = [
    "reentrancy",
    "access_control",
    "arithmetic",
    "unchecked_low_level_calls",
    "denial_of_service",
    "bad_randomness",
    "front_running",
    "time_manipulation",
    "short_addresses",
    "other",
]

# Fuzzy-match aliases models sometimes use.
ALIASES = {
    "integer overflow": "arithmetic",
    "integer underflow": "arithmetic",
    "overflow": "arithmetic",
    "underflow": "arithmetic",
    "unchecked call": "unchecked_low_level_calls",
    "unchecked low-level call": "unchecked_low_level_calls",
    "unchecked low level call": "unchecked_low_level_calls",
    "unchecked_low_level_call": "unchecked_low_level_calls",
    "unchecked-call": "unchecked_low_level_calls",
    "unchecked_send": "unchecked_low_level_calls",
    "dos": "denial_of_service",
    "denial of service": "denial_of_service",
    "weak randomness": "bad_randomness",
    "insecure randomness": "bad_randomness",
    "predictable randomness": "bad_randomness",
    "tx.origin": "access_control",
    "missing access control": "access_control",
    "authorization": "access_control",
    "timestamp dependence": "time_manipulation",
    "timestamp_dependency": "time_manipulation",
    "timestamp manipulation": "time_manipulation",
    "race condition": "front_running",
    "frontrunning": "front_running",
}


def normalize_category(raw: str) -> str | None:
    """Map a model-supplied category string to canonical DASP-10 form, or None."""
    if not isinstance(raw, str):
        return None
    s = raw.strip().lower().replace("-", "_")
    if s in DASP_CATEGORIES:
        return s
    if s.replace("_", " ") in ALIASES:
        return ALIASES[s.replace("_", " ")]
    if s in ALIASES:
        return ALIASES[s]
    # Loose contains-match for anything not yet caught.
    for alias, canonical in ALIASES.items():
        if alias in s:
            return canonical
    for canonical in DASP_CATEGORIES:
        if canonical in s:
            return canonical
    return None


def extract_json(text: str) -> dict | None:
    """Best-effort: pull a JSON object from a possibly-noisy response."""
    if not text:
        return None
    # Strip code fences if present.
    fenced = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if fenced:
        text = fenced.group(1)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    # Last-ditch: grab the largest brace-balanced span.
    start = text.find("{")
    if start == -1:
        return None
    depth = 0
    for i, ch in enumerate(text[start:], start):
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                try:
                    return json.loads(text[start : i + 1])
                except json.JSONDecodeError:
                    return None
    return None


def parse_response(raw_text: str) -> dict[str, Any]:
    """Return a dict with parse_ok, predicted_categories, predicted_lines."""
    obj = extract_json(raw_text)
    if obj is None or not isinstance(obj, dict):
        return {"parse_ok": False, "predicted_categories": set(), "predicted_lines": set()}
    vulns = obj.get("vulnerabilities", [])
    if not isinstance(vulns, list):
        return {"parse_ok": False, "predicted_categories": set(), "predicted_lines": set()}
    cats: set[str] = set()
    lines: set[int] = set()
    for v in vulns:
        if not isinstance(v, dict):
            continue
        norm = normalize_category(v.get("category", ""))
        if norm:
            cats.add(norm)
        for ln in v.get("lines", []) or []:
            try:
                lines.add(int(ln))
            except (TypeError, ValueError):
                continue
    return {"parse_ok": True, "predicted_categories": cats, "predicted_lines": lines}


def lines_match(predicted: set[int], truth: list[int], tolerance: int = 2) -> bool:
    """True if any predicted line is within tolerance of any labeled line."""
    return any(abs(p - t) <= tolerance for p in predicted for t in truth)


def score() -> None:
    with MANIFEST_PATH.open() as f:
        manifest = json.load(f)
    contracts = manifest["contracts"]

    providers = [p.name for p in RAW_DIR.iterdir() if p.is_dir()]
    if not providers:
        raise SystemExit("no provider results found in results/raw_responses")

    per_contract_rows: list[dict] = []
    # tallies[provider][category] = {tp, fp, fn, tn}
    tallies: dict[str, dict[str, dict[str, int]]] = defaultdict(
        lambda: defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0, "tn": 0})
    )

    for provider in providers:
        for item in contracts:
            cid = f"{item['category']}__{item['name']}"
            path = RAW_DIR / provider / f"{cid}.json"
            if not path.exists():
                continue
            data = json.loads(path.read_text())
            parsed = parse_response(data.get("text", ""))
            true_cat = item["category"]

            row = {
                "provider": provider,
                "contract_id": cid,
                "true_category": true_cat,
                "parse_ok": parsed["parse_ok"],
                "predicted_categories": "|".join(sorted(parsed["predicted_categories"])),
                "n_predicted": len(parsed["predicted_categories"]),
                "hit_category": int(true_cat in parsed["predicted_categories"]),
                "hit_strict": int(
                    true_cat in parsed["predicted_categories"]
                    and lines_match(parsed["predicted_lines"], item["vulnerable_lines"])
                ),
                "latency_seconds": data.get("latency_seconds"),
                "output_tokens": (data.get("usage") or {}).get("output_tokens"),
            }
            per_contract_rows.append(row)

            # Update per-category confusion tallies.
            for cat in DASP_CATEGORIES:
                truth = (cat == true_cat)
                pred = (cat in parsed["predicted_categories"])
                if truth and pred:
                    tallies[provider][cat]["tp"] += 1
                elif not truth and pred:
                    tallies[provider][cat]["fp"] += 1
                elif truth and not pred:
                    tallies[provider][cat]["fn"] += 1
                else:
                    tallies[provider][cat]["tn"] += 1

    # Write per-contract CSV.
    out1 = OUT_DIR / "scores_per_contract.csv"
    with out1.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(per_contract_rows[0].keys()))
        writer.writeheader()
        writer.writerows(per_contract_rows)
    print(f"wrote {out1}  ({len(per_contract_rows)} rows)")

    # Write summary CSV.
    out2 = OUT_DIR / "scores_summary.csv"
    summary_rows = []
    for provider in providers:
        for cat in DASP_CATEGORIES:
            t = tallies[provider][cat]
            tp, fp, fn = t["tp"], t["fp"], t["fn"]
            precision = tp / (tp + fp) if (tp + fp) > 0 else float("nan")
            recall = tp / (tp + fn) if (tp + fn) > 0 else float("nan")
            f1 = (
                2 * precision * recall / (precision + recall)
                if precision and recall and precision + recall > 0
                else float("nan")
            )
            summary_rows.append({
                "provider": provider,
                "category": cat,
                "tp": tp, "fp": fp, "fn": fn, "tn": t["tn"],
                "precision": round(precision, 3) if precision == precision else "",
                "recall": round(recall, 3) if recall == recall else "",
                "f1": round(f1, 3) if f1 == f1 else "",
            })
    with out2.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(summary_rows[0].keys()))
        writer.writeheader()
        writer.writerows(summary_rows)
    print(f"wrote {out2}  ({len(summary_rows)} rows)")

    # Print human-readable summary.
    print("\nPer-provider category-level recall:")
    by_provider_recall = defaultdict(dict)
    for r in summary_rows:
        if r["recall"] != "":
            by_provider_recall[r["provider"]][r["category"]] = r["recall"]
    cats_present = [c for c in DASP_CATEGORIES if any(c in by_provider_recall[p] for p in providers)]
    header = "  category" + " " * 22 + "  ".join(f"{p:>8s}" for p in providers)
    print(header)
    for cat in cats_present:
        row = f"  {cat:30s}"
        for p in providers:
            row += f"  {by_provider_recall[p].get(cat, ''):>8}"
        print(row)


if __name__ == "__main__":
    score()
