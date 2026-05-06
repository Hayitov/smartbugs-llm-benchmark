from __future__ import annotations

import json
import random
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MANIFEST = PROJECT_ROOT / "data" / "manifest.json"
RAW = PROJECT_ROOT / "results" / "raw_responses"

DASP = [
    "reentrancy", "access_control", "arithmetic", "unchecked_low_level_calls",
    "denial_of_service", "bad_randomness", "front_running",
    "time_manipulation", "short_addresses", "other",
]


def generate(provider: str, accuracy: float, false_positive_rate: float, line_noise: int) -> None:
    rng = random.Random(hash(provider) & 0xFFFFFFFF)
    out = RAW / provider
    out.mkdir(parents=True, exist_ok=True)

    with MANIFEST.open() as f:
        manifest = json.load(f)

    for item in manifest["contracts"]:
        cid = f"{item['category']}__{item['name']}"
        true_cat = item["category"]
        true_lines = item["vulnerable_lines"]

        # Decide whether to identify the true category.
        finds_truth = rng.random() < accuracy
        # Specifically weaken claude_sim on bad_randomness for variety.
        if provider == "claude_sim" and true_cat == "bad_randomness":
            finds_truth = rng.random() < 0.4

        vulns = []
        if finds_truth:
            chosen_line = rng.choice(true_lines) if true_lines else 1
            chosen_line += rng.randint(-line_noise, line_noise)
            vulns.append({
                "category": true_cat,
                "lines": [max(1, chosen_line)],
                "explanation": f"Detected {true_cat} pattern.",
            })
        else:
            # Predict an incorrect category (or nothing).
            if rng.random() < 0.5:
                wrong = rng.choice([c for c in DASP if c != true_cat])
                vulns.append({
                    "category": wrong,
                    "lines": [rng.randint(1, 50)],
                    "explanation": "False positive.",
                })

        # Add false-positive findings.
        if rng.random() < false_positive_rate:
            extra = rng.choice([c for c in DASP if c != true_cat])
            vulns.append({
                "category": extra,
                "lines": [rng.randint(1, 50)],
                "explanation": "Extra false positive.",
            })

        text = json.dumps({"vulnerabilities": vulns})
        record = {
            "model": f"{provider}-test",
            "text": text,
            "usage": {"input_tokens": 1500, "output_tokens": 80},
            "latency_seconds": round(rng.uniform(1.0, 4.0), 2),
            "contract_id": cid,
            "category_truth": true_cat,
            "lines_truth": true_lines,
        }
        (out / f"{cid}.json").write_text(json.dumps(record, indent=2))


if __name__ == "__main__":
    # Wipe any old sim outputs.
    for p in ["claude_sim", "openai_sim", "gemini_sim"]:
        d = RAW / p
        if d.exists():
            for f in d.glob("*.json"):
                f.unlink()

    generate("claude_sim", accuracy=0.78, false_positive_rate=0.10, line_noise=1)
    generate("openai_sim", accuracy=0.72, false_positive_rate=0.18, line_noise=2)
    generate("gemini_sim", accuracy=0.65, false_positive_rate=0.30, line_noise=3)
    print("wrote synthetic responses for claude_sim / openai_sim / gemini_sim")
