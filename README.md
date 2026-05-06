# LLM Smart Contract Auditor Benchmark

**Course:** CS423 Blockchain Technologies — Assignment 4
**Topic:** Smart Contract Security Vulnerability Taxonomy
**Author:** Safia

## What this is

An empirical benchmark of three frontier LLMs (Claude, GPT, Gemini) on smart-contract vulnerability detection, evaluated against the **SmartBugs Curated** dataset using the **DASP-10** vulnerability taxonomy.

For each of 56 vulnerable Solidity contracts, every model is given the *same* audit prompt and asked to identify and classify the vulnerabilities. We then score against ground-truth labels using precision, recall, F1, and pairwise Cohen's kappa.

**Research question:** Which LLM is best at smart-contract auditing, and which DASP-10 categories do they systematically miss?

## Pipeline overview

```
SmartBugs corpus  ->  build_dataset.py   ->  56 balanced contracts (manifest.json)
                  ->  sanitize.py        ->  strip ground-truth labels (preserve line nums)
                  ->  run_eval.py        ->  3 APIs * 56 contracts = 168 calls
                  ->  score.py           ->  per-contract + per-category metrics
                  ->  analyze.py         ->  publication figures + stats.json
```

## Models evaluated

Pinned to the current flagship of each provider (May 2026):

| Provider | Model                       |
| -------- | --------------------------- |
| Claude   | `claude-opus-4-7`           |
| OpenAI   | `gpt-5.5`                   |
| Gemini   | `gemini-3.1-pro-preview`    |

To use different models, either edit the `MODELS` dict at the top of `src/run_eval.py`, or set `MODEL_CLAUDE` / `MODEL_OPENAI` / `MODEL_GEMINI` in your `.env`.

## Setup

```bash
pip install -r requirements.txt
```

Then edit `.env` and fill in your three API keys:

```
ANTHROPIC_API_KEY=sk-ant-...
OPENAI_API_KEY=sk-...
GOOGLE_API_KEY=AIza...
```

The runner auto-loads `.env` via `python-dotenv` — no manual `export` needed.

## Run

```bash
# 1. Build balanced 56-contract subset (already done; see data/manifest.json)
python src/build_dataset.py

# 2. Sanitize contracts (strip <yes><report> labels and @vulnerable_at_lines headers)
python src/sanitize.py

# 3. Smoke test with 2 contracts before spending real money
python src/run_eval.py --limit 2

# 4. Full run (resumes if interrupted; cached responses are skipped)
python src/run_eval.py

# 5. Score and generate figures
python src/score.py
python src/analyze.py
```

Estimated cost for the full run: **~$3-5 USD** total across all three providers (~168 API calls, average 2K input + 200 output tokens each).

## What gets evaluated

- **Hit category (lenient):** Did the model report the correct DASP-10 category at all?
- **Hit strict:** Did it ALSO localize the bug to within ±2 lines of a labeled vulnerable line?
- **Per-category precision/recall/F1:** Confusion matrix per (provider, category)
- **Inter-model agreement:** Pairwise Cohen's kappa on hit-vs-miss decisions
- **Parse failure rate:** Fraction of responses that didn't conform to the requested JSON schema

## Methodology notes (important for the article)

1. **Sanitization preserves line numbers.** The SmartBugs `// <yes> <report> CATEGORY` markers are blanked out with whitespace of equal length, and `@vulnerable_at_lines` header fields are stripped, but the line count of every file is unchanged. This means model line-number predictions are still comparable to the labeled lines.

2. **One category per contract.** Every contract in SmartBugs Curated has exactly one labeled vulnerability category. We treat each (contract, category) pair as a binary classification task.

3. **Labels are not exhaustive.** A contract labeled `reentrancy` may genuinely also have e.g. an access-control issue that wasn't labeled. This means raw precision will be *underestimated* — extra categories the model finds may actually be correct. The article should call this limitation out explicitly.

4. **Identical prompts.** Every model gets the exact same prompt text. JSON output is requested explicitly and a robust parser handles minor format deviations (code fences, alias categories like "Integer Overflow" -> "arithmetic").

5. **Reproducibility.** The dataset selection uses a fixed random seed (42). All raw API responses are saved to `results/raw_responses/<provider>/<contract_id>.json` and the run is fully resumable.

## Outputs

After a full run:
- `data/manifest.json` — selected contract list with ground-truth labels
- `results/raw_responses/{claude,openai,gemini}/*.json` — raw API responses
- `results/scores_per_contract.csv` — one row per (provider, contract)
- `results/scores_summary.csv` — per-category precision/recall/F1
- `results/stats.json` — top-line stats (overall recall, kappa, parse failures)
- `results/figures/fig1-fig5.png` — publication figures

## Dataset citation

Durieux, Ferreira, Abreu, Cruz. *Empirical Review of Automated Analysis Tools on 47,587 Ethereum Smart Contracts*. ICSE 2020.
