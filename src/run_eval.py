from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Callable

# Auto-load .env from the project root if it exists.
try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).resolve().parent.parent / ".env")
except ImportError:
    # dotenv is optional; env vars can also be exported manually.
    pass

# Model names — pinned to current flagship of each provider as of May 2026.
# Override via env vars MODEL_CLAUDE / MODEL_OPENAI / MODEL_GEMINI if needed.
MODELS = {
    "claude": os.environ.get("MODEL_CLAUDE", "claude-opus-4-7"),
    "openai": os.environ.get("MODEL_OPENAI", "gpt-5.5"),
    "gemini": os.environ.get("MODEL_GEMINI", "gemini-3.1-pro-preview"),
}

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PROMPT_PATH = PROJECT_ROOT / "prompts" / "audit_prompt.txt"
MANIFEST_PATH = PROJECT_ROOT / "data" / "manifest.json"
CONTRACTS_DIR = PROJECT_ROOT / "data" / "contracts_sanitized"
RAW_DIR = PROJECT_ROOT / "results" / "raw_responses"


def build_prompt(contract_source: str) -> str:
    template = PROMPT_PATH.read_text()
    return template.replace("{CONTRACT_SOURCE}", contract_source)


# ---------------------------------------------------------------------------
# Provider adapters: each returns the raw text response.
# ---------------------------------------------------------------------------

def call_claude(prompt: str) -> dict:
    import anthropic
    client = anthropic.Anthropic()
    resp = client.messages.create(
        model=MODELS["claude"],
        max_tokens=2048,
        messages=[{"role": "user", "content": prompt}],
    )
    text = "".join(b.text for b in resp.content if b.type == "text")
    return {
        "model": resp.model,
        "text": text,
        "usage": {
            "input_tokens": resp.usage.input_tokens,
            "output_tokens": resp.usage.output_tokens,
        },
    }


def call_openai(prompt: str) -> dict:
    from openai import OpenAI
    client = OpenAI()
    resp = client.chat.completions.create(
        model=MODELS["openai"],
        messages=[{"role": "user", "content": prompt}],
        response_format={"type": "json_object"},
    )
    return {
        "model": resp.model,
        "text": resp.choices[0].message.content or "",
        "usage": {
            "input_tokens": resp.usage.prompt_tokens,
            "output_tokens": resp.usage.completion_tokens,
        },
    }


def call_gemini(prompt: str) -> dict:
    # The official google-genai SDK.
    from google import genai
    from google.genai import types
    client = genai.Client(api_key=os.environ["GOOGLE_API_KEY"])
    resp = client.models.generate_content(
        model=MODELS["gemini"],
        contents=prompt,
        config=types.GenerateContentConfig(
            response_mime_type="application/json",
            max_output_tokens=16384,
        ),
    )
    usage = resp.usage_metadata
    return {
        "model": MODELS["gemini"],
        "text": resp.text or "",
        "usage": {
            "input_tokens": getattr(usage, "prompt_token_count", None),
            "output_tokens": getattr(usage, "candidates_token_count", None),
            "thinking_tokens": getattr(usage, "thoughts_token_count", None),
        },
    }


PROVIDERS: dict[str, Callable[[str], dict]] = {
    "claude": call_claude,
    "openai": call_openai,
    "gemini": call_gemini,
}


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

def run_provider(provider: str, contracts: list[dict], retries: int = 3) -> None:
    out_dir = RAW_DIR / provider
    out_dir.mkdir(parents=True, exist_ok=True)

    for i, item in enumerate(contracts, 1):
        contract_id = f"{item['category']}__{item['name']}"
        out_path = out_dir / f"{contract_id}.json"
        if out_path.exists():
            print(f"  [{i}/{len(contracts)}] {provider}/{contract_id}  (cached)")
            continue

        source_path = CONTRACTS_DIR / contract_id
        prompt = build_prompt(source_path.read_text())

        for attempt in range(1, retries + 1):
            try:
                t0 = time.time()
                result = PROVIDERS[provider](prompt)
                result["latency_seconds"] = round(time.time() - t0, 2)
                result["contract_id"] = contract_id
                result["category_truth"] = item["category"]
                result["lines_truth"] = item["vulnerable_lines"]
                out_path.write_text(json.dumps(result, indent=2))
                print(f"  [{i}/{len(contracts)}] {provider}/{contract_id}  "
                      f"({result['latency_seconds']}s, {result['usage'].get('output_tokens')} out)")
                break
            except Exception as exc:
                print(f"    attempt {attempt}/{retries} failed: {exc}", file=sys.stderr)
                if attempt == retries:
                    err_path = out_dir / f"{contract_id}.error.json"
                    err_path.write_text(json.dumps({"error": str(exc)}))
                else:
                    time.sleep(2 ** attempt)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--providers", nargs="+", default=list(PROVIDERS.keys()),
                        choices=list(PROVIDERS.keys()))
    parser.add_argument("--limit", type=int, default=None,
                        help="Run only the first N contracts (for smoke testing).")
    args = parser.parse_args()

    with MANIFEST_PATH.open() as f:
        manifest = json.load(f)
    contracts = manifest["contracts"]
    if args.limit:
        contracts = contracts[: args.limit]

    print(f"Evaluating {len(contracts)} contracts on providers: {args.providers}")
    print(f"Models: { {p: MODELS[p] for p in args.providers} }")

    for provider in args.providers:
        print(f"\n=== {provider.upper()} ({MODELS[provider]}) ===")
        run_provider(provider, contracts)


if __name__ == "__main__":
    main()
