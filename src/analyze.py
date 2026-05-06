from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

import numpy as np
import pandas as pd
import matplotlib.pyplot as plt

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = PROJECT_ROOT / "results"
FIG_DIR = RESULTS_DIR / "figures"

DASP_CATEGORIES = [
    "reentrancy", "access_control", "arithmetic", "unchecked_low_level_calls",
    "denial_of_service", "bad_randomness", "front_running",
    "time_manipulation", "short_addresses",
]

# Consistent provider colors throughout the article.
COLORS = {"claude": "#cc785c", "openai": "#1a7f64", "gemini": "#4a7ab8"}
DISPLAY = {"claude": "Claude", "openai": "GPT", "gemini": "Gemini"}


def cohens_kappa(a: np.ndarray, b: np.ndarray) -> float:
    """Cohen's kappa for two binary annotators on the same items."""
    n = len(a)
    if n == 0:
        return float("nan")
    po = float((a == b).mean())
    p_a = float(a.mean())
    p_b = float(b.mean())
    pe = p_a * p_b + (1 - p_a) * (1 - p_b)
    if pe == 1.0:
        return 1.0 if po == 1.0 else 0.0
    return (po - pe) / (1 - pe)


def setup_style() -> None:
    plt.rcParams.update({
        "figure.dpi": 130,
        "savefig.dpi": 200,
        "font.family": "DejaVu Sans",
        "axes.spines.top": False,
        "axes.spines.right": False,
        "axes.grid": True,
        "grid.alpha": 0.25,
        "axes.axisbelow": True,
    })


def fig_overall_recall(per_contract: pd.DataFrame) -> None:
    """Single-number summary: how often does each model identify the labeled vuln?"""
    summary = per_contract.groupby("provider")["hit_category"].mean().reindex(
        sorted(per_contract["provider"].unique())
    )
    fig, ax = plt.subplots(figsize=(6, 4))
    bars = ax.bar(
        [DISPLAY.get(p, p) for p in summary.index],
        summary.values,
        color=[COLORS.get(p, "#888") for p in summary.index],
    )
    ax.set_ylim(0, 1.18)
    ax.set_ylabel("Recall (correct category identified)")
    ax.set_title("Overall vulnerability recall by model")
    for bar, v in zip(bars, summary.values):
        ax.text(bar.get_x() + bar.get_width() / 2, v + 0.02, f"{v:.0%}",
                ha="center", fontweight="bold")
    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig1_overall_recall.png")
    plt.close(fig)


def fig_per_category_recall(summary: pd.DataFrame) -> None:
    """Grouped bars: recall per DASP-10 category per model."""
    providers = sorted(summary["provider"].unique())
    cats_present = [
        c for c in DASP_CATEGORIES
        if any(
            (summary[(summary["provider"] == p) & (summary["category"] == c)]
             ["recall"].astype(str).iloc[0] != "")
            for p in providers
        )
    ]
    n_cats = len(cats_present)
    n_prov = len(providers)
    width = 0.8 / n_prov
    x = np.arange(n_cats)

    fig, ax = plt.subplots(figsize=(11, 5))
    for i, p in enumerate(providers):
        vals = []
        for c in cats_present:
            row = summary[(summary["provider"] == p) & (summary["category"] == c)]
            r = row["recall"].iloc[0] if not row.empty else ""
            vals.append(float(r) if r != "" else 0.0)
        ax.bar(x + i * width - 0.4 + width / 2, vals, width,
               label=DISPLAY.get(p, p), color=COLORS.get(p, "#888"))

    ax.set_xticks(x)
    ax.set_xticklabels([c.replace("_", "\n") for c in cats_present], fontsize=9)
    ax.set_ylim(0, 1)
    ax.set_ylabel("Recall")
    ax.set_title("Per-category recall: which vulnerabilities does each model catch?")
    ax.legend(loc="upper right")
    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig2_per_category_recall.png")
    plt.close(fig)


def fig_confusion_heatmap(per_contract: pd.DataFrame) -> None:
    """For each provider: how often does it predict each category, given the true category?"""
    providers = sorted(per_contract["provider"].unique())
    cats_present = sorted(per_contract["true_category"].unique())

    fig, axes = plt.subplots(1, len(providers), figsize=(5 * len(providers), 5),
                              squeeze=False)
    for ax, provider in zip(axes[0], providers):
        sub = per_contract[per_contract["provider"] == provider]
        # rows = true category, cols = predicted category, value = frac of contracts
        # in that true category for which model predicted col.
        mat = np.zeros((len(cats_present), len(cats_present)))
        for i, true_c in enumerate(cats_present):
            sub_t = sub[sub["true_category"] == true_c]
            n = len(sub_t)
            if n == 0:
                continue
            for j, pred_c in enumerate(cats_present):
                count = sub_t["predicted_categories"].apply(
                    lambda s, pc=pred_c: pc in (s.split("|") if isinstance(s, str) and s else [])
                ).sum()
                mat[i, j] = count / n
        im = ax.imshow(mat, vmin=0, vmax=1, cmap="Blues", aspect="auto")
        ax.set_xticks(range(len(cats_present)))
        ax.set_yticks(range(len(cats_present)))
        ax.set_xticklabels([c.replace("_", "\n") for c in cats_present],
                           rotation=45, ha="right", fontsize=8)
        ax.set_yticklabels(cats_present, fontsize=8)
        ax.set_xlabel("Predicted")
        ax.set_ylabel("True (labeled)")
        ax.set_title(DISPLAY.get(provider, provider))
        for i in range(len(cats_present)):
            for j in range(len(cats_present)):
                if mat[i, j] > 0.05:
                    ax.text(j, i, f"{mat[i, j]:.2f}", ha="center", va="center",
                            color="white" if mat[i, j] > 0.5 else "black", fontsize=7)
        ax.grid(False)
        fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    fig.suptitle("Predicted-vs-true category distributions per model", y=1.02)
    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig3_confusion_heatmap.png", bbox_inches="tight")
    plt.close(fig)


def fig_agreement_kappa(per_contract: pd.DataFrame, stats: dict) -> None:
    """Pairwise inter-model agreement using Cohen's kappa per category."""
    providers = sorted(per_contract["provider"].unique())
    pivoted = per_contract.pivot_table(
        index="contract_id", columns="provider", values="hit_category", aggfunc="first"
    ).fillna(0)

    n = len(providers)
    mat = np.full((n, n), np.nan)
    for i, p in enumerate(providers):
        for j, q in enumerate(providers):
            if i == j:
                mat[i, j] = 1.0
            else:
                k = cohens_kappa(
                    pivoted[p].astype(int).to_numpy(),
                    pivoted[q].astype(int).to_numpy(),
                )
                mat[i, j] = k
    stats["pairwise_kappa"] = {
        f"{providers[i]}__{providers[j]}": round(float(mat[i, j]), 3)
        for i in range(n) for j in range(n) if i < j
    }

    fig, ax = plt.subplots(figsize=(5, 4))
    im = ax.imshow(mat, vmin=-0.2, vmax=1, cmap="RdYlGn")
    ax.set_xticks(range(n)); ax.set_yticks(range(n))
    ax.set_xticklabels([DISPLAY.get(p, p) for p in providers])
    ax.set_yticklabels([DISPLAY.get(p, p) for p in providers])
    for i in range(n):
        for j in range(n):
            ax.text(j, i, f"{mat[i, j]:.2f}", ha="center", va="center", fontweight="bold")
    ax.set_title("Pairwise agreement (Cohen's $\\kappa$)\non hit-vs-miss decisions")
    fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    ax.grid(False)
    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig4_agreement_kappa.png")
    plt.close(fig)


def fig_strict_vs_lenient(per_contract: pd.DataFrame) -> None:
    """Hit-category (lenient) vs hit-strict (must localize line)."""
    df = per_contract.groupby("provider")[["hit_category", "hit_strict"]].mean()
    df = df.reindex(sorted(df.index))

    fig, ax = plt.subplots(figsize=(7, 4))
    x = np.arange(len(df))
    w = 0.35
    ax.bar(x - w / 2, df["hit_category"], w, label="Category match",
           color=[COLORS.get(p, "#888") for p in df.index], alpha=0.95)
    ax.bar(x + w / 2, df["hit_strict"], w, label="Category + line localized",
           color=[COLORS.get(p, "#888") for p in df.index], alpha=0.55, hatch="//")
    ax.set_xticks(x)
    ax.set_xticklabels([DISPLAY.get(p, p) for p in df.index])
    ax.set_ylim(0, 1)
    ax.set_ylabel("Fraction of contracts")
    ax.set_title("Lenient vs strict scoring: does the model localize the bug?")
    ax.legend()
    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig5_strict_vs_lenient.png")
    plt.close(fig)


def main() -> None:
    setup_style()
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    per_contract = pd.read_csv(RESULTS_DIR / "scores_per_contract.csv")
    summary = pd.read_csv(RESULTS_DIR / "scores_summary.csv", dtype={"recall": str})

    stats: dict = {}
    stats["n_contracts"] = int(per_contract["contract_id"].nunique())
    stats["providers"] = sorted(per_contract["provider"].unique().tolist())
    stats["overall_recall"] = {
        p: round(float(per_contract[per_contract["provider"] == p]["hit_category"].mean()), 3)
        for p in stats["providers"]
    }
    stats["overall_strict_recall"] = {
        p: round(float(per_contract[per_contract["provider"] == p]["hit_strict"].mean()), 3)
        for p in stats["providers"]
    }
    stats["parse_failure_rate"] = {
        p: round(float(1 - per_contract[per_contract["provider"] == p]["parse_ok"].mean()), 3)
        for p in stats["providers"]
    }

    fig_overall_recall(per_contract)
    fig_per_category_recall(summary)
    fig_confusion_heatmap(per_contract)
    fig_agreement_kappa(per_contract, stats)
    fig_strict_vs_lenient(per_contract)

    (RESULTS_DIR / "stats.json").write_text(json.dumps(stats, indent=2))
    print("wrote figures to", FIG_DIR)
    print(json.dumps(stats, indent=2))


if __name__ == "__main__":
    main()
