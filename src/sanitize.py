from __future__ import annotations

import re
from pathlib import Path


CONTRACTS_DIR = Path("/home/claude/llm-audit-eval/data/contracts")
SANITIZED_DIR = Path("/home/claude/llm-audit-eval/data/contracts_sanitized")

# Inline marker, e.g. "// <yes> <report> REENTRANCY" or "// <no> <report> X"
INLINE_MARKER_RE = re.compile(r"<(yes|no)>\s*<report>\s*[A-Z_ ]+", re.IGNORECASE)

# Header fields that leak labels.
HEADER_LEAK_RE = re.compile(
    r"^(\s*\*?\s*)@(vulnerable_at_lines|source|author)\s*:.*$",
    re.IGNORECASE,
)


def sanitize(text: str) -> str:
    """Strip leakage while preserving line count and column offsets where possible."""
    out_lines = []
    for line in text.splitlines():
        # Replace inline marker with whitespace of equal length so columns
        # downstream do not shift (in case the model references columns).
        def _blank(match: re.Match) -> str:
            return " " * (match.end() - match.start())
        clean = INLINE_MARKER_RE.sub(_blank, line)
        # Strip header leak fields while keeping the line as a benign comment.
        clean = HEADER_LEAK_RE.sub(r"\1", clean)
        out_lines.append(clean)
    # Preserve trailing newline behavior.
    suffix = "\n" if text.endswith("\n") else ""
    return "\n".join(out_lines) + suffix


def main() -> None:
    SANITIZED_DIR.mkdir(parents=True, exist_ok=True)
    n = 0
    for path in sorted(CONTRACTS_DIR.glob("*.sol")):
        sanitized = sanitize(path.read_text())
        (SANITIZED_DIR / path.name).write_text(sanitized)
        n += 1

    # Sanity check: original and sanitized must have identical line counts.
    for path in sorted(CONTRACTS_DIR.glob("*.sol")):
        a = path.read_text().splitlines()
        b = (SANITIZED_DIR / path.name).read_text().splitlines()
        if len(a) != len(b):
            raise AssertionError(f"line-count mismatch in {path.name}: {len(a)} -> {len(b)}")

    # Confirm no leakage strings remain.
    for path in SANITIZED_DIR.glob("*.sol"):
        text = path.read_text()
        if INLINE_MARKER_RE.search(text):
            raise AssertionError(f"inline marker still present in {path.name}")
        if "vulnerable_at_lines" in text:
            raise AssertionError(f"header leak still present in {path.name}")

    print(f"Sanitized {n} contracts -> {SANITIZED_DIR}")


if __name__ == "__main__":
    main()
