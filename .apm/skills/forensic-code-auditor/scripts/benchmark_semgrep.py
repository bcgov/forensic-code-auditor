#!/usr/bin/env python3
"""Compare baseline/revised Semgrep rules on identical current fixtures; no LLM scoring.

Key Input Dependencies:
    - Semgrep CLI on PATH (optional; exits 77 if absent)
    - Baseline skill directory (--baseline) with references/rules/semgrep/*.yaml
    - Current skill rules under references/rules/semgrep

Usage:
    python3 scripts/benchmark_semgrep.py --baseline /path/to/baseline --output WORKSPACE/semgrep-benchmark.json

Index:
    metrics, _run_corpus, main
"""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


# Compute precision/recall and failing rule groups from Semgrep --test JSON.
def metrics(data: dict) -> dict:
    """Compute TP/FP/FN, precision, recall, and failing rules from Semgrep output.

    Args:
        data (dict): Parsed JSON output from `semgrep --test --json`.

    Returns:
        dict: Metrics dictionary with tp, fp, fn, precision, recall, failing_groups.
    """
    tp = fp = fn = 0
    failures: list[str] = []
    for config in data["results"].values():
        for rule, check in config["checks"].items():
            if not check["passed"]:
                failures.append(rule)
            for match in check["matches"].values():
                expected, actual = set(match["expected_lines"]), set(match["reported_lines"])
                tp += len(expected & actual)
                fp += len(actual - expected)
                fn += len(expected - actual)
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
        "failing_groups": failures,
    }


# Copy fixtures and rules into a temporary directory and execute Semgrep --test.
def _run_corpus(semgrep: str, directory: Path, label: str, rules: Path, current: Path, env: dict[str, str]) -> dict:
    """Execute Semgrep test suite for one rule set against current fixtures.

    Args:
        semgrep (str): Path to semgrep executable.
        directory (Path): Temporary parent directory.
        label (str): Corpus label (baseline or revised).
        rules (Path): Directory containing YAML rules to evaluate.
        current (Path): Current semgrep directory containing fixture files.
        env (dict[str, str]): Subprocess environment mapping.

    Returns:
        dict: Computed metrics dictionary for this corpus.
    """
    corpus = directory / label
    corpus.mkdir()
    for path in current.iterdir():
        if path.suffix != ".yaml":
            shutil.copy2(path, corpus / path.name)
    for path in rules.glob("*.yaml"):
        shutil.copy2(path, corpus / path.name)
    run = subprocess.run([semgrep, "--test", "--json", str(corpus)], capture_output=True, text=True, env=env, timeout=120)
    if run.returncode not in (0, 1):
        raise RuntimeError(run.stderr or run.stdout)
    data = json.loads(run.stdout)
    if data["config_with_errors"] or data["config_missing_tests"]:
        raise RuntimeError(data)
    return metrics(data)


# CLI entrypoint for baseline-vs-revised Semgrep rule benchmarking.
def main() -> int:
    """Run Semgrep fixture comparison and write JSON metrics report.

    Returns:
        int: 0 on success, 77 when Semgrep CLI is unavailable.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, required=True, help="Baseline skill directory")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    semgrep = shutil.which("semgrep")
    if not semgrep:
        print("NOT RUN: Semgrep CLI unavailable")
        return 77
    baseline_rules = args.baseline / "references/rules/semgrep"
    if not baseline_rules.is_dir():
        parser.error("baseline rules directory missing")
    current = ROOT / "references/rules/semgrep"
    env = dict(os.environ, SEMGREP_SEND_METRICS="off")
    result = {
        "tool": subprocess.check_output([semgrep, "--version"], text=True).strip(),
        "scope": "synthetic candidate locations only",
    }
    with tempfile.TemporaryDirectory(prefix="forensic-semgrep-") as directory:
        for label, rules in [("baseline", baseline_rules), ("revised", current)]:
            result[label] = _run_corpus(semgrep, Path(directory), label, rules, current, env)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
