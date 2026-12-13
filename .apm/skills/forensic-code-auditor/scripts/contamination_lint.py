#!/usr/bin/env python3
"""Check a deployed package for private keys/targets and answer-bearing fixture markers.

Key Input Dependencies:
    - Staged/deployed package directory (--package-root)
    - Optional sealed key JSON directory (--sealed-keys)

Usage:
    python3 scripts/contamination_lint.py --package-root /tmp/staged-skill

Index:
    _load_secrets, _read_text_fallback, check, main
"""

import argparse
import json
from pathlib import Path

EVAL_DIRS = ("evals-private", "tests", "evals")
ANSWER_MARKERS = ("-- " + "VULNERABLE", "-- " + "SAFE DECOY", "// " + "EXPECT:")


# Load sealed row_key and operation identifiers from key JSON files.
def _load_secrets(sealed_keys: Path | None) -> tuple[list[str], list[str]]:
    """Load sealed identifiers from *.json files if provided.

    Args:
        sealed_keys (Path | None): Directory containing sealed key JSON files.

    Returns:
        tuple[list[str], list[str]]: Error list and extracted secret strings.
    """
    if not sealed_keys:
        return [], []
    key_dir = Path(sealed_keys)
    key_files = list(key_dir.glob("*.json")) if key_dir.is_dir() else []
    if not key_files:
        return [f"sealed keys missing or empty: {sealed_keys}"], []
    secrets: list[str] = []
    for path in key_files:
        key = json.loads(path.read_text())
        secrets.extend(str(key[k]) for k in ("row_key", "operation") if key.get(k))
    return [], secrets


# Read file text with latin-1 fallback for binary/mixed assets.
def _read_text_fallback(path: Path) -> str | None:
    """Read file contents as UTF-8 or latin-1, returning None on OSError.

    Args:
        path (Path): File path to inspect.

    Returns:
        str | None: Decoded text content or None if unreadable.
    """
    try:
        return path.read_text()
    except UnicodeError:
        try:
            return path.read_bytes().decode("latin-1", errors="ignore")
        except OSError:
            return None


# Scan a staged package directory for leaked eval artifacts, sealed keys, or markers.
def check(package: str | Path, sealed_keys: Path | None = None) -> list[str]:
    """Audit a staged package for evaluation material or secret leakage.

    Args:
        package (str | Path): Root directory of the deployed/staged package.
        sealed_keys (Path | None): Optional directory of sealed key JSON files.

    Returns:
        list[str]: List of violation descriptions (empty when clean).
    """
    pkg_path = Path(package)
    if not pkg_path.is_dir() or not any(pkg_path.rglob("*")):
        return [f"package missing or empty: {package}"]
    errors, secrets = _load_secrets(sealed_keys)
    if errors:
        return errors
    for path in pkg_path.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(pkg_path)
        if any(part in EVAL_DIRS for part in relative.parts):
            errors.append(f"evaluation material deployed: {relative}")
            continue
        text = _read_text_fallback(path)
        if text is None:
            continue
        if any(secret in text for secret in secrets):
            errors.append(f"sealed identifier leaked: {relative}")
        if any(marker in text for marker in ANSWER_MARKERS):
            errors.append(f"answer marker leaked: {relative}")
    return errors


# CLI entrypoint for package contamination linting.
def main() -> int:
    """Run contamination checks on a staged package and return exit code."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package-root", type=Path, required=True)
    parser.add_argument("--sealed-keys", type=Path)
    args = parser.parse_args()
    errors = check(args.package_root, args.sealed_keys)
    for error in errors:
        print(error)
    print("contamination lint: " + ("FAIL" if errors else "PASS (specified keys/markers only)"))
    return int(bool(errors))


if __name__ == "__main__":
    raise SystemExit(main())
