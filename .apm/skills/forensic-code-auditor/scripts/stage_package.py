#!/usr/bin/env python3
"""Stage runtime content without source-only regressions or private evaluation material.

Key Input Dependencies:
    - Skill source directory (--source, defaults to skill root)
    - Destination staging path (--output, must not exist)

Usage:
    python3 scripts/stage_package.py --output /tmp/staged-skill

Index:
    _is_excluded, stage, main
"""

import argparse
from pathlib import Path
import shutil

ROOT = Path(__file__).resolve().parents[1]
EXCLUDED_DIRS = {"tests", "test", "evals", "evals-private", "__pycache__", ".cache"}
EXCLUDED_EXTS = (".pyc", ".qlx", ".actual", ".bqrs", ".testproj")


# Determine whether a file or directory name should be excluded from runtime staging.
def _is_excluded(directory_name: str, name: str) -> bool:
    """Return True if a staged entry belongs to test/eval or compiled artifacts.

    Args:
        directory_name (str): Basename of the parent directory.
        name (str): Entry filename or directory name.

    Returns:
        bool: True when entry must be omitted from the staged runtime package.
    """
    if name in EXCLUDED_DIRS or name.endswith(EXCLUDED_EXTS):
        return True
    if directory_name == "semgrep":
        return not name.endswith(".yaml") and name != "inventory"
    if directory_name == "inventory":
        return not name.endswith(".yaml")
    return False


# Copy runtime skill assets to an isolated output directory.
def stage(source: str | Path, output: str | Path) -> Path:
    """Stage runtime skill files outside the source tree without tests or evals.

    Args:
        source (str | Path): Source skill root directory.
        output (str | Path): Destination staging directory (must not exist).

    Returns:
        Path: Resolved destination staging directory.

    Raises:
        ValueError: If output already exists or lies inside source.
    """
    src_path = Path(source).resolve()
    out_path = Path(output).resolve()
    if out_path.exists():
        raise ValueError("refuse to overwrite staging directory")
    if out_path.is_relative_to(src_path):
        raise ValueError("stage outside source")

    def ignore(directory: str, names: list[str]) -> list[str]:
        dir_name = Path(directory).name
        return [name for name in names if _is_excluded(dir_name, name)]

    shutil.copytree(src_path, out_path, ignore=ignore)
    return out_path


# CLI entrypoint for runtime package staging.
def main() -> None:
    """Parse staging arguments and copy runtime skill content."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=ROOT)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        print(stage(args.source, args.output))
    except (OSError, ValueError) as exc:
        parser.exit(2, f"{exc}\n")


if __name__ == "__main__":
    main()
