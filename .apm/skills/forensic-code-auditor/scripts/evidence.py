#!/usr/bin/env python3
"""Resolve bounded evidence locators. Availability/integrity is not semantic proof.

Key Input Dependencies:
    - Evidence root directory (root) containing referenced files
    - Evidence reference dicts with path, sha256, and optional line/end_line/row_key

Usage:
    from evidence import reference, resolve, all_references, sha256

Index:
    sha256, reference, _validate_rel_path, _verify_line_locator, _extract_keys,
    _verify_row_locator, resolve, all_references
"""

import csv
import hashlib
import json
from pathlib import Path, PurePosixPath
from typing import Any, Iterator


# Compute hexadecimal SHA-256 digest of a file.
def sha256(path: str | Path) -> str:
    """Return the SHA-256 hex digest of a file's bytes.

    Args:
        path (str | Path): File path to hash.

    Returns:
        str: Lowercase hexadecimal SHA-256 digest.
    """
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


# Construct an evidence reference dict relative to the evidence root.
def reference(path: str | Path, root: str | Path, **locator: Any) -> dict[str, Any]:
    """Create a relative, SHA-256-pinned evidence reference dictionary.

    Args:
        path (str | Path): Target evidence file path.
        root (str | Path): Evidence root directory.
        **locator (Any): Optional locator fields (line, end_line, row_key).

    Returns:
        dict[str, Any]: Evidence reference dictionary.
    """
    resolved_path, resolved_root = Path(path).resolve(), Path(root).resolve()
    return {"path": resolved_path.relative_to(resolved_root).as_posix(), "sha256": sha256(resolved_path), **locator}


# Reject traversal, absolute paths, backslashes, or drive prefixes in evidence paths.
def _validate_rel_path(raw: Any) -> str:
    """Validate that an evidence path is a safe relative POSIX path.

    Args:
        raw (Any): Raw path field from an evidence reference.

    Returns:
        str: Validated relative path string.

    Raises:
        ValueError: If the path is empty, absolute, or contains traversal segments.
    """
    if (
        not isinstance(raw, str)
        or "\\" in raw
        or ":" in raw
        or not raw
        or PurePosixPath(raw).is_absolute()
        or any(part in ("..", ".") for part in raw.split("/"))
    ):
        raise ValueError("unsafe evidence path")
    return raw


# Verify line and optional end_line bounds against the resolved file.
def _verify_line_locator(ref: dict[str, Any], path: Path, raw: str) -> None:
    """Validate optional line/end_line bounds against the target file's line count.

    Args:
        ref (dict[str, Any]): Evidence reference dictionary.
        path (Path): Resolved file path.
        raw (str): Relative path string for error messages.

    Raises:
        ValueError: If end_line lacks line or line bounds are out of range.
    """
    if "end_line" in ref and "line" not in ref:
        raise ValueError("end_line requires line")
    if "line" in ref:
        lines = path.read_text().splitlines()
        if not 1 <= ref["line"] <= ref.get("end_line", ref["line"]) <= len(lines):
            raise ValueError(f"evidence line out of range: {raw}")


# Recursively yield id, row_key, or key values from parsed JSON/CSV data.
def _extract_keys(value: Any) -> Iterator[str]:
    """Yield stringified row identifier keys from nested dicts/lists.

    Args:
        value (Any): Parsed JSON or CSV row list.

    Yields:
        str: Extracted key values.
    """
    if isinstance(value, dict):
        for key in ("id", "row_key", "key"):
            if key in value:
                yield str(value[key])
        for child in value.values():
            yield from _extract_keys(child)
    elif isinstance(value, list):
        for child in value:
            yield from _extract_keys(child)


# Verify that row_key uniquely identifies one record in a CSV or JSON artifact.
def _verify_row_locator(ref: dict[str, Any], path: Path) -> None:
    """Validate that a row_key locator matches exactly one row in CSV or JSON.

    Args:
        ref (dict[str, Any]): Evidence reference dictionary.
        path (Path): Resolved CSV or JSON file path.

    Raises:
        ValueError: If file format is unsupported or row_key is missing/ambiguous.
    """
    if "row_key" not in ref:
        return
    if path.suffix == ".csv":
        with path.open(newline="") as stream:
            data: Any = list(csv.DictReader(stream))
    elif path.suffix == ".json":
        data = json.loads(path.read_text())
    else:
        raise ValueError("row_key requires CSV/JSON")
    if list(_extract_keys(data)).count(ref["row_key"]) != 1:
        raise ValueError(f"evidence row missing or ambiguous: {ref['row_key']}")


# Resolve and verify an evidence reference against root, SHA-256, and locators.
def resolve(ref: dict[str, Any], root: str | Path) -> Path:
    """Resolve an evidence reference and verify containment, hash, and locators.

    Args:
        ref (dict[str, Any]): Evidence reference dictionary.
        root (str | Path): Evidence root directory.

    Returns:
        Path: Verified resolved file path.

    Raises:
        ValueError: If path escapes root, is missing, hash mismatches, or locator fails.
    """
    raw = _validate_rel_path(ref["path"])
    root_path = Path(root).resolve()
    path = (root_path / raw).resolve()
    if not path.is_relative_to(root_path) or not path.is_file():
        raise ValueError(f"evidence missing or escapes root: {raw}")
    if sha256(path) != ref["sha256"]:
        raise ValueError(f"evidence hash mismatch: {raw}")
    _verify_line_locator(ref, path, raw)
    _verify_row_locator(ref, path)
    return path


# Recursively yield all evidence reference objects inside a nested structure.
def all_references(value: Any) -> Iterator[dict[str, Any]]:
    """Yield every dict containing both 'path' and 'sha256' in a nested structure.

    Args:
        value (Any): Nested dict/list structure (e.g. parsed report.json).

    Yields:
        dict[str, Any]: Evidence reference dictionaries.
    """
    if isinstance(value, dict):
        if "path" in value and "sha256" in value:
            yield value
        for item in value.values():
            yield from all_references(item)
    elif isinstance(value, list):
        for item in value:
            yield from all_references(item)
