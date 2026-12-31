"""Purpose: Validate a verification record and render its Markdown view using the standard library.

Key Input Dependencies:
    assets/templates/verification-result.schema.json and workspace-relative raw files.
Usage:
    python3 scripts/verification_result.py WORKSPACE/verification-tests/results/F-001-result.json
Index:
    check_schema, check_fields, load_result, canonical_result, render, main
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
from typing import Any

TEMPLATES = Path(__file__).resolve().parents[1] / "assets/templates"


# Interpret only the keywords used by the two local contracts.
def check_schema(value: Any, rule: dict[str, Any], label: str = "record") -> None:
    """Check exact scalar types and recursively validate arrays and objects.

    Args:
        value: Decoded JSON value.
        rule: Repository-owned schema fragment.
        label: Location for diagnostics.
    """
    types = {"integer": int, "string": str, "boolean": bool, "object": dict, "array": list}
    if type(value) is not types[rule["type"]]:
        raise ValueError(f"{label}: expected {rule['type']}")
    if value != rule.get("const", value) or ("enum" in rule and value not in rule["enum"]):
        raise ValueError(f"{label}: unsupported value")
    if "minimum" in rule and value < rule["minimum"]:
        raise ValueError(f"{label}: below minimum")
    if "pattern" in rule and not re.search(rule["pattern"], value):
        raise ValueError(f"{label}: invalid format")
    if isinstance(value, dict):
        check_fields(value, rule, label)
    if isinstance(value, list):
        for index, item in enumerate(value):
            check_schema(item, rule["items"], f"{label}[{index}]")


# Reject unknown fields so a result cannot carry an approval.
def check_fields(value: dict[str, Any], rule: dict[str, Any], label: str) -> None:
    """Enforce required and allowed fields for a contract object.

    Args:
        value: Object to inspect.
        rule: Object schema.
        label: Parent location.
    """
    invalid = (set(rule["required"]) - value.keys()) | (value.keys() - rule["properties"].keys())
    if invalid:
        raise ValueError(f"{label}: missing or unexpected fields {sorted(invalid)}")
    for key, item in value.items():
        check_schema(item, rule["properties"][key], f"{label}.{key}")


# Only the authoring CLI may supply missing hashes. Never repair a mismatched hash.
def load_result(raw: bytes, root: Path, author: bool = False) -> dict[str, Any]:
    """Read structured evidence and verify its raw files.

    Args:
        raw: Exact JSON bytes.
        root: Absolute workspace root.
        author: Permit omitted raw artifact hashes during initial authoring.

    Returns:
        Validated result with computed hashes.
    """
    data = json.loads(raw)
    schema = json.loads((TEMPLATES / "verification-result.schema.json").read_bytes())
    if author:
        schema["properties"]["raw_artifacts"]["items"]["required"] = ["path"]
    check_schema(data, schema)
    for ref in data["raw_artifacts"]:
        path = root / ref["path"]
        if Path(ref["path"]).is_absolute() or path.resolve() != path or not path.is_file():
            raise ValueError(f"Invalid workspace artifact: {ref['path']}")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if ref.setdefault("sha256", digest) != digest:
            raise ValueError(f"Raw artifact changed: {ref['path']}")
    return data


# Prefer structured evidence even when its Markdown view already exists.
def canonical_result(folder: Path, root: Path, entry: dict[str, Any]) -> tuple[Path, str | None, dict[str, Any]]:
    """Select and hash one result without rewriting any input.

    Args:
        folder: Absolute plan directory.
        root: Absolute evidence workspace.
        entry: Individual manifest entry.

    Returns:
        Canonical path, optional digest and structured record when present.
    """
    name = entry["result_file"]
    if Path(name).name != name or not name.endswith(".md"):
        raise ValueError("Invalid result filename")
    view = folder / "results" / name
    path = view.with_suffix(".json")
    if not path.exists() and not path.is_symlink():
        path = view
    if path.resolve() != path or not path.is_relative_to(root):
        raise ValueError("Invalid result file location")
    if not path.exists() or (path == view and not path.stat().st_size):
        return path, None, {}
    raw = path.read_bytes()
    data = load_result(raw, root) if path != view else {}
    if data and data["finding_id"] != entry["finding_id"]:
        raise ValueError("Result finding_id differs from the manifest")
    return path, hashlib.sha256(raw).hexdigest(), data


# Treat supplied evidence text as literal Markdown code.
def render(path: Path, data: dict[str, Any]) -> None:
    """Write a stable human-readable view beside a structured result.

    Args:
        path: Canonical JSON file.
        data: Verified result object.
    """
    view = path.with_suffix(".md")
    if view.is_symlink() or (view.exists() and view.stat().st_nlink > 1):
        raise ValueError("Unsafe Markdown output")
    lines = ["# Verification result", ""]
    for key in ("finding_id", "attempt_outcome", "summary", "model_provenance",
                "deterministic_checks", "raw_artifacts", "cleanup_verified", "caveats"):
        if key in data:
            item = data[key]
            text = item if isinstance(item, str) else json.dumps(item, indent=2, sort_keys=True, ensure_ascii=False)
            lines.extend(["## " + key.replace("_", " ").capitalize(), ""])
            lines.extend("    " + line for line in text.splitlines())
            lines.append("")
    view.write_bytes(("\n".join(lines) + "\n").encode())


# Finalize a draft before an analyst snapshots its bytes.
def main() -> int:
    """Populate omitted hashes and render one result.

    Returns:
        Zero after successful validation and rendering.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("result", type=Path)
    parser.add_argument("--workspace", type=Path)
    args = parser.parse_args()
    path = args.result.absolute()
    root = (args.workspace or path.parent.parent.parent).resolve()
    try:
        if not path.name.endswith("-result.json") or path.is_symlink() or path.stat().st_nlink > 1:
            raise ValueError("Expected a standalone <id>-result.json")
        raw = path.read_bytes()
        data = load_result(raw, root, author=True)
        if data != json.loads(raw):
            path.write_bytes((json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode())
        render(path, data)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
