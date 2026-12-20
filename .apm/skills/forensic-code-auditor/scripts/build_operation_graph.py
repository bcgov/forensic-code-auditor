#!/usr/bin/env python3
"""Bounded static candidate inventory; NOT exhaustive cross-language call resolution.

Key Input Dependencies:
    - TARGET source root directory (--source-root)
    - WORKSPACE evidence root (--evidence-root) and output path (--output)
    - Optional --exports, --semgrep-json, and --manual-operations JSON files
    - scripts/evidence.py (reference)

Usage:
    python3 scripts/build_operation_graph.py --source-root TARGET --evidence-root WORKSPACE --output WORKSPACE/operations.json

Index:
    _load_manual_operations, _scan_sql_file, _scan_python_file, _scan_config_or_text,
    _collect_call_edges, _merge_semgrep_hits, build, main
"""

import argparse
import ast
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Callable

from evidence import reference

SKIP = {".git", "node_modules", "__pycache__", ".venv", "venv", ".audit-work"}
TEXT_EXTS = {
    ".sql", ".plsql", ".py", ".java", ".xml", ".fmt", ".js", ".ts",
    ".php", ".cs", ".json", ".yaml", ".yml", ".csv", ".md", ".sh", ".ps1", ".toml",
}
BINARY_CARRIERS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf", ".mp3", ".wav", ".zip", ".tar", ".gz", ".tgz", ".whl"}
AGENT_CONFIG_NAMES = {
    ".github/copilot-instructions.md", "AGENTS.md", "CLAUDE.md",
    ".mcp.json", "mcp.json", ".vscode/mcp.json", ".cursorrules",
}


# Register manually supplied or exported operations into the bounded graph.
def _load_manual_operations(
    supplemental: list[dict[str, Any]],
    source_root: Path,
    root: Path,
    reconciled: set[str],
    add_op: Callable[[dict[str, Any]], None],
    add_cat: Callable[[str, str], None],
) -> None:
    """Validate and add manual/exported operations to the discovery graph.

    Args:
        supplemental (list[dict[str, Any]]): Manual or exported operation entries.
        source_root (Path): Resolved target source root.
        root (Path): Resolved evidence root.
        reconciled (set[str]): Set of reconciled relative file paths.
        add_op (Callable[[dict[str, Any]], None]): Operation registrar callback.
        add_cat (Callable[[str, str], None]): Category registrar callback.
    """
    for item in supplemental:
        if not isinstance(item, dict) or not item.get("id"):
            raise ValueError("manual operation requires id")
        op_path = item.get("path")
        if op_path:
            target = (source_root / op_path).resolve()
            if not target.is_relative_to(source_root) or not target.is_file():
                raise ValueError(f"manual operation path outside source root: {op_path}")
            ref = reference(target, root, line=item.get("line", 1))
            reconciled.add(target.relative_to(source_root).as_posix())
        elif isinstance(item.get("source_ref"), dict):
            ref = item["source_ref"]
        else:
            raise ValueError(f"manual operation requires path or source_ref: {item['id']}")
        add_op({
            "id": item["id"],
            "class": item.get("class", "lifecycle"),
            "source_ref": ref,
            "authz_check": item.get("authz_check", "unknown"),
            "authz_semantics": item.get("authz_semantics", "NOT_VERIFIED"),
            "recognized_checks": list(item.get("recognized_checks", [])),
            "discovery_provenance": "manual_supplement",
        })
        if item.get("category"):
            add_cat(item["category"], item["id"])


# Extract SQL/PLSQL mutating subprograms, grants, and unresolved dynamic SQL edges.
def _scan_sql_file(
    path: Path,
    rel: str,
    text: str,
    root: Path,
    exports: dict[str, Any],
    add_op: Callable[[dict[str, Any]], None],
    add_cat: Callable[[str, str], None],
    edges: list[dict[str, Any]],
    limitations: list[str],
) -> str:
    """Scan a .sql or .plsql file for subprogram mutations, grants, and dynamic SQL.

    Args:
        path (Path): Source file path.
        rel (str): Relative POSIX path.
        text (str): Raw source text.
        root (Path): Evidence root path.
        exports (dict[str, Any]): Exported configuration dictionary.
        add_op (Callable): Operation registrar callback.
        add_cat (Callable): Category registrar callback.
        edges (list[dict[str, Any]]): Edge accumulator list.
        limitations (list[str]): Limitation accumulator list.

    Returns:
        str: File extraction status ('extracted').
    """
    clean = re.sub(r"/\*.*?\*/|--[^\n]*", lambda m: re.sub(r"[^\n]", " ", m.group()), text, flags=re.S)
    package = re.search(r"(?i)\bPACKAGE\s+BODY\s+(\w+)", clean)
    declarations = list(re.finditer(r"(?i)\b(PROCEDURE|FUNCTION)\s+([\w.]+)", clean))
    known = exports.get("authorization_functions", ["assert_operation", "assert_authorized", "check_permission"])
    for idx, match in enumerate(declarations):
        body = clean[match.end():declarations[idx + 1].start() if idx + 1 < len(declarations) else len(clean)]
        if not re.search(r"(?i)\b(INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|MERGE\s+INTO)\b", body):
            continue
        name = match[2].lower()
        name = f"{package[1].lower()}.{name}" if package and "." not in name else name
        line = text.count("\n", 0, match.start()) + 1
        checks = [fn for fn in known if re.search(r"(?i)\b" + re.escape(fn) + r"\s*\(", body)]
        add_op({
            "id": name,
            "class": "lifecycle",
            "source_ref": reference(path, root, line=line),
            "authz_check": "present" if checks else "none",
            "authz_semantics": "NOT_VERIFIED",
            "recognized_checks": checks,
        })
        add_cat("stored_procedure", name)
    if declarations:
        limitations.append(f"SQL subprogram boundaries/calls are lexical candidates; nested/overloaded bodies need manual review: {path.name}")
    for label, pattern in [
        ("db_grant", r"(?i)\bGRANT\s+"),
        ("scheduler", r"(?i)\bDBMS_SCHEDULER\."),
        ("direct_db_access", r"(?i)\bGRANT\s+(?:UPDATE|INSERT|DELETE)\b"),
        ("db_link", r"(?i)\bCREATE\s+DATABASE\s+LINK\b"),
    ]:
        if re.search(pattern, clean):
            add_cat(label, path.name)
    for match in re.finditer(r"(?i)\b(?:EXECUTE\s+IMMEDIATE|CREATE\s+(?:OR\s+REPLACE\s+)?SYNONYM)\b", clean):
        line = text.count("\n", 0, match.start()) + 1
        edges.append({
            "from": f"{path.relative_to(root)}:{line}",
            "to": "dynamic-or-synonym-target",
            "kind": "unresolved_dispatch",
            "status": "unresolved",
            "evidence_ref": reference(path, root, line=line),
        })
        limitations.append(f"dynamic SQL/synonym target unresolved: {path.name}")
    return "extracted"


# Extract Python AST functions containing ORM/SQL mutation method calls.
def _scan_python_file(
    path: Path,
    text: str,
    source_root: Path,
    root: Path,
    add_op: Callable[[dict[str, Any]], None],
    add_cat: Callable[[str, str], None],
    limitations: list[str],
) -> str:
    """Parse a Python source file with AST to record mutating functions/routes.

    Args:
        path (Path): Source file path.
        text (str): Raw Python source text.
        source_root (Path): Target source root.
        root (Path): Evidence root directory.
        add_op (Callable): Operation registrar callback.
        add_cat (Callable): Category registrar callback.
        limitations (list[str]): Limitation accumulator list.

    Returns:
        str: Extraction status ('extracted' or 'unreadable').
    """
    try:
        tree = ast.parse(text)
    except SyntaxError:
        limitations.append(f"Python parse failure: {path.name}")
        return "unreadable"
    for function in ast.walk(tree):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        mutations = [
            node for node in ast.walk(function)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in ("save", "update", "delete", "bulk_update", "bulk_create", "execute", "executemany")
        ]
        if mutations:
            oid = f"{path.relative_to(source_root)}:{function.name}"
            add_op({
                "id": oid,
                "class": "lifecycle",
                "source_ref": reference(path, root, line=function.lineno),
                "authz_check": "unknown",
                "authz_semantics": "NOT_VERIFIED",
                "recognized_checks": [],
            })
            if function.decorator_list:
                add_cat("api_route", oid)
    limitations.append(f"Python reflection/imported helpers/custom mutation names require manual review: {path.name}")
    return "extracted"


# Classify CI workflows, agent configs, scripts, and unsupported text files.
def _scan_config_or_text(
    path: Path,
    rel: str,
    suffix: str,
    reconciled: set[str],
    add_cat: Callable[[str, str], None],
    limitations: list[str],
) -> str:
    """Classify non-SQL/Python text files into discovery categories and limitations.

    Args:
        path (Path): Source file path.
        rel (str): Relative POSIX path.
        suffix (str): Lowercased file suffix.
        reconciled (set[str]): Reconciled relative paths.
        add_cat (Callable): Category registrar callback.
        limitations (list[str]): Limitation accumulator list.

    Returns:
        str: File status ('extracted' or 'manual_required').
    """
    is_ci = (
        (rel.startswith(".github/workflows/") and suffix in (".yml", ".yaml"))
        or path.name in (".gitlab-ci.yml", "azure-pipelines.yml", "Jenkinsfile")
        or rel == ".circleci/config.yml"
    )
    is_agent = (
        rel in AGENT_CONFIG_NAMES
        or rel.startswith((".github/instructions/", ".github/agents/"))
        or (suffix == ".json" and "mcp" in rel.lower())
    )
    if is_ci:
        add_cat("batch_job", rel)
        if path.name == "copilot-setup-steps.yml":
            add_cat("mcp_tool", rel)
        if rel not in reconciled:
            limitations.append(f"CI workflow/pipeline requires manual operation and trigger review: {rel}")
    elif is_agent:
        add_cat("mcp_tool", rel)
        if rel not in reconciled:
            limitations.append(f"agent instruction or MCP configuration requires manual trust boundary review: {rel}")
    elif suffix in (".sh", ".ps1") or rel.startswith(".husky/"):
        add_cat("batch_job", rel)
        if rel not in reconciled:
            limitations.append(f"shell or hook script requires manual operation review: {rel}")
    elif suffix == ".md":
        if rel not in reconciled:
            limitations.append(f"markdown file requires manual instruction/trust review: {rel}")
    elif rel not in reconciled:
        limitations.append(f"no automated sink extractor for {suffix}: {path.name}")
    return "extracted" if rel in reconciled else "manual_required"


# Extract cross-file caller edges from Forms XML, Java JDBC, and JS/TS/Python sources.
def _collect_call_edges(
    sources: list[tuple[Path, str]],
    known: set[str],
    root: Path,
    exports: dict[str, Any],
    add_cat: Callable[[str, str], None],
    edges: list[dict[str, Any]],
    limitations: list[str],
) -> None:
    """Scan loaded text sources for qualified call expressions into known operations.

    Args:
        sources (list[tuple[Path, str]]): List of (path, text) tuples.
        known (set[str]): Known discovered operation IDs.
        root (Path): Evidence root path.
        exports (dict[str, Any]): Exported configuration dictionary.
        add_cat (Callable): Category registrar callback.
        edges (list[dict[str, Any]]): Edge accumulator list.
        limitations (list[str]): Limitation accumulator list.
    """
    for path, text in sources:
        for match in re.finditer(r"(?i)\b([a-z_]\w*\.[a-z_]\w*)\s*\(", text):
            target = match[1].lower()
            kind = None
            if path.suffix in (".xml", ".fmt"):
                kind = "forms_call"
            elif path.suffix == ".java" and re.search(r"(?i)(prepareCall|\{\s*call)", text):
                kind = "jdbc_call"
                add_cat("api_route", path.name)
            elif path.suffix in (".js", ".ts", ".py") and target in known:
                kind = "api_call"
                add_cat("api_route", path.name)
            if kind is None:
                continue
            line = text.count("\n", 0, match.start()) + 1
            connections = exports.get("connections", {})
            edges.append({
                "from": f"{path.relative_to(root)}:{line}",
                "to": target,
                "kind": kind,
                "status": "established" if target in known else "unresolved",
                "evidence_ref": reference(path, root, line=line),
                "connection_identity": connections.get(path.name, "unknown"),
                "identity_provenance": "declared-export" if path.name in connections else "unknown",
            })
            if target not in known:
                limitations.append(f"caller target unavailable: {target}")


# Merge Semgrep inventory hits and errors into discovery categories and limitations.
def _merge_semgrep_hits(
    semgrep: dict[str, Any] | None,
    source_root: Path,
    add_cat: Callable[[str, str], None],
    limitations: list[str],
) -> None:
    """Validate Semgrep hit locations and record discovered category mappings.

    Args:
        semgrep (dict[str, Any] | None): Parsed Semgrep JSON output or None.
        source_root (Path): Target source root path.
        add_cat (Callable): Category registrar callback.
        limitations (list[str]): Limitation accumulator list.

    Raises:
        ValueError: If a Semgrep hit points outside source_root.
    """
    skipped_outside = 0
    for hit in (semgrep or {}).get("results", []):
        path = Path(hit["path"])
        path = path if path.is_absolute() else source_root / path
        if not path.resolve().is_relative_to(source_root) or not path.is_file():
            skipped_outside += 1
            continue
        label = hit.get("extra", {}).get("metadata", {}).get("category", "unknown")
        if label != "unknown":
            add_cat(label, str(path.relative_to(source_root)))
    if skipped_outside:
        limitations.append(f"Skipped {skipped_outside} Semgrep result(s) outside source snapshot")
    for error in (semgrep or {}).get("errors", []):
        limitations.append(f"Semgrep extraction error: {error.get('type', 'unknown')}")


# Build a bounded operation discovery graph from source files and optional exports.
def build(
    source_root: str | Path,
    *,
    evidence_root: str | Path | None = None,
    exports: dict[str, Any] | None = None,
    semgrep: dict[str, Any] | None = None,
    manual_operations: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build a bounded candidate operation graph from an offline source tree.

    Args:
        source_root (str | Path): Target source root directory.
        evidence_root (str | Path | None): Evidence root directory (defaults to source_root).
        exports (dict[str, Any] | None): Optional exported metadata dictionary.
        semgrep (dict[str, Any] | None): Optional Semgrep JSON results dictionary.
        manual_operations (list[dict[str, Any]] | None): Optional manual operation entries.

    Returns:
        dict[str, Any]: Schema-v1 operation discovery graph dictionary.

    Raises:
        ValueError: If source_root escapes evidence_root or manual/Semgrep paths are invalid.
    """
    src_root = Path(source_root).resolve()
    root = Path(evidence_root or src_root).resolve()
    if not src_root.is_relative_to(root):
        raise ValueError("source root must be under evidence root")

    exp = exports or {}
    operations: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    limitations: list[str] = []
    files: list[dict[str, Any]] = []
    categories: dict[str, list[str]] = {}
    sources: list[tuple[Path, str]] = []
    file_status: dict[str, str] = {}
    reconciled = {Path(p).as_posix() for p in exp.get("reconciled_files", [])}

    def add_cat(name: str, item: str) -> None:
        categories.setdefault(name, []).append(item)

    def add_op(op: dict[str, Any]) -> None:
        if any(o["id"] == op["id"] for o in operations):
            limitations.append(f"duplicate operation identifier requires qualified resolution: {op['id']}")
            return
        operations.append(op)

    supplemental = list(manual_operations or []) + list(exp.get("manual_operations", []))
    _load_manual_operations(supplemental, src_root, root, reconciled, add_op, add_cat)

    for path in sorted(src_root.rglob("*")):
        rel_parts = path.relative_to(src_root).parts
        if any(part in SKIP for part in rel_parts):
            continue
        rel = path.relative_to(src_root).as_posix()
        if path.is_symlink():
            file_status[rel] = "symlink_skipped"
            limitations.append(f"symlink not followed: {rel}")
            continue
        if not path.is_file():
            continue
        suffix = path.suffix.lower()
        if suffix in (".fmb", ".mmb", ".pll"):
            file_status[rel] = "binary_forms"
            limitations.append(f"binary Forms module requires authorized export: {path.name}")
            add_cat("ui_entry", path.name)
            continue
        if suffix in BINARY_CARRIERS:
            files.append(reference(path, root))
            file_status[rel] = "extracted" if rel in reconciled else "binary_carrier"
            if rel not in reconciled:
                limitations.append(f"uninspected binary/media carrier requires metadata review: {rel}")
            continue
        is_hook = rel.startswith(".husky/") or path.name in ("Jenkinsfile", ".cursorrules")
        if suffix not in TEXT_EXTS and not is_hook:
            file_status[rel] = "unsupported"
            limitations.append(f"unsupported file type: {path.name}")
            continue
        try:
            text = path.read_text()
        except (OSError, UnicodeError):
            file_status[rel] = "unreadable"
            limitations.append(f"unreadable source: {path.name}")
            continue
        files.append(reference(path, root))
        sources.append((path, text))
        if suffix in (".sql", ".plsql"):
            file_status[rel] = _scan_sql_file(path, rel, text, root, exp, add_op, add_cat, edges, limitations)
        elif suffix == ".py":
            file_status[rel] = _scan_python_file(path, text, src_root, root, add_op, add_cat, limitations)
        elif suffix in (".xml", ".fmt"):
            file_status[rel] = "extracted"
            add_cat("ui_entry", path.name)
            if re.search(r"(?i)menu", text):
                add_cat("menu_node", path.name)
        else:
            file_status[rel] = _scan_config_or_text(path, rel, suffix, reconciled, add_cat, limitations)

    _collect_call_edges(sources, {o["id"] for o in operations}, root, exp, add_cat, edges, limitations)
    _merge_semgrep_hits(semgrep, src_root, add_cat, limitations)
    digest = hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()
    return {
        "schema_version": 1,
        "source_digest": digest,
        "files": files,
        "file_status": file_status,
        "operations": sorted(operations, key=lambda o: o["id"]),
        "edges": edges,
        "categories": {k: sorted(set(v)) for k, v in categories.items()},
        "limitations": sorted(set(limitations)),
        "extraction": "bounded lexical/AST candidates; no completeness claim",
    }


# CLI entrypoint for bounded operation discovery.
def main() -> None:
    """Parse CLI arguments, build operation graph, and write operations.json."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--evidence-root", type=Path)
    parser.add_argument("--exports", type=Path)
    parser.add_argument("--semgrep-json", type=Path)
    parser.add_argument("--manual-operations", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        graph = build(
            args.source_root,
            evidence_root=args.evidence_root,
            exports=json.loads(args.exports.read_text()) if args.exports else None,
            semgrep=json.loads(args.semgrep_json.read_text()) if args.semgrep_json else None,
            manual_operations=json.loads(args.manual_operations.read_text()) if args.manual_operations else None,
        )
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(graph, indent=2) + "\n")
    except (OSError, ValueError, TypeError, KeyError) as exc:
        parser.exit(2, f"{exc}\n")
    print(f"operations={len(graph['operations'])} edges={len(graph['edges'])} limitations={len(graph['limitations'])}")


if __name__ == "__main__":
    main()
