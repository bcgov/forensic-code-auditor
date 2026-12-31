#!/usr/bin/env python3
"""Purpose: Generate bounded per-finding local verification prompts and status README.

Key Input Dependencies:
    - Canonical forensic-code-auditor report JSON (--report WORKSPACE/report.json)
    - Optional target source root (--source-root) to resolve relative finding paths
    - Optional existing verification-manifest.json when running --refresh-status

Usage:
    python3 scripts/plan_verification_tests.py --report WORKSPACE/report.json
    python3 scripts/plan_verification_tests.py --report WORKSPACE/report.json --source-root /path/to/repo
    python3 scripts/plan_verification_tests.py --output-dir WORKSPACE/verification-tests --refresh-status

Index:
    _slugify, _extract_target_paths, build_manifest_entries, render_prompt,
    render_readme, _cmd_block, plan_verification_suite, refresh_readme_status, main
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
from typing import Any

from task_tracker import refresh_tracker


# Convert a finding ID into a filesystem-safe slug without path separators.
def _slugify(value: str) -> str:
    """Sanitize an identifier into a safe filename slug.

    Args:
        value (str): Raw finding identifier or title token.

    Returns:
        str: Safe slug containing only alphanumerics, dots, underscores, and hyphens.
    """
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", value.strip()).strip(".-")
    return cleaned or "finding"


# Collect deduplicated target file paths from a finding's location and proof records.
def _extract_target_paths(finding: dict[str, Any], source_root: Path | None) -> list[str]:
    """Extract bounded, deduplicated file paths referenced by a finding.

    Args:
        finding (dict[str, Any]): Finding object from report.json.
        source_root (Path | None): Optional root directory to resolve relative paths.

    Returns:
        list[str]: Ordered unique list of file paths (at most 8 to keep prompts bounded).
    """
    candidates: list[str] = []
    loc = finding.get("location")
    if isinstance(loc, dict) and isinstance(loc.get("path"), str):
        candidates.append(loc["path"])
    for item in finding.get("proof", []):
        if isinstance(item, dict) and isinstance(item.get("path"), str):
            candidates.append(item["path"])
    seen: list[str] = []
    for raw in candidates:
        resolved = str(source_root / raw) if source_root and not Path(raw).is_absolute() else raw
        if resolved not in seen:
            seen.append(resolved)
    return seen[:8]


# Build deterministic manifest entries for each selected finding in report.json.
def build_manifest_entries(
    report: dict[str, Any],
    source_root: Path | None = None,
    finding_ids: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Construct verification task manifest entries from a canonical report.

    Args:
        report (dict[str, Any]): Parsed forensic-code-auditor report.json.
        source_root (Path | None): Optional root to resolve relative finding paths.
        finding_ids (set[str] | None): Optional subset of finding IDs to include.

    Returns:
        list[dict[str, Any]]: Ordered list of manifest task dictionaries.
    """
    entries: list[dict[str, Any]] = []
    findings = report.get("findings", [])
    index = 1
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        fid = str(finding.get("id", "")).strip()
        if not fid or (finding_ids and fid not in finding_ids):
            continue
        slug = _slugify(fid)
        script_slug = re.sub(r"[^a-z0-9]+", "_", slug.lower()).strip("_") or "finding"
        entries.append(
            {
                "number": f"{index:02d}",
                "finding_id": fid,
                "title": str(finding.get("title") or finding.get("category") or fid),
                "severity": str(finding.get("severity", "UNKNOWN")),
                "evidence_status": str(finding.get("evidence_status", "SUSPECTED")),
                "verification": str(finding.get("verification", "NOT_VERIFIED")),
                "prompt_file": f"{index:02d}-verify-{slug}.md",
                "script_file": f"check_{script_slug}.py",
                "result_file": f"{slug}-result.md",
                "target_paths": _extract_target_paths(finding, source_root),
            }
        )
        index += 1
    return entries


# Render a bounded, neutral-hypothesis verification prompt for one finding.
def render_prompt(entry: dict[str, Any]) -> str:
    """Render a single-finding Markdown prompt scoped to exact file paths.

    Args:
        entry (dict[str, Any]): Manifest entry from build_manifest_entries.

    Returns:
        str: Markdown prompt text suitable for a fresh local codex session.
    """
    paths = entry["target_paths"] or ["<specify exact target file path>"]
    path_lines = "\n".join(f"- {path}" for path in paths)
    return (
        f"# Prompt {entry['number']} — Verify {entry['finding_id']} ({entry['title']})\n\n"
        f"Paste into a fresh `codex` session (`/new`), or launch with `./run-codex.sh`:\n\n"
        f"```text\n"
        f"Test whether audit finding {entry['finding_id']} ({entry['title']}) holds using ONLY these exact paths:\n"
        f"{path_lines}\n\n"
        f"Rules:\n"
        f"- Stay strictly read-only on target repository and container files; never print real secrets or credentials.\n"
        f"- Treat the finding as an unverified hypothesis: check both positive evidence and possible defenses/controls.\n"
        f"- Write verification-tests/{entry['script_file']} (Python stdlib only) to test the invariant deterministically.\n"
        f"- Run verification-tests/{entry['script_file']} (after operator approval) and record PROVEN / REFUTED / INCONCLUSIVE,\n"
        f"  exact path:line citations, caveats, and a minimal recommended patch (not applied) to\n"
        f"  verification-tests/results/{entry['result_file']} for a Markdown-only workspace.\n"
        "  With structured results use the verification-result schema instead. Never edit a rendered view.\n"
        "  Attempt labels are observations only. Leave adjudication to the analyst.\n"
        f"```\n"
    )


# Group generated commands by task completion.
def _cmd_block(items: list[dict[str, Any]]) -> str:
    """List launch commands for one task group.

    Args:
        items: Ordered manifest entries.

    Returns:
        Markdown command blocks.
    """
    if not items:
        return "_None._\n"
    blocks: list[str] = []
    for item in items:
        cmd = (
            f'./run-codex.sh "Follow the instructions and rules in '
            f"verification-tests/{item['prompt_file']} exactly. Write "
            f"verification-tests/{item['script_file']}, run it after my approval, "
            f"and follow the workspace result contract.\""
        )
        blocks.append(f"### {item['number']} — `{item['finding_id']}` ({item['title']})\n```bash\n{cmd}\n```\n")
    return "\n".join(blocks)


# Render verification-tests/README.md with live COMPLETED/PENDING status and launch commands.
def render_readme(
    entries: list[dict[str, Any]],
    results_dir: Path,
    workspace_dir: Path,
    tasks: list[dict[str, Any]] | None = None,
) -> str:
    """Render verification-tests/README.md with status table and one-liner launch commands.

    Args:
        entries (list[dict[str, Any]]): Manifest entries.
        results_dir (Path): Directory where completed result files are written.
        workspace_dir (Path): Parent audit workspace directory.
        tasks: Derived task rows for the status table.

    Returns:
        str: Full Markdown README content.
    """
    completed: list[dict[str, Any]] = []
    pending: list[dict[str, Any]] = []
    rows: list[str] = []
    by_id = {t["finding_id"]: t for t in tasks or []}
    for entry in entries:
        result_path = results_dir / entry["result_file"]
        is_done = result_path.is_file() and result_path.stat().st_size > 0
        task = by_id.get(entry["finding_id"], {})
        state = task.get("status", "COMPLETED" if is_done else "PENDING")
        is_done = state == "COMPLETED"
        status = f"**{state}**"
        if task:
            status += " / " + " / ".join(task[k] for k in ("review_state", "evidence_status", "reporting_state"))
        result_col = f"[{entry['result_file']}](results/{entry['result_file']})" if is_done else "—"
        if is_done and task.get("result_file", "").endswith(".json"):
            result_col += f" [JSON](results/{Path(task['result_file']).name})"
        rows.append(
            f"| {entry['number']} | [{entry['prompt_file']}]({entry['prompt_file']}) "
            f"| `{entry['finding_id']}` ({entry['severity']}) — {entry['title']} | {status} | {result_col} |"
        )
        (completed if is_done else pending).append(entry)

    table = "\n".join(rows) if rows else "| — | — | No findings selected | — | — |"
    return (
        "# Targeted Local Verification Prompts\n\n"
        "Each prompt is **scoped to one finding** with exact file paths so `codex` stays inside "
        "`llama-server`'s context window and avoids path-resolution errors.\n\n"
        "## Launch Local Session\n\n"
        "First `cd` into the audit workspace folder so `./run-server.sh` and `./run-codex.sh` resolve cleanly:\n\n"
        "```bash\n"
        f"cd {workspace_dir}\n\n"
        "# Terminal 1 (if llama-server is not already running)\n"
        "./run-server.sh\n\n"
        "# Terminal 2 — launch directly with a prompt (clean session per test)\n"
        './run-codex.sh "Follow the instructions and rules in verification-tests/<prompt>.md exactly."\n'
        "```\n\n"
        "*(Or via the skill launcher: `python3 scripts/launch_local_session.py --mode codex --workspace .`)*\n\n"
        "Review every command `codex` proposes before approving it (`-a on-request`).\n\n"
        f"## Verification Status ({len(completed)} Completed / {len(pending)} Pending)\n\n"
        "| # | Prompt | Target Finding | Status | Result File |\n"
        "|---|---|---|---|---|\n"
        f"{table}\n\n"
        "## Ready-to-Run Commands (Pending Tests)\n\n"
        f"{_cmd_block(pending)}\n"
        "## Ready-to-Run Commands (Completed Tests — For Re-Runs)\n\n"
        f"{_cmd_block(completed)}"
    )


# Generate prompts, manifest JSON, and status README from a canonical report.json.
def plan_verification_suite(
    report_path: Path,
    output_dir: Path | None = None,
    source_root: Path | None = None,
    finding_ids: set[str] | None = None,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Create verification-tests prompts, manifest, and status README from report.json.

    Args:
        report_path (Path): Path to forensic-code-auditor report.json.
        output_dir (Path | None): Target verification-tests directory.
        source_root (Path | None): Optional repository root for resolving relative paths.
        finding_ids (set[str] | None): Optional subset of finding IDs.
        overwrite (bool): Whether to overwrite existing prompt Markdown files.

    Returns:
        dict[str, Any]: Manifest payload written to verification-manifest.json.
    """
    raw_report = report_path.read_bytes()
    report = json.loads(raw_report)
    if not isinstance(report, dict) or not isinstance(report.get("findings"), list):
        raise ValueError("report.json must be a JSON object containing a 'findings' list")
    dest = (output_dir or (report_path.parent / "verification-tests")).resolve()
    results_dir = dest / "results"
    results_dir.mkdir(parents=True, exist_ok=True)
    entries = build_manifest_entries(report, source_root=source_root, finding_ids=finding_ids)
    for entry in entries:
        prompt_path = dest / entry["prompt_file"]
        if overwrite or not prompt_path.exists():
            prompt_path.write_text(render_prompt(entry), encoding="utf-8")
    manifest = {
        "schema_version": 1,
        "report_path": str(report_path.resolve()),
        "report_sha256": hashlib.sha256(raw_report).hexdigest(),
        "workspace_dir": str(report_path.resolve().parent),
        "entries": entries,
    }
    (dest / "verification-manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    refresh_readme_status(dest)
    return manifest


# Refresh verification-tests/README.md from an existing verification-manifest.json.
def refresh_readme_status(output_dir: Path) -> Path:
    """Rescan results/ and rewrite README.md without touching prompt files.

    Args:
        output_dir (Path): Existing verification-tests directory.

    Returns:
        Path: Path to the refreshed README.md file.
    """
    manifest_path = output_dir / "verification-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    entries = manifest.get("entries", [])
    workspace_dir = Path(manifest.get("workspace_dir", str(output_dir.parent)))
    readme_path = output_dir / "README.md"
    tasks = refresh_tracker(output_dir)
    readme_path.write_text(render_readme(entries, output_dir / "results", workspace_dir, tasks), encoding="utf-8")
    return readme_path


# CLI entrypoint for planning or refreshing local verification tests.
def main(argv: list[str] | None = None) -> int:
    """Parse arguments and generate or refresh verification-tests assets.

    Args:
        argv (list[str] | None): Optional CLI argument vector.

    Returns:
        int: Process exit code (0 on success).
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, help="Path to forensic-code-auditor report.json")
    parser.add_argument("--output-dir", type=Path, help="Target verification-tests directory")
    parser.add_argument("--source-root", type=Path, help="Optional source repo root for relative paths")
    parser.add_argument("--finding-ids", help="Comma-separated finding IDs to include")
    parser.add_argument("--overwrite", action="store_true", help="Overwrite existing prompt files")
    parser.add_argument("--refresh-status", action="store_true", help="Refresh task-tracker.json and README.md from current files")
    args = parser.parse_args(argv)

    if args.refresh_status:
        target_dir = args.output_dir or (args.report.parent / "verification-tests" if args.report else None)
        if not target_dir:
            parser.error("--refresh-status requires --output-dir or --report")
        readme = refresh_readme_status(target_dir.resolve())
        print(f"Refreshed verification status in {readme}")
        return 0

    if not args.report:
        parser.error("--report is required unless --refresh-status is set")
    selected = {item.strip() for item in args.finding_ids.split(",") if item.strip()} if args.finding_ids else None
    manifest = plan_verification_suite(
        args.report,
        output_dir=args.output_dir,
        source_root=args.source_root,
        finding_ids=selected,
        overwrite=args.overwrite,
    )
    print(f"Planned {len(manifest['entries'])} verification test(s) in {args.output_dir or (args.report.parent / 'verification-tests')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
