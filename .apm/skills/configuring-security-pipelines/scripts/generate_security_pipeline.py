#!/usr/bin/env python3
"""
generate_security_pipeline.py — Hardened Jinja security pipeline generator.
===========================================================================

Purpose:
    Renders .jinja security pipeline templates into a target repository from its
    inventory, deploys the central security gate (evaluate_security_gate.py +
    yaml_lite.py), seeds a starter Semgrep regression rule + test fixture,
    reconciles existing .pre-commit-config.yaml incrementally, avoids redundant
    workflows, validates repo-derived paths, and blocks symlink/path traversal.

Key Input Dependencies:
    - scripts/inventory_security_controls.py (surface and control inventory)
    - scripts/evaluate_security_gate.py and scripts/yaml_lite.py (deployed gate)
    - assets/templates/**/*.jinja (workflow, pre-commit, policy, rule templates)

Usage:
    python3 scripts/generate_security_pipeline.py /path/to/repo [--mode report-only|enforce] [--only all|workflows|pre-commit|policy|rules] [--dry-run] [--overwrite]

Key Functions:
    - validate_safe_token(value, label): reject shell/YAML metacharacters in repo paths.
    - safe_destination(repo_root, rel_path): block path traversal and symlink writes.
    - render_template_text(template_text, context): render [[ var ]] via Jinja2 or stdlib.
    - _yaml_list_block(items, indent): format string list as indented YAML lines.
    - _image_name_from_dockerfile(dockerfile_rel): derive safe kebab-case image name.
    - _build_container_blocks(dockerfiles): build workflow matrix and policy image YAML.
    - _build_pip_audit_job(manifests): build locked pip-audit job with central gate call.
    - _detect_codeql_languages(languages): map repo languages to CodeQL matrix names.
    - _reconcile_pre_commit(existing_text, template_text): merge missing security hooks.
    - build_template_context(inventory, default_branch, mode, schedule_cron): derive vars.
    - plan_deployments(inventory, selected_groups): compute non-redundant deployment plan.
    - generate_pipeline(...): render, reconcile, and safely write pipeline files.
    - main(argv): CLI entry point supporting --dry-run, --overwrite, --only, --mode, --json.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    import jinja2  # type: ignore
except ImportError:  # pragma: no cover
    jinja2 = None

SCRIPT_DIR = Path(__file__).resolve().parent
TEMPLATES_ROOT = SCRIPT_DIR.parent / "assets" / "templates"
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from inventory_security_controls import inventory_repository  # noqa: E402
from workflow_runner import check_plan_precondition  # noqa: E402

PLACEHOLDER_RE = re.compile(r"\[\[\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\]\]")
SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._/@:-]+$")
CODEQL_LANG_MAP: Dict[str, str] = {
    "python": "python", "javascript-typescript": "javascript-typescript",
    "java": "java-kotlin", "dotnet": "csharp", "go": "go", "ruby": "ruby",
}

DEPLOYMENT_SPECS: Tuple[Tuple[str, str, str, str], ...] = (
    ("policy", "scanner-configs/policy.yaml.jinja", "security/policy.yaml", "always"),
    ("policy", "scanner-configs/exceptions.yaml.jinja", "security/exceptions.yaml", "always"),
    ("policy", "scanner-configs/requirements-security.in.jinja", "security/requirements-security.in", "always"),
    ("policy", "deployment/security-readme.md.jinja", "security/README.md", "always"),
    ("policy", "deployment/deployment-manifest.yaml.jinja", "security/deployment-manifest.yaml", "always"),
    ("rules", "scanner-configs/semgrep-regression-rule.yaml.jinja", "security/rules/semgrep/fail-open-authz.yaml", "always"),
    ("rules", "scanner-configs/semgrep-regression-rule.test.py.jinja", "security/rules/semgrep/fail-open-authz.py", "always"),
    ("pre-commit", "pre-commit/.pre-commit-config.yaml.jinja", ".pre-commit-config.yaml", "always"),
    ("pre-commit", "pre-commit/run_local_checks.py.jinja", "security/run_local_checks.py", "always"),
    ("workflows", "github-actions/dependabot.yml.jinja", ".github/dependabot.yml", "always"),
    ("workflows", "github-actions/security-code.yml.jinja", ".github/workflows/security-code.yml", "always"),
    ("workflows", "github-actions/security-codeql.yml.jinja", ".github/workflows/security-codeql.yml", "codeql_needed"),
    ("workflows", "github-actions/security-workflows.yml.jinja", ".github/workflows/security-workflows.yml", "always"),
    ("workflows", "github-actions/security-dependencies.yml.jinja", ".github/workflows/security-dependencies.yml", "always"),
    ("workflows", "github-actions/security-container.yml.jinja", ".github/workflows/security-container.yml", "dockerfiles_present"),
    ("workflows", "github-actions/security-scheduled.yml.jinja", ".github/workflows/security-scheduled.yml", "always"),
)

GATE_SCRIPT_COPIES: Tuple[Tuple[str, str], ...] = (
    ("evaluate_security_gate.py", "security/evaluate_security_gate.py"),
    ("yaml_lite.py", "security/yaml_lite.py"),
)


# Validate repo-derived path or branch strings against shell and YAML injection characters
def validate_safe_token(value: str, label: str) -> str:
    """Ensure a repository-derived token contains no shell/YAML metacharacters or '..'."""
    if not value or ".." in Path(value).parts or not SAFE_TOKEN_RE.fullmatch(value):
        raise ValueError(f"Unsafe {label} value rejected: {value!r}")
    return value


# Resolve a destination path and verify it stays strictly inside repo_root without symlinks
def safe_destination(repo_root: Path, rel_path: str) -> Path:
    """Return safe destination Path inside repo_root; raise ValueError on traversal or symlink."""
    base = repo_root.resolve()
    rel = Path(rel_path)
    if rel.is_absolute() or ".." in rel.parts:
        raise ValueError(f"Path traversal rejected: {rel_path}")
    cur = base
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"Refusing to traverse or write through symlink: {cur}")
    resolved = cur.resolve()
    if not resolved.is_relative_to(base):
        raise ValueError(f"Destination escapes repository root: {rel_path}")
    return resolved


# Render a [[ var ]] template via Jinja2 when available, otherwise stdlib regex substitution
def render_template_text(template_text: str, context: Dict[str, Any]) -> str:
    """Render a template using Jinja2 with [[ ]] delimiters when installed, else stdlib substitution."""
    if jinja2 is not None:
        env = jinja2.Environment(
            variable_start_string="[[", variable_end_string="]]",
            block_start_string="[%", block_end_string="%]",
            comment_start_string="[#", comment_end_string="#]",
            undefined=jinja2.StrictUndefined, keep_trailing_newline=True,
        )
        return env.from_string(template_text).render(**context)

    # Substitute one matched placeholder key from context
    def _replace(match: re.Match[str]) -> str:
        """Resolve a single [[ key ]] placeholder against context."""
        key = match.group(1)
        if key not in context:
            raise KeyError(f"Missing template variable: {key}")
        return str(context[key])

    return PLACEHOLDER_RE.sub(_replace, template_text)


# Format a list of strings as a YAML block starting with newline, or inline ' []' when empty
def _yaml_list_block(items: List[str], indent: int = 2) -> str:
    """Format a list of strings as '\n  - item' block or ' []' when empty."""
    if not items:
        return " []"
    pad = " " * indent
    return "\n" + "\n".join(f"{pad}- {item}" for item in items)


# Derive a stable kebab-case image name from a Dockerfile relative path
def _image_name_from_dockerfile(dockerfile_rel: str) -> str:
    """Derive a stable kebab-case image name from a Dockerfile relative path."""
    parent = Path(dockerfile_rel).parent.name
    raw = parent if parent and parent != "." else "app-service"
    return re.sub(r"[^a-z0-9-]+", "-", raw.lower()).strip("-") or "app-service"


# Build validated YAML blocks for container workflow matrix and policy.yaml images
def _build_container_blocks(dockerfiles: List[str]) -> Tuple[str, str]:
    """Build YAML blocks for GitHub Actions container matrix and policy.yaml images."""
    if not dockerfiles:
        return "          []\n", " []"
    matrix_lines: List[str] = []
    policy_lines: List[str] = []
    seen_names: Set[str] = set()
    for df in dockerfiles:
        validate_safe_token(df, "dockerfile path")
        base_name = _image_name_from_dockerfile(df)
        name = base_name
        idx = 2
        while name in seen_names:
            name = f"{base_name}-{idx}"
            idx += 1
        seen_names.add(name)
        ctx = validate_safe_token(Path(df).parent.as_posix(), "docker context")
        matrix_lines.append(f"          - name: {name}\n            dockerfile: {df}\n            context: {ctx}\n")
        policy_lines.append(f"\n  - name: {name}\n    dockerfile: {df}\n    context: {ctx}")
    return "".join(matrix_lines), "".join(policy_lines)


# Build optional locked pip-audit job wired to the central policy gate
def _build_pip_audit_job(manifests: List[str]) -> str:
    """Return an optional locked pip-audit GitHub Actions job when Python requirements exist."""
    req_files = [
        validate_safe_token(m, "requirements path")
        for m in manifests
        if Path(m).name.lower().startswith("requirements") and m.endswith(".txt")
    ]
    if not req_files:
        return ""
    first_req = req_files[0]
    return (
        "\n  pip-audit:\n"
        "    name: Python pip-audit\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - name: Checkout repository\n"
        "        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n"
        "        with:\n"
        "          persist-credentials: false\n\n"
        "      - name: Set up Python\n"
        "        uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0\n"
        "        with:\n"
        "          python-version: '3.12'\n\n"
        "      - name: Install locked security tools and run pip-audit\n"
        "        run: |\n"
        "          if [ ! -f security/requirements-security.txt ]; then\n"
        "            echo \"ERROR: security/requirements-security.txt missing. Compile security/requirements-security.in with pip-compile.\" >&2\n"
        "            exit 1\n"
        "          fi\n"
        "          python -m pip install --no-cache-dir -r security/requirements-security.txt\n"
        "          echo \"tool=pip-audit version=$(pip-audit --version) date=$(date -u +%Y-%m-%d)\"\n"
        "          set +e\n"
        f"          pip-audit -r {first_req} -f json -o pip-audit.json\n"
        "          PA_EXIT=$?\n"
        "          set -e\n"
        "          python3 security/evaluate_security_gate.py --policy security/policy.yaml --exceptions security/exceptions.yaml --report pip-audit.json --tool pip-audit --target python-deps --scanner-exit-code \"$PA_EXIT\"\n"
    )


# Map detected inventory languages to GitHub CodeQL matrix identifiers
def _detect_codeql_languages(languages: List[str]) -> List[str]:
    """Return sorted CodeQL-supported language identifiers for the repository."""
    return sorted({CODEQL_LANG_MAP[lang] for lang in languages if lang in CODEQL_LANG_MAP})


# Incrementally merge missing local security hooks into an existing .pre-commit-config.yaml
def _reconcile_pre_commit(existing_text: str, template_text: str) -> Tuple[str, bool]:
    """Append missing security hooks to existing .pre-commit-config.yaml without losing existing hooks."""
    hook_ids = ("trivy-fs-fast", "gitleaks-protect", "semgrep-regression-rules")
    if all(f"id: {hid}" in existing_text for hid in hook_ids):
        return existing_text, False
    local_idx = template_text.find("  - repo: local")
    if local_idx == -1:
        return existing_text, False
    suffix = "\n" + template_text[local_idx:]
    merged = existing_text.rstrip() + "\n" + suffix.lstrip("\n")
    return merged, True


# Derive validated template rendering variables from a repository inventory report
def build_template_context(
    inventory: Dict[str, Any],
    default_branch: str = "main",
    mode: str = "report-only",
    schedule_cron: str = "0 6 * * 1",
) -> Dict[str, Any]:
    """Derive validated template context variables from an inventory_repository() report."""
    validate_safe_token(default_branch, "default branch")
    surfaces = inventory["surfaces"]
    dockerfiles = surfaces.get("dockerfiles", [])
    manifests = surfaces.get("dependency_manifests", [])
    iac_dirs = sorted({validate_safe_token(Path(p).parent.as_posix(), "iac dir") for paths in surfaces.get("iac", {}).values() for p in paths})
    app_dirs = sorted({validate_safe_token(Path(p).parent.as_posix(), "app dir") for p in manifests}) or ["."]
    matrix_yaml, images_yaml = _build_container_blocks(dockerfiles)
    codeql_langs = _detect_codeql_languages(surfaces.get("languages", []))
    return {
        "repo_name": inventory["repository"],
        "default_branch": default_branch,
        "enforcement_mode": mode,
        "trivy_exit_code": "1" if mode == "enforce" else "0",
        "schedule_cron": schedule_cron,
        "rule_id": "repo-no-fail-open-authz-exception",
        "rule_language": "python",
        "languages_yaml": _yaml_list_block(surfaces.get("languages", []), indent=2),
        "codeql_languages_yaml": _yaml_list_block(codeql_langs, indent=10).lstrip("\n"),
        "app_paths_yaml": _yaml_list_block(app_dirs, indent=4),
        "iac_paths_yaml": _yaml_list_block(iac_dirs, indent=4),
        "images_yaml": images_yaml,
        "container_matrix_yaml": matrix_yaml.rstrip("\n"),
        "python_pip_audit_job": _build_pip_audit_job(manifests),
    }


# Detect whether CodeQL is already active via a workflow file or Default CodeQL Setup marker
def _has_existing_codeql(repo_root: Path, existing_wfs: List[str], skip_codeql: bool) -> bool:
    """Return True if CodeQL is explicitly skipped, has a workflow, or notes Default CodeQL Setup."""
    if skip_codeql or any("codeql" in w.lower() for w in existing_wfs):
        return True
    for rel in existing_wfs:
        wf_path = repo_root / rel
        if wf_path.is_file() and "default codeql setup" in wf_path.read_text(encoding="utf-8", errors="ignore").lower():
            return True
    return False


# Filter DEPLOYMENT_SPECS to non-redundant templates applicable to the repository
def plan_deployments(
    inventory: Dict[str, Any],
    selected_groups: Set[str],
    repo_root: Optional[Path] = None,
    skip_codeql: bool = False,
) -> List[Tuple[str, str, str]]:
    """Return list of (group, template_rel, destination_rel) avoiding redundant existing controls."""
    surfaces = inventory["surfaces"]
    existing_wfs = inventory["existing_controls"].get("security_workflows", [])
    has_codeql = _has_existing_codeql(repo_root, existing_wfs, skip_codeql) if repo_root else (
        skip_codeql or any("codeql" in w.lower() for w in existing_wfs)
    )
    codeql_langs = _detect_codeql_languages(surfaces.get("languages", []))
    plan: List[Tuple[str, str, str]] = []
    for group, tmpl_rel, dest_rel, condition in DEPLOYMENT_SPECS:
        if "all" not in selected_groups and group not in selected_groups:
            continue
        if condition == "dockerfiles_present" and not surfaces.get("dockerfiles"):
            continue
        if condition == "codeql_needed" and (not codeql_langs or has_codeql):
            continue
        plan.append((group, tmpl_rel, dest_rel))
    return plan


# Deploy the central gate engine scripts into security/ so CI workflows execute them directly
def _deploy_gate_scripts(resolved: Path, dry_run: bool, overwrite: bool) -> List[Dict[str, str]]:
    """Copy evaluate_security_gate.py and yaml_lite.py into target repo security/ directory."""
    actions: List[Dict[str, str]] = []
    for src_name, dest_rel in GATE_SCRIPT_COPIES:
        dest_path = safe_destination(resolved, dest_rel)
        if dest_path.exists() and not overwrite:
            actions.append({"group": "policy", "destination": dest_rel, "status": "skipped_existing"})
            continue
        if not dry_run:
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            dest_path.write_text((SCRIPT_DIR / src_name).read_text(encoding="utf-8"), encoding="utf-8")
        actions.append({"group": "policy", "destination": dest_rel, "status": "would_write" if dry_run else "written"})
    return actions


# Apply one planned template file with safe destination checks and pre-commit reconciliation
def _apply_template_action(
    resolved: Path,
    group: str,
    tmpl_rel: str,
    dest_rel: str,
    context: Dict[str, Any],
    dry_run: bool,
    overwrite: bool,
) -> Dict[str, str]:
    """Render and write or reconcile a single template destination."""
    rendered = render_template_text((TEMPLATES_ROOT / tmpl_rel).read_text(encoding="utf-8"), context)
    dest_path = safe_destination(resolved, dest_rel)
    if dest_path.exists() and not overwrite:
        if dest_rel == ".pre-commit-config.yaml":
            merged, changed = _reconcile_pre_commit(dest_path.read_text(encoding="utf-8"), rendered)
            if changed:
                if not dry_run:
                    dest_path.write_text(merged, encoding="utf-8")
                return {"group": group, "destination": dest_rel, "status": "would_reconcile" if dry_run else "reconciled"}
        return {"group": group, "destination": dest_rel, "status": "skipped_existing"}
    if not dry_run:
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        dest_path.write_text(rendered, encoding="utf-8")
    return {"group": group, "destination": dest_rel, "status": "would_write" if dry_run else "written"}


# Render, reconcile, and safely write security pipeline templates into repo_root
def generate_pipeline(
    repo_root: Path,
    default_branch: str = "main",
    mode: str = "report-only",
    selected_groups: Optional[Set[str]] = None,
    dry_run: bool = False,
    overwrite: bool = False,
    run_dir: Optional[Path] = None,
    skip_codeql: bool = False,
) -> Dict[str, Any]:
    """Render security pipeline templates into repo_root with symlink guards, reconciliation, and optional plan precondition."""
    if not dry_run:
        if run_dir is None:
            raise PermissionError("Actual configuration writes require an approved --run-dir; use --dry-run to preview without approval.")
        ok, reason = check_plan_precondition(
            run_dir, target_repo=repo_root, mode=mode, default_branch=default_branch,
        )
        if not ok:
            raise PermissionError(f"Native precondition blocked write: {reason}")
    if run_dir is not None and (run_dir / "intake.json").is_file():
        intake_data = json.loads((run_dir / "intake.json").read_text(encoding="utf-8"))
        if (intake_data.get("github_licensing") or {}).get("default_codeql_setup", False):
            skip_codeql = True
    resolved = repo_root.resolve()
    groups = selected_groups or {"all"}
    inventory = inventory_repository(resolved)
    context = build_template_context(inventory, default_branch=default_branch, mode=mode)
    actions = _deploy_gate_scripts(resolved, dry_run, overwrite) if ("all" in groups or "policy" in groups) else []
    for group, tmpl_rel, dest_rel in plan_deployments(inventory, groups, repo_root=resolved, skip_codeql=skip_codeql):
        actions.append(_apply_template_action(resolved, group, tmpl_rel, dest_rel, context, dry_run, overwrite))
    return {
        "repository": resolved.name, "mode": mode, "dry_run": dry_run,
        "renderer": "jinja2" if jinja2 is not None else "stdlib", "actions": actions,
    }


# Parse CLI flags and invoke security pipeline template generation
def main(argv: Optional[List[str]] = None) -> int:
    """CLI entry point for rendering security pipeline templates into a target repository."""
    parser = argparse.ArgumentParser(description="Generate security pipeline files from .jinja templates.")
    parser.add_argument("target_repo", help="Path to the target repository root.")
    parser.add_argument("--branch", default="main", help="Default branch name (default: main).")
    parser.add_argument("--mode", choices=("report-only", "enforce"), default="report-only", help="Initial gate mode.")
    parser.add_argument("--only", default="all", help="Comma-separated groups: all,policy,rules,pre-commit,workflows.")
    parser.add_argument("--dry-run", action="store_true", help="Preview files without writing to disk.")
    parser.add_argument("--overwrite", action="store_true", help="Overwrite existing files (default reconciles/skips).")
    parser.add_argument("--run-dir", help="Optional run directory; enforces S2_PLAN_APPROVAL & local-write precondition.")
    parser.add_argument("--skip-codeql", action="store_true", help="Skip generating security-codeql.yml (e.g., GitHub Default CodeQL Setup).")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    args = parser.parse_args(argv)

    groups = {g.strip() for g in args.only.split(",") if g.strip()}
    try:
        result = generate_pipeline(
            Path(args.target_repo), default_branch=args.branch, mode=args.mode,
            selected_groups=groups, dry_run=args.dry_run, overwrite=args.overwrite,
            run_dir=Path(args.run_dir) if args.run_dir else None,
            skip_codeql=args.skip_codeql,
        )
    except (FileNotFoundError, KeyError, ValueError, PermissionError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(result, indent=2))
    else:
        print(f"Security pipeline generation for {result['repository']} (mode={result['mode']}, dry_run={result['dry_run']}, renderer={result['renderer']}):")
        for item in result["actions"]:
            print(f"  [{item['status']}] {item['destination']} ({item['group']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
