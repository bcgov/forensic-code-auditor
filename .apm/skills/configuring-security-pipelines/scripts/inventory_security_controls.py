#!/usr/bin/env python3
"""
inventory_security_controls.py — Adaptive repository capability & security inventory.
=====================================================================================

Purpose:
    Deterministically inventories a target repository's languages, dependency
    manifests, IaC, Dockerfiles, cloud/platform markers (Azure, OpenShift),
    agent-skill/plugin assets (.apm/, SKILL.md, hooks, schemas), and existing
    security controls. Classifies repository profiles, recommends adaptive
    scanners, and explicitly records NOT_APPLICABLE controls so non-container
    repos are never penalized for missing container/deployment pipelines.

Key Input Dependencies:
    - Read-only filesystem access to the target repository root directory.

Usage:
    python3 scripts/inventory_security_controls.py /path/to/repo [--json] [--output report.json]

Key Functions:
    - should_skip_dir(name): exclude VCS, build, vendor, and temp directories.
    - _classify_iac(rel_posix, name_lower, suffix_lower, iac_files): bucket IaC files.
    - _classify_agent_assets(rel_posix, name_lower, agent_assets): detect skills, agents, hooks, schemas.
    - _classify_file(...): classify one file into language, manifest, container, IaC, or agent buckets.
    - detect_surfaces(repo_root): walk repository to detect technical surfaces.
    - detect_profiles(surfaces): classify repository archetypes (agent-skills-plugin, library, azure, openshift, etc.).
    - _collect_workflows(repo_root): split GitHub workflows into security vs other.
    - detect_existing_controls(repo_root): locate hooks, dependabot, policies, and rules.
    - recommend_scanners(surfaces, profiles): map detected profiles/surfaces to adaptive scanners.
    - identify_not_applicable(surfaces, profiles): list controls explicitly NOT_APPLICABLE.
    - identify_gaps(surfaces, controls, profiles): list missing applicable preventive controls.
    - inventory_repository(repo_root): assemble the full adaptive inventory dictionary.
    - format_markdown(report): render a concise Markdown inventory summary.
    - main(argv): CLI entry point supporting --json and --output flags.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

SKIP_DIRS: Set[str] = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__",
    ".pytest_cache", ".mypy_cache", "dist", "build", "target", "bin", "obj",
    "vendor", "temp", "repos", ".worktrees", "apm_modules", ".claude", ".agent", ".agents",
}

FIXTURE_PATH_MARKERS: Tuple[str, ...] = ("references/rules/", "/fixtures/", "evals/fixtures/")

LANGUAGE_EXTENSIONS: Dict[str, str] = {
    ".py": "python", ".js": "javascript-typescript", ".jsx": "javascript-typescript",
    ".ts": "javascript-typescript", ".tsx": "javascript-typescript",
    ".java": "java", ".kt": "java", ".cs": "dotnet", ".go": "go",
    ".php": "php", ".rb": "ruby", ".rs": "rust",
    ".sql": "sql-plsql", ".pks": "sql-plsql", ".pkb": "sql-plsql", ".pls": "sql-plsql",
}

MANIFEST_NAMES: Set[str] = {
    "pyproject.toml", "setup.py", "pipfile", "package.json", "pnpm-lock.yaml",
    "yarn.lock", "package-lock.json", "pom.xml", "build.gradle",
    "build.gradle.kts", "go.mod", "composer.json", "cargo.toml", "gemfile",
}

COMPOSE_NAMES: Set[str] = {
    "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml",
}

SECURITY_WORKFLOW_HINTS: Tuple[str, ...] = (
    "security", "codeql", "semgrep", "trivy", "dependabot", "sast", "scan", "gitleaks", "sbom",
)


# Load top-level gitignored directory names from repo_root/.gitignore
def _load_gitignored_dirs(repo_root: Path) -> Set[str]:
    """Return simple top-level directory names ignored in .gitignore."""
    gi = repo_root / ".gitignore"
    if not gi.is_file():
        return set()
    ignored: Set[str] = set()
    for line in gi.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith("!") or "*" in s:
            continue
        cleaned = s.strip("/")
        if cleaned and "/" not in cleaned:
            ignored.add(cleaned)
    return ignored


# Exclude build artifacts, VCS internals, gitignored dirs, and local vendor/temp directories
def should_skip_dir(name: str, extra_skip: Optional[Set[str]] = None) -> bool:
    """Return True if a directory name should be skipped during traversal."""
    return name in SKIP_DIRS or (extra_skip is not None and name in extra_skip)


# Classify a file into Terraform, Bicep, Helm, OpenShift, or Compose IaC buckets
def _classify_iac(
    rel_posix: str,
    name_lower: str,
    suffix_lower: str,
    iac_files: Dict[str, List[str]],
) -> None:
    """Append rel_posix to the matching IaC or cloud/platform bucket if applicable."""
    rel_lower = rel_posix.lower()
    if suffix_lower == ".tf":
        iac_files["terraform"].append(rel_posix)
    elif suffix_lower == ".bicep":
        iac_files["bicep"].append(rel_posix)
    elif name_lower == "chart.yaml":
        iac_files["helm"].append(rel_posix)
    elif name_lower in COMPOSE_NAMES:
        iac_files["compose"].append(rel_posix)
    if "openshift" in rel_lower or "k8s" in rel_lower or "route.yaml" in name_lower or "networkpolicy" in name_lower:
        iac_files["openshift"].append(rel_posix)
    if "azure" in rel_lower or suffix_lower == ".bicep":
        iac_files["azure"].append(rel_posix)


# Classify agent skills, sub-agents, hooks, APM manifests, and JSON schemas
def _classify_agent_assets(
    rel_posix: str,
    name_lower: str,
    agent_assets: Dict[str, List[str]],
) -> None:
    """Detect agent skill definitions, sub-agents, hooks, APM manifests, and schemas."""
    if name_lower == "skill.md":
        agent_assets["skills"].append(rel_posix)
    elif rel_posix.startswith(".apm/agents/") and name_lower.endswith(".md"):
        agent_assets["agents"].append(rel_posix)
    elif name_lower == "apm.yml":
        agent_assets["apm_manifests"].append(rel_posix)
    elif ".apm/hooks/" in rel_posix or name_lower == "hooks.json":
        agent_assets["hooks"].append(rel_posix)
    elif name_lower.endswith(".schema.json"):
        agent_assets["schemas"].append(rel_posix)


# Classify a single repository file into language, manifest, container, IaC, or agent buckets
def _classify_file(
    rel_posix: str,
    name_lower: str,
    suffix_lower: str,
    languages: Set[str],
    manifests: List[str],
    dockerfiles: List[str],
    iac_files: Dict[str, List[str]],
    agent_assets: Dict[str, List[str]],
) -> None:
    """Inspect a file's name and extension to update surface collections."""
    lang = LANGUAGE_EXTENSIONS.get(suffix_lower)
    is_fixture = any(m in rel_posix.lower() for m in FIXTURE_PATH_MARKERS)
    if lang and not is_fixture:
        languages.add(lang)
    is_req = name_lower.startswith("requirements") and suffix_lower in (".txt", ".in")
    if name_lower in MANIFEST_NAMES or is_req or suffix_lower in (".csproj", ".sln"):
        manifests.append(rel_posix)
    if name_lower.startswith(("dockerfile", "containerfile")):
        dockerfiles.append(rel_posix)
    _classify_iac(rel_posix, name_lower, suffix_lower, iac_files)
    _classify_agent_assets(rel_posix, name_lower, agent_assets)


# Walk repository tree to detect languages, manifests, containers, IaC, and agent assets
def detect_surfaces(repo_root: Path) -> Dict[str, Any]:
    """Scan repository files to detect languages, manifests, IaC, containers, and agent assets."""
    languages: Set[str] = set()
    manifests: List[str] = []
    dockerfiles: List[str] = []
    iac_files: Dict[str, List[str]] = {
        "terraform": [], "bicep": [], "helm": [], "compose": [], "openshift": [], "azure": [],
    }
    agent_assets: Dict[str, List[str]] = {
        "skills": [], "agents": [], "apm_manifests": [], "hooks": [], "schemas": [],
    }

    extra_skip = _load_gitignored_dirs(repo_root)
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(d for d in dirnames if not should_skip_dir(d, extra_skip))
        base = Path(dirpath)
        for filename in sorted(filenames):
            full_path = base / filename
            rel_posix = full_path.relative_to(repo_root).as_posix()
            _classify_file(
                rel_posix, filename.lower(), full_path.suffix.lower(),
                languages, manifests, dockerfiles, iac_files, agent_assets,
            )

    return {
        "languages": sorted(languages),
        "dependency_manifests": sorted(manifests),
        "dockerfiles": sorted(dockerfiles),
        "iac": {k: sorted(v) for k, v in iac_files.items() if v},
        "agent_assets": {k: sorted(v) for k, v in agent_assets.items() if v},
    }


# Classify repository archetypes from detected technical surfaces
def detect_profiles(surfaces: Dict[str, Any]) -> List[str]:
    """Return sorted repository profile tags based on detected capabilities."""
    profiles: Set[str] = set()
    agent = surfaces.get("agent_assets") or {}
    iac = surfaces.get("iac") or {}
    dockerfiles = surfaces.get("dockerfiles") or []
    manifests = surfaces.get("dependency_manifests") or []

    if agent.get("skills") or agent.get("apm_manifests"):
        profiles.add("agent-skills-plugin")
    if dockerfiles:
        profiles.add("containerized")
    if iac.get("terraform") or iac.get("bicep") or iac.get("helm"):
        profiles.add("iac")
    if iac.get("azure") or iac.get("bicep"):
        profiles.add("azure-workload")
    if iac.get("openshift") or iac.get("helm"):
        profiles.add("openshift-workload")
    if not profiles and manifests:
        profiles.add("library")
    if len(dockerfiles) > 1 or len(manifests) > 3:
        if "agent-skills-plugin" not in profiles:
            profiles.add("monorepo")
    return sorted(profiles) or ["general-repository"]


# Partition .github/workflows YAML files into security and non-security workflows
def _collect_workflows(repo_root: Path) -> Tuple[List[str], List[str]]:
    """Return (security_workflows, other_workflows) relative paths under .github/workflows."""
    wf_dir = repo_root / ".github" / "workflows"
    if not wf_dir.is_dir():
        return [], []
    sec_wfs: List[str] = []
    other_wfs: List[str] = []
    for path in sorted(wf_dir.iterdir()):
        if not path.is_file() or path.suffix.lower() not in (".yml", ".yaml"):
            continue
        rel = path.relative_to(repo_root).as_posix()
        target_list = sec_wfs if any(h in path.name.lower() for h in SECURITY_WORKFLOW_HINTS) else other_wfs
        target_list.append(rel)
    return sec_wfs, other_wfs


# Discover existing security workflows, hooks, policies, baselines, and custom rules
def detect_existing_controls(repo_root: Path) -> Dict[str, Any]:
    """Locate existing CI workflows, pre-commit hooks, policies, and scanner configs."""
    sec_wfs, other_wfs = _collect_workflows(repo_root)
    config_candidates = [
        ".pre-commit-config.yaml", ".github/dependabot.yml", ".github/dependabot.yaml",
        "security/policy.yaml", "security/exceptions.yaml", ".trivyignore",
        ".semgrepignore", ".gitleaks.toml", ".tflint.hcl", "sonar-project.properties",
    ]
    present_configs = [p for p in config_candidates if (repo_root / p).is_file()]
    baselines_dir = repo_root / "security" / "baselines"
    baselines = sorted(p.relative_to(repo_root).as_posix() for p in baselines_dir.glob("*.json")) if baselines_dir.is_dir() else []
    rules_dir = repo_root / "security" / "rules"
    custom_rules = (
        sorted(p.relative_to(repo_root).as_posix() for p in rules_dir.rglob("*") if p.is_file() and p.suffix.lower() in (".yml", ".yaml", ".ql"))
        if rules_dir.is_dir() else []
    )
    return {
        "pre_commit_config": ".pre-commit-config.yaml" if (repo_root / ".pre-commit-config.yaml").is_file() else None,
        "dependabot_config": next((p for p in (".github/dependabot.yml", ".github/dependabot.yaml") if (repo_root / p).is_file()), None),
        "security_workflows": sec_wfs,
        "other_workflows": other_wfs,
        "policy_file": "security/policy.yaml" if (repo_root / "security" / "policy.yaml").is_file() else None,
        "exceptions_file": "security/exceptions.yaml" if (repo_root / "security" / "exceptions.yaml").is_file() else None,
        "baselines": baselines,
        "custom_rules": custom_rules,
        "scanner_configs": present_configs,
    }


# Recommend an adaptive scanner stack based on detected surfaces and profiles
def recommend_scanners(surfaces: Dict[str, Any], profiles: List[str]) -> List[Dict[str, str]]:
    """Map detected repository surfaces and profiles to adaptive security controls."""
    recs: List[Dict[str, str]] = [
        {"category": "secrets", "scanner": "Gitleaks (redacted) + Trivy secret check", "reason": "All repositories require secret scanning."},
        {"category": "cicd", "scanner": "actionlint + zizmor + validate_security_pipeline.py", "reason": "Harden GitHub Actions syntax and supply chain."},
    ]
    langs = set(surfaces.get("languages", []))
    manifests = surfaces.get("dependency_manifests", [])
    if langs:
        recs.append({"category": "sast", "scanner": "Semgrep + CodeQL (where supported)", "reason": f"Detected languages: {', '.join(sorted(langs))}."})
    if manifests:
        recs.append({"category": "sca", "scanner": "Trivy fs (vuln) + GitHub Dependency Review", "reason": f"Found {len(manifests)} dependency manifest(s)."})
    if "python" in langs and any("requirements" in m.lower() for m in manifests):
        recs.append({"category": "python-sca", "scanner": "pip-audit (locked requirements)", "reason": "Python requirements files detected."})
    if "agent-skills-plugin" in profiles:
        recs.append({"category": "agent-integrity", "scanner": "Skill/sub-agent audits, schema validation, hook inspection & DAG drift checks", "reason": "Agent skills/plugin repository detected."})
    if surfaces.get("iac"):
        recs.append({"category": "iac", "scanner": "Trivy fs (misconfig)" + (" + tflint" if "terraform" in surfaces["iac"] else ""), "reason": f"Detected IaC/platform markers: {', '.join(sorted(surfaces['iac'].keys()))}."})
    if surfaces.get("dockerfiles"):
        recs.append({"category": "container", "scanner": "Trivy image (vuln) + CycloneDX SBOM", "reason": f"Found {len(surfaces['dockerfiles'])} Dockerfile/Containerfile(s)."})
    return recs


# Explicitly record controls that are NOT_APPLICABLE for this repository profile
def identify_not_applicable(surfaces: Dict[str, Any], profiles: List[str]) -> List[Dict[str, str]]:
    """Return list of controls explicitly NOT_APPLICABLE so they are never flagged as failures."""
    na: List[Dict[str, str]] = []
    if not surfaces.get("dockerfiles"):
        na.append({"control": "container-image-scan", "reason": "No Dockerfiles or Containerfiles detected."})
    if "azure-workload" not in profiles and "openshift-workload" not in profiles:
        na.append({"control": "cloud-deployment-approval-gates", "reason": "No Azure or OpenShift deployment manifests detected."})
    if not surfaces.get("iac"):
        na.append({"control": "iac-misconfiguration-scan", "reason": "No Terraform, Bicep, Helm, or Compose files detected."})
    return na


# Identify missing applicable preventive security controls for incremental rollout
def identify_gaps(surfaces: Dict[str, Any], controls: Dict[str, Any], profiles: List[str]) -> List[str]:
    """Identify missing applicable security pipeline controls (excluding NOT_APPLICABLE controls)."""
    has_workflows = bool(controls.get("security_workflows") or controls.get("other_workflows"))
    has_container_wf = any("container" in w.lower() for w in controls.get("security_workflows", []))
    checks: List[Tuple[bool, str]] = [
        (not controls.get("pre_commit_config"), "Missing .pre-commit-config.yaml for shift-left checks."),
        (not controls.get("dependabot_config") and has_workflows, "Missing .github/dependabot.yml for pinned GitHub Actions updates."),
        (not controls.get("security_workflows"), "No dedicated security GitHub Actions workflows found under .github/workflows/."),
        (bool(surfaces.get("dockerfiles")) and not has_container_wf, "Dockerfiles detected but no dedicated container image security workflow found."),
        (not controls.get("policy_file"), "Missing security/policy.yaml for declarative severity thresholds and rollout mode."),
        (not controls.get("exceptions_file"), "Missing security/exceptions.yaml for time-limited, approver-attributed suppressions."),
    ]
    return [msg for condition, msg in checks if condition]


# Run complete adaptive read-only security control inventory for repo_root
def inventory_repository(repo_root: Path) -> Dict[str, Any]:
    """Run a complete read-only adaptive security control inventory on repo_root."""
    resolved = repo_root.resolve()
    if not resolved.is_dir():
        raise FileNotFoundError(f"Target repository path is not a directory: {resolved}")
    surfaces = detect_surfaces(resolved)
    profiles = detect_profiles(surfaces)
    controls = detect_existing_controls(resolved)
    return {
        "repository": resolved.name,
        "profiles": profiles,
        "surfaces": surfaces,
        "existing_controls": controls,
        "recommended_scanners": recommend_scanners(surfaces, profiles),
        "not_applicable_controls": identify_not_applicable(surfaces, profiles),
        "gaps": identify_gaps(surfaces, controls, profiles),
    }


# Render inventory report dictionary as concise Markdown
def format_markdown(report: Dict[str, Any]) -> str:
    """Format the adaptive inventory dictionary as concise Markdown."""
    surfaces = report["surfaces"]
    controls = report["existing_controls"]
    rec_lines = [f"- **{r['category']}**: {r['scanner']} — {r['reason']}" for r in report["recommended_scanners"]]
    na_lines = [f"- `{n['control']}` (`NOT_APPLICABLE`): {n['reason']}" for n in report["not_applicable_controls"]] or ["- None."]
    gap_lines = [f"- {g}" for g in report["gaps"]] or ["- None detected."]
    lines = [
        f"# Security Control Inventory: `{report['repository']}`", "",
        f"- **Detected profiles:** {', '.join(report['profiles'])}", "",
        "## Detected Surfaces",
        f"- **Languages:** {', '.join(surfaces['languages']) or 'none'}",
        f"- **Dependency manifests:** {len(surfaces['dependency_manifests'])}",
        f"- **Dockerfiles:** {len(surfaces['dockerfiles'])}",
        f"- **IaC / Platform:** {', '.join(sorted(surfaces['iac'].keys())) or 'none'}",
        f"- **Agent skills / agents / schemas:** {len(surfaces['agent_assets'].get('skills', []))} / {len(surfaces['agent_assets'].get('agents', []))} / {len(surfaces['agent_assets'].get('schemas', []))}", "",
        "## Existing Controls",
        f"- **Pre-commit:** `{controls['pre_commit_config'] or 'missing'}`",
        f"- **Dependabot:** `{controls['dependabot_config'] or 'missing'}`",
        f"- **Security workflows:** {len(controls['security_workflows'])} (other workflows: {len(controls['other_workflows'])})",
        f"- **Policy / Exceptions:** `{controls['policy_file'] or 'missing'}` / `{controls['exceptions_file'] or 'missing'}`", "",
        "## Recommended Scanners", *rec_lines, "",
        "## Not-Applicable Controls", *na_lines, "",
        "## Identified Gaps", *gap_lines,
    ]
    return "\n".join(lines) + "\n"


# Parse CLI flags and write inventory report to stdout or --output file
def main(argv: Optional[List[str]] = None) -> int:
    """CLI entry point for repository security control inventory."""
    parser = argparse.ArgumentParser(description="Inventory repository profiles, security surfaces, and existing controls.")
    parser.add_argument("target_repo", help="Path to the target repository root.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    parser.add_argument("--output", help="Optional output file path.")
    args = parser.parse_args(argv)

    try:
        report = inventory_repository(Path(args.target_repo))
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    rendered = json.dumps(report, indent=2) + "\n" if args.as_json else format_markdown(report)
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
