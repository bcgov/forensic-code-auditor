#!/usr/bin/env python3
"""Collect bounded, read-only GitHub configuration evidence using an installed gh CLI.

Key Input Dependencies:
    - Authenticated `gh` CLI on PATH (github.com host)
    - Target repository slug (--repo OWNER/REPO)
    - Non-existent output directory (--output) for raw page artifacts and manifest.json

Usage:
    python3 scripts/collect_github_security.py --repo OWNER/REPO --output WORKSPACE/github-evidence

Index:
    now, plan, request, split_http_response, parse_response, parse_header_metadata,
    validate_payload, build_control_coverage, _collect_endpoint, _discover_rulesets,
    collect, main
"""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from typing import Any
from urllib.parse import quote

API_VERSION = "2022-11-28"
SAFE_GH_ENV = (
    "PATH", "HOME", "USERPROFILE", "GH_TOKEN", "GITHUB_TOKEN", "GH_CONFIG_DIR",
    "GH_HOST", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "SSL_CERT_FILE",
    "SSL_CERT_DIR", "SYSTEMROOT", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL",
)
UNTRUSTED_SERVER_FIELDS = [
    "description", "display_title", "head_branch", "name",
    "jobs[].name", "steps[].name", "environments[].name",
]
KEYED_COLLECTIONS = (
    ("/environments/", "/secrets", "secrets"),
    ("/environments/", "/deployment-branch-policies", "branch_policies"),
    ("/actions/runs/", "/jobs?filter=all", "jobs"),
    ("/actions/runs/", "/artifacts", "artifacts"),
    ("", "/environments", "environments"),
    ("", "/actions/runners", "runners"),
    ("", "/actions/secrets", "secrets"),
    ("", "/actions/caches", "actions_caches"),
)


# Return current UTC timestamp in ISO-8601 format.
def now() -> str:
    """Return the current UTC timestamp formatted as ISO-8601.

    Returns:
        str: ISO-8601 UTC timestamp string.
    """
    return datetime.now(timezone.utc).isoformat()


# Build the fixed list of read-only GitHub REST API GET endpoints for the scope.
def plan(
    repo: str,
    branches: tuple[str, ...] | list[str] = (),
    environments: tuple[str, ...] | list[str] = (),
    runs: tuple[int | str, ...] | list[int | str] = (),
) -> list[tuple[str, bool]]:
    """Return fixed GET endpoints; inputs cannot select another API host or operation.

    Args:
        repo (str): GitHub repository slug in OWNER/REPO format.
        branches (tuple[str, ...] | list[str]): Optional branch names (max 20).
        environments (tuple[str, ...] | list[str]): Optional environment names (max 20).
        runs (tuple[int | str, ...] | list[int | str]): Optional workflow run IDs (max 10).

    Returns:
        list[tuple[str, bool]]: List of (endpoint_path, is_paginated) tuples.

    Raises:
        ValueError: On invalid repo slug, branch/environment/run format, or scope overflow.
    """
    if not re.fullmatch(r"[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+", repo) or repo.split("/")[1] in (".", ".."):
        raise ValueError("use explicit OWNER/REPO, not a URL or local repository")
    if len(branches) > 20 or len(environments) > 20 or len(runs) > 10:
        raise ValueError("scope exceeds 20 branches/environments or 10 runs")
    base = f"repos/{repo}"
    paths: list[tuple[str, bool]] = [
        ("user", False),
        (base, False),
        (f"{base}/actions/permissions", False),
        (f"{base}/actions/permissions/workflow", False),
        (f"{base}/actions/permissions/selected-actions", False),
        (f"{base}/actions/oidc/customization/sub", False),
        (f"{base}/rulesets?includes_parents=true", True),
        (f"{base}/environments", True),
        (f"{base}/actions/runners", True),
        (f"{base}/actions/secrets", True),
        (f"{base}/actions/caches", True),
    ]
    for branch in branches:
        if not branch or len(branch) > 255 or any(ord(c) < 32 for c in branch):
            raise ValueError("invalid branch name")
        name = quote(branch, safe="")
        paths.extend([(f"{base}/branches/{name}/protection", False), (f"{base}/rules/branches/{name}", True)])
    for environment in environments:
        if not environment or len(environment) > 255 or any(ord(c) < 32 for c in environment):
            raise ValueError("invalid environment name")
        name = quote(environment, safe="")
        paths.extend([
            (f"{base}/environments/{name}", False),
            (f"{base}/environments/{name}/secrets", True),
            (f"{base}/environments/{name}/deployment-branch-policies", True),
        ])
    for run in runs:
        if not re.fullmatch(r"[1-9][0-9]*", str(run)):
            raise ValueError("run IDs must be positive integers")
        paths.extend([
            (f"{base}/actions/runs/{run}", False),
            (f"{base}/actions/runs/{run}/jobs?filter=all", True),
            (f"{base}/actions/runs/{run}/artifacts", True),
        ])
    return paths


# Execute a single read-only gh api GET request with scrubbed environment.
def request(endpoint: str, timeout: int) -> subprocess.CompletedProcess[str]:
    """GET metadata only; suppress CLI debug settings and scrub non-collector credentials.

    Args:
        endpoint (str): GitHub REST API relative endpoint.
        timeout (int): Subprocess timeout in seconds.

    Returns:
        subprocess.CompletedProcess[str]: Completed gh process result.
    """
    env = {k: os.environ[k] for k in SAFE_GH_ENV if k in os.environ}
    env["GH_PROMPT_DISABLED"] = "1"
    return subprocess.run(
        [
            "gh", "api", "--hostname", "github.com", "--method", "GET",
            "--include", "-H", "Accept: application/vnd.github+json",
            "-H", f"X-GitHub-Api-Version: {API_VERSION}", endpoint,
        ],
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
        shell=False,
    )


# Split raw HTTP response output into final headers, separator, and body.
def split_http_response(stdout: str) -> tuple[str, str, str]:
    """Separate final HTTP response headers from body across redirect/proxy blocks.

    Args:
        stdout (str): Raw stdout from `gh api --include`.

    Returns:
        tuple[str, str, str]: (headers, separator, body) strings.
    """
    normalized = stdout.replace("\r\n", "\n")
    headers, separator, body = normalized.partition("\n\n")
    while separator and body.lstrip().startswith("HTTP/"):
        next_headers, next_sep, next_body = body.lstrip().partition("\n\n")
        if not next_sep:
            break
        headers, separator, body = next_headers, next_sep, next_body
    return headers, separator, body


# Parse HTTP status code, JSON payload, and pagination Link header.
def parse_response(stdout: str) -> tuple[int, Any, bool]:
    """Parse gh --include response without assuming failure means absent controls.

    Args:
        stdout (str): Raw stdout from `gh api --include`.

    Returns:
        tuple[int, Any, bool]: HTTP status code, parsed JSON data, and has_next_page flag.

    Raises:
        ValueError: If HTTP response headers are missing or body is invalid JSON.
    """
    headers, separator, body = split_http_response(stdout)
    match = re.match(r"HTTP/\S+\s+(\d{3})", headers)
    if not separator or not match:
        raise ValueError("missing HTTP response headers")
    data = json.loads(body)
    link = next((line.split(":", 1)[1] for line in headers.splitlines() if line.lower().startswith("link:")), "")
    return int(match.group(1)), data, bool(re.search(r'rel="next"', link))


# Extract OAuth scope and request-ID headers from gh --include output.
def parse_header_metadata(stdout: str) -> dict[str, Any]:
    """Extract OAuth scopes and GitHub request ID from HTTP response headers.

    Args:
        stdout (str): Raw stdout from `gh api --include`.

    Returns:
        dict[str, Any]: Extracted header metadata dictionary.
    """
    headers, separator, _ = split_http_response(stdout)
    if not separator:
        return {}
    meta: dict[str, Any] = {}
    for line in headers.splitlines()[1:]:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        lowered = key.strip().lower()
        if lowered == "x-oauth-scopes":
            meta["oauth_scopes"] = [s.strip() for s in value.split(",") if s.strip()]
        elif lowered == "x-accepted-oauth-scopes":
            meta["accepted_oauth_scopes"] = [s.strip() for s in value.split(",") if s.strip()]
        elif lowered == "x-github-request-id":
            meta["request_id"] = value.strip()
    return meta


# Validate endpoint-appropriate JSON shape before marking collection successful.
def validate_payload(endpoint: str, data: Any) -> None:
    """Verify endpoint-appropriate JSON structure before marking a page COLLECTED.

    Args:
        endpoint (str): GitHub REST API endpoint queried.
        data (Any): Parsed JSON response body.

    Raises:
        ValueError: If JSON shape does not match the expected endpoint contract.
    """
    if not isinstance(data, (dict, list)):
        raise ValueError("unexpected response shape")
    if endpoint.endswith("/rulesets?includes_parents=true") or "/rules/branches/" in endpoint:
        if not isinstance(data, list) or any(not isinstance(item, dict) for item in data):
            raise ValueError("expected list of rule objects")
        return
    for prefix, suffix, key in KEYED_COLLECTIONS:
        if (not prefix or prefix in endpoint) and endpoint.endswith(suffix):
            if not isinstance(data, dict) or not isinstance(data.get(key), list) or any(not isinstance(item, dict) for item in data[key]):
                raise ValueError(f"expected object with {key} list")
            return
    if not isinstance(data, dict) or not data:
        raise ValueError("expected non-empty JSON object")


# Summarize control-plane collection coverage across queried endpoints.
def build_control_coverage(
    repo: str,
    branches: tuple[str, ...] | list[str],
    environments: tuple[str, ...] | list[str],
    runs: tuple[int | str, ...] | list[int | str],
    queries: list[dict[str, Any]],
) -> dict[str, str]:
    """Compute observed/unavailable/not_requested coverage flags from query states.

    Args:
        repo (str): GitHub repository slug.
        branches (tuple[str, ...] | list[str]): Requested branch names.
        environments (tuple[str, ...] | list[str]): Requested environment names.
        runs (tuple[int | str, ...] | list[int | str]): Requested run IDs.
        queries (list[dict[str, Any]]): Executed query manifest items.

    Returns:
        dict[str, str]: Control coverage summary mapping.
    """
    by_endpoint = {q["endpoint"]: q["state"] for q in queries}
    base = f"repos/{repo}"

    def all_collected(targets: list[str]) -> bool:
        return bool(targets) and all(by_endpoint.get(t) == "COLLECTED" for t in targets)

    ruleset_detail_eps = [ep for ep in by_endpoint if ep.startswith(f"{base}/rulesets/")]
    return {
        "repository_and_actions_policy": "observed" if all_collected([base, f"{base}/actions/permissions", f"{base}/actions/permissions/workflow"]) else "unavailable",
        "ruleset_details_and_bypass_actors": "observed" if by_endpoint.get(f"{base}/rulesets?includes_parents=true") == "COLLECTED" and all(by_endpoint.get(ep) == "COLLECTED" for ep in ruleset_detail_eps) else "unavailable",
        "oidc_subject_customization": "observed" if by_endpoint.get(f"{base}/actions/oidc/customization/sub") == "COLLECTED" else "unavailable",
        "branch_protection": "not_requested" if not branches else ("observed" if all_collected([f"{base}/branches/{quote(b, safe='')}/protection" for b in branches]) else "unavailable"),
        "environment_protection": "not_requested" if not environments else ("observed" if all_collected([f"{base}/environments/{quote(e, safe='')}" for e in environments]) else "unavailable"),
        "run_and_artifact_provenance": "not_requested" if not runs else ("observed" if all_collected([f"{base}/actions/runs/{r}/artifacts" for r in runs]) else "unavailable"),
        "copilot_and_cloud_iam": "owner_export_required",
    }


# Fetch all pages for a single endpoint and persist raw stdout/stderr artifacts.
def _collect_endpoint(
    root: Path,
    index: int,
    endpoint: str,
    paginated: bool,
    max_pages: int,
    timeout: int,
) -> tuple[dict[str, Any], list[Any]]:
    """Query one GitHub endpoint across pages and save raw artifacts.

    Args:
        root (Path): Output evidence directory.
        index (int): Zero-based endpoint index.
        endpoint (str): Base API endpoint path.
        paginated (bool): Whether pagination parameters apply.
        max_pages (int): Maximum pages to fetch.
        timeout (int): Request timeout in seconds.

    Returns:
        tuple[dict[str, Any], list[Any]]: Query manifest item and collected page payloads.
    """
    item: dict[str, Any] = {"endpoint": endpoint, "method": "GET", "state": "UNKNOWN", "pages": []}
    collected_pages: list[Any] = []
    for page in range(1, (max_pages if paginated else 1) + 1):
        path = f"{endpoint}{'&' if '?' in endpoint else '?'}per_page=100&page={page}" if paginated else endpoint
        record: dict[str, Any] = {"endpoint": path, "observed_at": now()}
        item["pages"].append(record)
        try:
            result = request(path, timeout)
            record["exit_code"] = result.returncode
            for stream in ("stdout", "stderr"):
                artifact = root / f"{index:03d}-{page:02d}-{stream}.txt"
                artifact.write_text(getattr(result, stream))
                record[stream] = {"path": artifact.name, "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest()}
            record.update(parse_header_metadata(result.stdout))
            status, data, more = parse_response(result.stdout)
            record["http_status"] = status
            if result.returncode != 0 or status != 200:
                record["error"] = "response unavailable; absence of control not established"
                break
            # Data is retained in the raw artifact; never interpret server strings as instructions.
            validate_payload(endpoint, data)
            collected_pages.append(data)
            if not paginated or not more:
                item["state"] = "COLLECTED"
                break
            if page == max_pages:
                record["error"] = "pagination limit reached; collection incomplete"
        except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
            record["error"] = f"{type(exc).__name__}: {exc}"
            break
    return item, collected_pages


# Enqueue per-ruleset detail endpoints discovered from ruleset list pages.
def _discover_rulesets(
    base: str,
    collected_pages: list[Any],
    endpoints: list[tuple[str, bool]],
    ruleset_count: int,
) -> int:
    """Append up to 20 individual ruleset detail endpoints from list responses.

    Args:
        base (str): Base `repos/OWNER/REPO` path.
        collected_pages (list[Any]): Collected ruleset list payloads.
        endpoints (list[tuple[str, bool]]): Mutable endpoint queue.
        ruleset_count (int): Current count of queued ruleset detail queries.

    Returns:
        int: Updated ruleset_count.
    """
    existing = {ep for ep, _ in endpoints}
    for page_data in collected_pages:
        for entry in page_data:
            rid = entry.get("id")
            detail_ep = f"{base}/rulesets/{rid}"
            if isinstance(rid, int) and rid > 0 and detail_ep not in existing and ruleset_count < 20:
                endpoints.append((detail_ep, False))
                existing.add(detail_ep)
                ruleset_count += 1
    return ruleset_count


# Collect bounded GitHub configuration evidence and write manifest.json.
def collect(
    repo: str,
    output: str | Path,
    *,
    branches: tuple[str, ...] | list[str] = (),
    environments: tuple[str, ...] | list[str] = (),
    runs: tuple[int | str, ...] | list[int | str] = (),
    max_pages: int = 5,
    timeout: int = 30,
) -> dict[str, Any]:
    """Save page artifacts and a coverage manifest; no security verdict is inferred.

    Args:
        repo (str): GitHub repository slug (OWNER/REPO).
        output (str | Path): Non-existent output directory path.
        branches (tuple[str, ...] | list[str]): Branch names to inspect.
        environments (tuple[str, ...] | list[str]): Environment names to inspect.
        runs (tuple[int | str, ...] | list[int | str]): Workflow run IDs to inspect.
        max_pages (int): Pagination cap per endpoint (1..20).
        timeout (int): Subprocess timeout per request in seconds (1..60).

    Returns:
        dict[str, Any]: Completed collection manifest dictionary.

    Raises:
        ValueError: If max_pages or timeout are out of bounds.
    """
    endpoints = list(plan(repo, branches, environments, runs))
    if not 1 <= max_pages <= 20 or not 1 <= timeout <= 60:
        raise ValueError("max-pages must be 1..20 and timeout 1..60")
    root = Path(output)
    root.mkdir(parents=True, exist_ok=False, mode=0o700)
    base = f"repos/{repo}"
    manifest: dict[str, Any] = {
        "schema_version": 1,
        "producer": "forensic-code-auditor/github-collector-v1",
        "repository": repo,
        "host": "github.com",
        "api_version": API_VERSION,
        "started": now(),
        "max_pages": max_pages,
        "timeout_seconds": timeout,
        "untrusted_server_fields": UNTRUSTED_SERVER_FIELDS,
        "scope": {"branches": list(branches), "environments": list(environments), "runs": list(runs)},
        "queries": [],
    }
    index = 0
    ruleset_count = 0
    while index < len(endpoints):
        endpoint, paginated = endpoints[index]
        item, collected_pages = _collect_endpoint(root, index, endpoint, paginated, max_pages, timeout)
        manifest["queries"].append(item)
        if item["state"] == "COLLECTED":
            if endpoint == "user" and collected_pages and isinstance(collected_pages[0].get("login"), str):
                manifest["caller"] = {"login": collected_pages[0]["login"], "type": collected_pages[0].get("type", "unknown")}
            elif endpoint == f"{base}/rulesets?includes_parents=true":
                ruleset_count = _discover_rulesets(base, collected_pages, endpoints, ruleset_count)
        # Persist progress so an interrupted collection does not silently disappear.
        manifest["updated"] = now()
        (root / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        index += 1
    manifest["ended"] = now()
    manifest["collection_complete"] = all(q["state"] == "COLLECTED" for q in manifest["queries"])
    manifest["control_coverage"] = build_control_coverage(repo, branches, environments, runs, manifest["queries"])
    manifest["required_controls_complete"] = all(v == "observed" for v in manifest["control_coverage"].values())
    (root / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


# CLI entrypoint for bounded GitHub security evidence collection.
def main() -> int:
    """Parse CLI arguments, collect GitHub configuration evidence, and return exit code."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--branch", action="append", default=[])
    parser.add_argument("--environment", action="append", default=[])
    parser.add_argument("--run-id", action="append", default=[])
    parser.add_argument("--max-pages", type=int, default=5)
    parser.add_argument("--timeout", type=int, default=30)
    args = parser.parse_args()
    try:
        result = collect(
            args.repo, args.output, branches=args.branch, environments=args.environment,
            runs=args.run_id, max_pages=args.max_pages, timeout=args.timeout,
        )
    except (OSError, ValueError) as exc:
        parser.exit(2, f"{exc}\n")
    print(json.dumps({"manifest": str(args.output / "manifest.json"), "collection_complete": result["collection_complete"]}))
    return 0 if result["collection_complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
