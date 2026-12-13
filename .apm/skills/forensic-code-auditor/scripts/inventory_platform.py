#!/usr/bin/env python3
"""Inventory platform runtime components (web/app tiers, runtimes, databases, containers) from offline sources.

Key Input Dependencies:
    - TARGET source root directory (--source-root)
    - WORKSPACE/platform.json output path (--output)
    - Optional engagement-specific product catalog JSON (--catalog)

Usage:
    python3 scripts/inventory_platform.py --source-root TARGET --output WORKSPACE/platform.json
    python3 scripts/inventory_platform.py --source-root TARGET --catalog WORKSPACE/custom-products.json --output WORKSPACE/platform.json

Index:
    _load_catalog, _is_doc_or_noise, _scan_file, scan_with_stats, scan, main
"""

import argparse
import json
import os
from pathlib import Path
import re

DEFAULT_PRODUCTS: list[tuple[str, str]] = [
    ("Container base image", r"^\s*FROM\s+\S+"),
    ("OpenShift / Kubernetes", r"\bopenshift\b|\bkubernetes\b|apiVersion:\s*apps/v1|kind:\s*(?:Deployment|Route|StatefulSet)"),
    (".NET / ASP.NET Core", r"\bmicrosoft\.aspnetcore\b|<TargetFramework>net\d|mcr\.microsoft\.com/dotnet"),
    ("Java runtime", r"\b(?:openjdk|jdk|jre)[-_ ]?\d"),
    ("Java launcher (JNLP / Web Start)", r"\.jnlp\b|<j2se|<jnlp|javaws|frmsal|standalone[-_ ]launcher|jinitiator"),
    ("Spring Boot", r"spring-boot-starter|org\.springframework\.boot"),
    ("Apache Tomcat", r"apache[-_ ]?tomcat|catalina"),
    ("Node.js", r"\bnode(?:js)?[-_:/ ]?\d{2}\b|FROM\s+node:"),
    ("Python runtime", r"FROM\s+python:\d|python_requires|requires-python"),
    ("Django", r"\bdjango\b"),
    ("FastAPI", r"\bfastapi\b"),
    ("PHP / Laravel", r"\blaravel/framework\b|FROM\s+php:\d"),
    ("nginx", r"\bnginx\b"),
    ("Apache HTTP Server", r"\bhttpd\b|apache2"),
    ("Keycloak", r"\bkeycloak\b|quay\.io/keycloak"),
    ("Oracle WebLogic Server", r"weblogic"),
    ("Oracle Forms", r"formsweb\.cfg|frmweb|forms[-_ ]?server|\bfrmcmp"),
    ("Oracle Reports", r"rwserver|reports[-_ ]?server"),
    ("Oracle HTTP Server", r"\bOHS\b|oracle[-_ ]http[-_ ]server"),
    ("Oracle Access/Identity Manager", r"oracle[-_ ]access[-_ ]manager|identity[-_ ]manager|\bOAM\b|\bOIM\b"),
    ("Oracle Web Services Manager", r"\bOWSM\b|web[-_ ]services[-_ ]manager"),
    ("Oracle Coherence", r"coherence"),
    ("Oracle Fusion Middleware", r"fusion[-_ ]middleware"),
    ("PostgreSQL", r"\bpostgres(?:ql)?\b"),
    ("MariaDB / MySQL", r"\bmariadb\b|\bmysql\b"),
    ("Microsoft SQL Server", r"\bmssql\b|sqlserver"),
    ("Redis", r"\bredis\b"),
    ("Oracle Database listener", r"tnslsnr|listener\.ora"),
]
VERSION = re.compile(r"\b(\d{1,2}\.\d+(?:\.\d+){1,3})\b|j2se version=\"(\d+\.\d+)|[:/](\d+\.\d+(?:\.\d+)?)")
PORT = re.compile(r"\b(80|443|3000|5000|8080|8443|5432|3306|1433|6379|7001|7002|9001|9002|7777|4443|1521|5556)\b")
PORT_ROLE = {
    80: "HTTP",
    443: "HTTPS",
    3000: "app/Node HTTP",
    5000: "app/API HTTP",
    8080: "HTTP/app server",
    8443: "HTTPS/app server",
    5432: "PostgreSQL",
    3306: "MySQL/MariaDB",
    1433: "SQL Server",
    6379: "Redis",
    7001: "WebLogic HTTP/T3",
    7002: "WebLogic TLS/T3S",
    9001: "managed server/Forms",
    9002: "managed server TLS",
    7777: "web tier",
    4443: "web tier TLS",
    1521: "Oracle DB listener",
    5556: "node manager",
}
SKIP = {
    ".git", ".mypy_cache", ".pytest_cache", ".venv", ".worktrees",
    "__pycache__", "build", "dist", "evidence", "node_modules", "repos", "target", "temp",
}
DOC_EXTENSIONS = {".md", ".rst", ".adoc"}
DOC_DIRS = {"docs", "references"}
NOISE_FILES = {"apm.lock.yaml", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock"}
MAX_BYTES = 2_000_000
MAX_FILES = 10_000
MAX_TOTAL_BYTES = 100_000_000


# Load default product signatures and merge optional workspace-specific catalog entries.
def _load_catalog(catalog_path: Path | None) -> list[tuple[str, str]]:
    """Return combined default and optional engagement-specific product regexes.

    Args:
        catalog_path (Path | None): Optional JSON file of {product, pattern} entries.

    Returns:
        list[tuple[str, str]]: List of (product_name, regex_pattern) tuples.
    """
    products = list(DEFAULT_PRODUCTS)
    if catalog_path is None:
        return products
    custom = json.loads(catalog_path.read_text(encoding="utf-8"))
    for item in custom:
        products.append((item["product"], item["pattern"]))
    return products


# Check whether a file is documentation prose or a lockfile that causes false-positive matches.
def _is_doc_or_noise(rel_path: Path, include_docs: bool) -> bool:
    """Return True when a path is prose documentation or lockfile noise.

    Args:
        rel_path (Path): Relative path under source root.
        include_docs (bool): Whether to include markdown/docs directories.

    Returns:
        bool: True if the file should be skipped from keyword scanning.
    """
    if include_docs:
        return False
    if rel_path.name in NOISE_FILES or rel_path.name.upper().startswith("CHANGELOG"):
        return True
    if rel_path.suffix.lower() in DOC_EXTENSIONS:
        return True
    return any(part in DOC_DIRS for part in rel_path.parts[:-1])


# Scan a single text file for candidate platform products and exposed ports.
def _scan_file(
    path: Path,
    rel: str,
    products: list[tuple[str, str]],
    components: list[dict],
    endpoints: list[dict],
) -> None:
    """Scan one file's name and lines for platform component and port candidates.

    Args:
        path (Path): File path to read.
        rel (str): Relative path from source root.
        products (list[tuple[str, str]]): Product (name, regex) pairs.
        components (list[dict]): Accumulator list for discovered components.
        endpoints (list[dict]): Accumulator list for discovered endpoints.
    """
    try:
        lines = path.read_text(errors="ignore").splitlines()
    except OSError:
        return
    for number, text in enumerate([path.name] + lines, 0):
        for product, pattern in products:
            if re.search(pattern, text, re.I):
                version = VERSION.search(text)
                ver_val = (version.group(1) or version.group(2) or version.group(3)) if version else None
                components.append({
                    "product": product,
                    "file": rel,
                    "line": number or None,
                    "version": ver_val,
                    "evidence": text.strip()[:160],
                })
        if number:
            for port in PORT.findall(text):
                if re.search(r"EXPOSE|port|listen|:" + port, text, re.I):
                    endpoints.append({"port": int(port), "role": PORT_ROLE[int(port)], "file": rel, "line": number})


# Walk the target source tree with symlink rejection, dir pruning, and resource caps.
def scan_with_stats(
    root: Path,
    catalog_path: Path | None = None,
    include_docs: bool = False,
) -> tuple[list[dict], list[dict], dict]:
    """Scan an offline source tree safely, returning components, endpoints, and scan stats.

    Args:
        root (Path): Target source root directory.
        catalog_path (Path | None): Optional custom product catalog JSON path.
        include_docs (bool): Include markdown/doc directories in keyword matching.

    Returns:
        tuple[list[dict], list[dict], dict]: Components, endpoints, and coverage stats.
    """
    products = _load_catalog(catalog_path)
    root_resolved = root.resolve()
    components: list[dict] = []
    endpoints: list[dict] = []
    excluded_symlinks: list[str] = []
    excluded_large: list[str] = []
    excluded_docs = 0
    files_scanned = 0
    total_bytes = 0
    truncated = False

    for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            dpath = Path(dirpath) / d
            if dpath.is_symlink():
                excluded_symlinks.append(dpath.relative_to(root_resolved).as_posix())
            elif d not in SKIP:
                kept_dirs.append(d)
        dirnames[:] = kept_dirs
        for fname in sorted(filenames):
            path = Path(dirpath) / fname
            rel_path = path.relative_to(root_resolved)
            rel = rel_path.as_posix()
            if path.is_symlink() or not path.resolve().is_relative_to(root_resolved):
                excluded_symlinks.append(rel)
                continue
            if not path.is_file():
                continue
            if _is_doc_or_noise(rel_path, include_docs):
                excluded_docs += 1
                continue
            size = path.stat().st_size
            if size > MAX_BYTES:
                excluded_large.append(rel)
                continue
            if files_scanned >= MAX_FILES or total_bytes + size > MAX_TOTAL_BYTES:
                truncated = True
                break
            files_scanned += 1
            total_bytes += size
            _scan_file(path, rel, products, components, endpoints)
        if truncated:
            break

    stats = {
        "files_scanned": files_scanned,
        "excluded_symlinks": excluded_symlinks,
        "excluded_large_files": excluded_large,
        "excluded_doc_or_lock_files": excluded_docs,
        "truncated": truncated,
    }
    return components, endpoints, stats


# Preserve backward-compatible scan(root, catalog_path) signature.
def scan(root: Path, catalog_path: Path | None = None, include_docs: bool = False) -> tuple[list[dict], list[dict]]:
    """Scan an offline source tree for candidate platform runtime components.

    Args:
        root (Path): Target source root directory.
        catalog_path (Path | None): Optional custom product catalog JSON path.
        include_docs (bool): Include markdown/doc directories in keyword matching.

    Returns:
        tuple[list[dict], list[dict]]: Candidate components and endpoints lists.
    """
    components, endpoints, _ = scan_with_stats(root, catalog_path=catalog_path, include_docs=include_docs)
    return components, endpoints


# CLI entrypoint for offline platform runtime inventory.
def main() -> None:
    """Parse arguments, scan source root, and write platform.json."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--catalog", type=Path, default=None, help="Optional workspace JSON list of {product, pattern}")
    parser.add_argument("--include-docs", action="store_true", help="Include markdown/doc directories in keyword matching")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    components, endpoints, stats = scan_with_stats(
        args.source_root,
        catalog_path=args.catalog,
        include_docs=args.include_docs,
    )
    args.output.write_text(json.dumps({
        "components": components,
        "endpoints": endpoints,
        "advisory_status": "UNVERIFIED",
        "coverage": {
            "exhaustive": False,
            **stats,
            "note": (
                "keyword candidates only; confirm version, patch level, support status "
                "and reachability against owner evidence and vendor advisories"
            ),
        },
    }, indent=2) + "\n")


if __name__ == "__main__":
    main()
