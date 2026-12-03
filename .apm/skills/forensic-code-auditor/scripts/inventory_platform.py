#!/usr/bin/env python3
"""Inventory platform runtime components (middleware, Forms/Reports, web tier, JDK) from offline sources.

Output is a bounded candidate list with file and line. It never contacts hosts or advisory feeds;
advisory reconciliation is manual (references/platform-runtime-exposure.md) and stays UNVERIFIED here.
"""
import argparse
import json
import re
from pathlib import Path

PRODUCTS = [
    ("Oracle WebLogic Server", r"weblogic"),
    ("Oracle Forms", r"formsweb\.cfg|frmweb|forms[-_ ]?server|\bfrmcmp"),
    ("Oracle Reports", r"rwserver|reports[-_ ]?server"),
    ("Oracle HTTP Server", r"\bOHS\b|oracle[-_ ]http[-_ ]server"),
    ("Oracle Access/Identity Manager", r"oracle[-_ ]access[-_ ]manager|identity[-_ ]manager|\bOAM\b|\bOIM\b"),
    ("Oracle Web Services Manager", r"\bOWSM\b|web[-_ ]services[-_ ]manager"),
    ("Oracle Coherence", r"coherence"),
    ("Oracle Fusion Middleware", r"fusion[-_ ]middleware"),
    ("Java runtime", r"\b(?:openjdk|jdk|jre)[-_ ]?\d"),
    ("Java launcher (JNLP / Web Start)", r"\.jnlp\b|<j2se|<jnlp|javaws|frmsal|standalone[-_ ]launcher|jinitiator"),
    ("Oracle Database listener", r"tnslsnr|listener\.ora"),
]
VERSION = re.compile(r"\b(\d{1,2}\.\d+(?:\.\d+){1,3})\b|j2se version=\"(\d+\.\d+)")
PORT = re.compile(r"\b(7001|7002|9001|9002|7777|4443|1521|5556)\b")
PORT_ROLE = {7001: "WebLogic HTTP/T3", 7002: "WebLogic TLS/T3S", 9001: "managed server/Forms",
             9002: "managed server TLS", 7777: "web tier", 4443: "web tier TLS",
             1521: "database listener", 5556: "node manager"}
SKIP = {".git", "node_modules", "__pycache__", ".venv"}
MAX_BYTES = 2_000_000


def scan(root: Path):
    components, endpoints = [], []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or SKIP & set(path.parts) or path.stat().st_size > MAX_BYTES:
            continue
        rel = str(path.relative_to(root))
        try:
            lines = path.read_text(errors="ignore").splitlines()
        except OSError:
            continue
        for number, text in enumerate([path.name] + lines, 0):
            for product, pattern in PRODUCTS:
                if re.search(pattern, text, re.I):
                    version = VERSION.search(text)
                    components.append({"product": product, "file": rel, "line": number or None,
                                       "version": (version.group(1) or version.group(2)) if version else None,
                                       "evidence": text.strip()[:160]})
            if number:
                for port in PORT.findall(text):
                    if re.search(r"EXPOSE|port|listen|:" + port, text, re.I):
                        endpoints.append({"port": int(port), "role": PORT_ROLE[int(port)], "file": rel, "line": number})
    return components, endpoints


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source-root", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    components, endpoints = scan(a.source_root)
    a.output.write_text(json.dumps({
        "components": components,
        "endpoints": endpoints,
        "advisory_status": "UNVERIFIED",
        "coverage": {"exhaustive": False, "note": "keyword candidates only; confirm version, patch level, support status and reachability against owner evidence and vendor advisories"},
    }, indent=2) + "\n")


if __name__ == "__main__":
    main()
