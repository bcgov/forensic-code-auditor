#!/usr/bin/env python3
"""Validate the model list, and compare it with Hugging Face.

Purpose:
    Keep assets/models.json dated and keep each model's approved identity (revision, licence,
    sizes, hashes) from changing without an explicit --accept. It never adds or ranks a model.

Usage:
    python3 scripts/check_models.py                          validate only, offline
    python3 scripts/check_models.py --online [--write]       report upstream changes
    python3 scripts/check_models.py --online --accept ID --write   approve one entry's new identity
    python3 scripts/check_models.py --search                 limited search for unlisted repositories

Inputs:
    assets/models.json. Online modes read the public Hugging Face API and send no data about the user.

Functions:
    validate_entry, validate, fetch, facts, differences, refresh, search, main
"""
from __future__ import annotations

import argparse
import datetime
import json
import re
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable

LIST_FILE = Path(__file__).resolve().parent.parent / "assets" / "models.json"
API = "https://huggingface.co/api/models"
MODIFICATIONS = {"abliterated", "uncensored", "security-tuned", "coding-tuned"}
APPROVED = ("revision", "license", "file_facts")
SEARCHES = ("Qwen4 abliterated", "Qwen4 cyber", "Qwen4 uncensored", "Qwen3.8 27B abliterated")
SPLIT = re.compile(r"-(\d{5})-of-(\d{5})\.gguf$")


def validate_entry(item: dict) -> list[str]:
    """Return the problems with one entry. An entry without approved facts is a candidate only."""
    errors = []
    name = item.get("id", "?")
    if not re.fullmatch(r"[a-z0-9-]+", name):
        errors.append("id is not lower case")
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", item.get("repo", "")):
        errors.append("bad repo")
    if not item.get("base") or not item.get("parent"):
        errors.append("base and parent are required")
    if not set(item.get("modifications", ["?"])) <= MODIFICATIONS:
        errors.append("unknown modification")
    files = item.get("files", [])
    if not files or any(not f.endswith(".gguf") or f.startswith("/") or ".." in f.split("/") for f in files):
        errors.append("files must be relative .gguf paths")
    parts = [SPLIT.search(f) for f in files]
    if any(parts) and [(p and (int(p[1]), int(p[2]))) for p in parts] != [(i + 1, len(files)) for i in range(len(files))]:
        errors.append("split parts are missing or out of order")
    if any(not {"text", "source", "by_publisher"} <= set(c) for c in item.get("claims", [])):
        errors.append("a claim has no source or publisher flag")
    if any(key in item for key in APPROVED):
        known = item.get("file_facts", {})
        if not re.fullmatch(r"[0-9a-f]{40}", item.get("revision") or "") or not item.get("license"):
            errors.append("revision and license are required")
        if set(known) != set(files) or any(
                not re.fullmatch(r"[0-9a-f]{64}", v.get("sha256") or "") or not v.get("bytes") for v in known.values()):
            errors.append("every file needs a size and SHA-256")
    return [f"{name}: {error}" for error in errors]


def validate(data: dict) -> list[str]:
    """Return every problem with the list."""
    errors = []
    try:
        datetime.date.fromisoformat(data.get("last_refreshed", ""))
    except ValueError:
        errors.append("last_refreshed is not a date")
    models = data.get("models", [])
    if len({m.get("id") for m in models}) != len(models):
        errors.append("an id is repeated")
    for item in models:
        errors += validate_entry(item)
    if not any(m.get("modifications") == [] for m in models):
        errors.append("no original model to compare against")
    return errors


def fetch(url: str) -> object:
    """Read one answer from the Hugging Face API, following every page of a list."""
    collected: list = []
    while url:
        with urllib.request.urlopen(url, timeout=30) as reply:
            body = json.load(reply)
            following = re.search(r'<(https://huggingface\.co/[^>]+)>;\s*rel="next"', reply.headers.get("Link") or "")
        if not isinstance(body, list):
            return body
        collected += body
        url = following[1] if following and "search=" not in url else ""
    return collected


def facts(item: dict, get: Callable[[str], object] = fetch) -> dict:
    """Return the upstream state, with file facts read at one fixed revision."""
    info = get(f"{API}/{item['repo']}")
    revision = info["sha"]
    found = {f["path"]: f for f in get(f"{API}/{item['repo']}/tree/{revision}?recursive=true")}
    return {"repo": info.get("id", item["repo"]), "revision": revision,
            "license": (info.get("cardData") or {}).get("license"),
            "gated": bool(info.get("gated")), "downloads": info.get("downloads"),
            "file_facts": {n: {"bytes": found[n]["size"], "sha256": found[n].get("lfs", {}).get("oid")}
                           for n in item["files"] if n in found}}


def differences(item: dict, now: dict) -> list[str]:
    """Describe how upstream differs from what was approved."""
    notes = [f"MISSING file {n}" for n in item["files"] if n not in now["file_facts"]]
    if now["repo"] != item["repo"]:
        notes.append(f"RENAMED to {now['repo']}")
    if now["gated"]:
        notes.append("now gated")
    if "revision" not in item:
        return notes + ["not approved yet"]
    for name, value in now["file_facts"].items():
        if item["file_facts"].get(name) != value:
            notes.append(f"CHANGED content of {name}")
    if now["license"] != item["license"]:
        notes.append(f"CHANGED licence to {now['license']}")
    if now["revision"] != item["revision"]:
        notes.append("new commit upstream (re-read the model card)")
    return notes


def refresh(data: dict, today: str, get: Callable[[str], object] = fetch,
            accept: frozenset[str] = frozenset()) -> list[str]:
    """Report differences. Approved facts change only for accepted ids. The date moves only when clean."""
    notes = []
    for item in data["models"]:
        try:
            now = facts(item, get)
        except (OSError, ValueError, KeyError, TypeError) as error:
            notes.append(f"{item['id']}: NOT CHECKED ({type(error).__name__})")
            continue
        item["downloads"] = now["downloads"]
        found = differences(item, now)
        blocked = any(n.startswith(("MISSING", "RENAMED", "now gated")) for n in found)
        if item["id"] in accept and not blocked:
            item.update({key: now[key] for key in APPROVED})
        else:
            notes += [f"{item['id']}: {n}" for n in found]
    if not notes:
        data["last_refreshed"] = today
    return notes


def search(data: dict, get: Callable[[str], object] = fetch) -> list[str]:
    """List popular unlisted matches. Four fixed searches, eight results each: not exhaustive."""
    known = {m["repo"] for m in data["models"]}
    lines = []
    for words in SEARCHES:
        query = urllib.parse.urlencode({"search": words, "filter": "gguf", "sort": "downloads", "limit": 8})
        for found in get(f"{API}?{query}"):
            if found["id"] not in known:
                known.add(found["id"])
                lines.append(f"{found['id']}  downloads={found.get('downloads')}")
    return lines


def main(argv: list[str] | None = None) -> int:
    """Run the checks. Exit 1 when the list is invalid or something needs attention."""
    parser = argparse.ArgumentParser(description="Validate and refresh the model list.")
    parser.add_argument("--list-file", type=Path, default=LIST_FILE)
    parser.add_argument("--online", action="store_true")
    parser.add_argument("--accept", action="append", default=[], help="id whose new identity you approve")
    parser.add_argument("--write", action="store_true", help="save (needs --online)")
    parser.add_argument("--search", action="store_true")
    args = parser.parse_args(argv)
    data = json.loads(args.list_file.read_text(encoding="utf-8"))
    errors = validate(data)
    if errors:
        print("\n".join(errors))
        return 1
    print(f"{len(data['models'])} models, last refreshed {data['last_refreshed']}")
    if args.search:
        print("\n".join(search(data)) or "nothing new")
    if not args.online:
        return 0
    notes = refresh(data, datetime.date.today().isoformat(), accept=frozenset(args.accept))
    print("\n".join(notes) or "no changes")
    if args.write:
        errors = validate(data)
        if errors:
            print("\n".join(["not saved:"] + errors))
            return 1
        args.list_file.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
        print("saved")
    return 1 if notes else 0


if __name__ == "__main__":
    raise SystemExit(main())
