#!/usr/bin/env python3
"""Choose where models are kept, see what they use, and free the space.

Usage:
    python3 scripts/manage_models.py where
    python3 scripts/manage_models.py set-dir DIR
    python3 scripts/manage_models.py list
    python3 scripts/manage_models.py remove ID [ID ...] [--yes]     preview unless --yes

Inputs:
    The folder is taken from --models-dir, else $AUDIT_MODELS_DIR, else the saved setting, else
    ~/models/audit. The setting is one line in ~/.config/comparing-audit-models/models-dir.

Functions:
    models_dir, removable, size, remove, main
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
from pathlib import Path

LIST_FILE = Path(__file__).resolve().parent.parent / "assets" / "models.json"
SETTING = Path.home() / ".config" / "comparing-audit-models" / "models-dir"
DEFAULT = Path.home() / "models" / "audit"


def models_dir(given: Path | None = None) -> Path:
    """Return the folder to use, by the order in the header."""
    saved = SETTING.read_text(encoding="utf-8").strip() if SETTING.is_file() else ""
    return Path(given or os.environ.get("AUDIT_MODELS_DIR") or saved or DEFAULT).expanduser().resolve()


def removable(folder: Path, item: dict) -> list[Path]:
    """Return only this skill's downloads: listed regular files and hf's cache. Raise on any link."""
    base = folder / item["id"]
    wanted = [base / name for name in item["files"]] + [base / ".cache" / "huggingface"]
    for path in wanted:
        for part in (path, *path.parents):
            if part == folder:
                break
            if part.is_symlink():
                raise ValueError(f"{part} is a link; nothing in {item['id']} will be touched")
    return [p for p in wanted[:-1] if p.is_file()] + [p for p in wanted[-1:] if p.is_dir()]


def size(path: Path) -> int:
    """Bytes used by a file or a folder's files."""
    found = path.rglob("*") if path.is_dir() else [path]
    return sum(p.stat().st_size for p in found if p.is_file() and not p.is_symlink())


def remove(folder: Path, item: dict) -> None:
    """Delete the removable paths, then only their own parent folders if left empty."""
    base = folder / item["id"]
    for path in removable(folder, item):
        shutil.rmtree(path) if path.is_dir() else path.unlink()
        for parent in path.parents:
            if not parent.is_relative_to(base) or any(parent.iterdir()):
                break
            parent.rmdir()


def main(argv: list[str] | None = None) -> int:
    """Run one command."""
    parser = argparse.ArgumentParser(description="Manage downloaded audit models.")
    parser.add_argument("--models-dir", type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("where")
    commands.add_parser("list")
    commands.add_parser("set-dir").add_argument("dir", type=Path)
    removal = commands.add_parser("remove")
    removal.add_argument("ids", nargs="+")
    removal.add_argument("--yes", action="store_true", help="delete; without it, only preview")
    args = parser.parse_args(argv)
    if args.command == "set-dir":
        SETTING.parent.mkdir(parents=True, exist_ok=True)
        SETTING.write_text(f"{args.dir.expanduser().resolve()}\n", encoding="utf-8")
        print("Saved. Models already downloaded elsewhere were not moved.")
        return 0
    folder = models_dir(args.models_dir)
    models = {m["id"]: m for m in json.loads(LIST_FILE.read_text(encoding="utf-8"))["models"]}
    if args.command == "where":
        print(folder)
        return 0
    if args.command == "list":
        nearest = next(p for p in (folder, *folder.parents) if p.exists())
        print(f"{folder}  (free: {shutil.disk_usage(nearest).free / 1e9:.1f} GB)")
        for name, item in models.items():
            try:
                used = sum(size(p) for p in removable(folder, item))
            except ValueError as error:
                print(f"{name:20} skipped: {error}")
                continue
            full = sum(v["bytes"] for v in item.get("file_facts", {}).values())
            print(f"{name:20} on disk {used / 1e9:6.1f} GB   full download {full / 1e9:6.1f} GB")
        return 0
    unknown = [i for i in args.ids if i not in models]
    if unknown:
        print(f"Nothing removed. Unknown ids: {unknown}")
        return 2
    try:
        plans = {name: removable(folder, models[name]) for name in args.ids}
    except ValueError as error:
        print(f"Nothing removed: {error}")
        return 2
    for name, paths in plans.items():
        print(f"{name}: {sum(map(size, paths)) / 1e9:.1f} GB")
        for path in paths:
            print(f"  {path}")
        if args.yes:
            remove(folder, models[name])
    print("Removed." if args.yes else "Preview only. Nothing was deleted. Add --yes to delete.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
