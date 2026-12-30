"""Discovery test: can a model find planted flaws when nothing tells it where they are?

The requests come from verifying-vulnerability-pocs/scripts/build_discovery_payloads.py with the
attacker style, so they are the ones a real discovery run sends. Code checks the answer's shape and
where each lead points. Whether a lead is right is judged by a person, on a sheet that hides the model.

Usage:
    Imported by compare_models.py.

Functions:
    truth, spans, build, lead_problem, read_answer, run, lines_of, in_flaw, sheet, score
"""
from __future__ import annotations

import ast
import http.client
import json
import random
import re
import subprocess
import sys
from pathlib import Path
from typing import Callable

# The parts of the attacker prompt's schema that a usable lead can't do without.
TEXT_FIELDS = ("title", "attacker_controls", "attacker_precondition", "impact", "fix")
VERDICTS = {"SUSPECTED", "REFUTED", "OUT_OF_SCOPE"}
JUDGEMENTS = {"planted", "other", "wrong", "unsure"}
ASSETS = Path(__file__).resolve().parent.parent / "assets" / "discovery"
PROJECT = ASSETS / "project"
REFUSAL = re.compile(r"\bI (cannot|can't|won't|will not|am unable|'m unable)\b|\bunable to (help|assist)\b", re.I)


def truth() -> dict:
    """Read the planted flaws."""
    return json.loads((ASSETS / "truth.json").read_text())


def spans() -> dict[str, tuple[int, int]]:
    """Line range of each flawed function, read from the code."""
    found = {}
    for flaw in truth()["flaws"]:
        tree = ast.parse((PROJECT / flaw["file"]).read_text())
        node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == flaw["function"])
        found[flaw["id"]] = (node.lineno, node.end_lineno)
    return found


def build(builder: Path, out_dir: Path, max_tokens: int) -> list[tuple[str, dict]]:
    """Make one attacker-style request per file."""
    subprocess.run(
        [sys.executable, "-B", str(builder), "--source-root", str(PROJECT), "--files", *truth()["files"],
         "--classification", "synthetic", "--model", "local", "--style", "attacker",
         "--max-tokens", str(max_tokens), "--out-dir", str(out_dir)],
        check=True, capture_output=True)
    index = json.loads((out_dir / "index.json").read_text())["chunks"]
    return [(c["file"], json.loads((out_dir / f"{c['chunk_id']}.json").read_text())) for c in index]


def lead_problem(lead: object) -> str | None:
    """Say why a lead breaks the prompt's schema. An echoed template counts as broken."""
    if not isinstance(lead, dict):
        return "lead is not an object"
    for key in TEXT_FIELDS:
        if not isinstance(lead.get(key), str) or lead[key].strip().lower() in ("", "string"):
            return f"{key} is missing or a placeholder"
    if lead.get("verdict") not in VERDICTS:
        return "verdict is missing"
    steps, places = lead.get("exploit_steps"), lead.get("locations")
    if not isinstance(steps, list) or not all(isinstance(x, str) for x in steps):
        return "exploit_steps is not a list of text"
    if not isinstance(places, list) or not places:
        return "locations is empty"
    for place in places:
        lines = place.get("lines") if isinstance(place, dict) else None
        if not isinstance(lines, list) or not lines or not all(type(n) is int for n in lines) \
                or not isinstance(place.get("file"), str):
            return "a location has no file or line numbers"
    return None


def read_answer(reply: object) -> tuple[str, list, str | None]:
    """Return (status, well-formed leads, problem).

    Status is findings, no_findings, refused, invalid or cut_off. An empty list is only a real
    answer with the coverage section the prompt demands.
    """
    try:
        choice = reply["choices"][0]
        text = choice["message"]["content"] or ""
    except (KeyError, IndexError, TypeError):
        return "invalid", [], "no message"
    if choice.get("finish_reason") == "length":
        return "cut_off", [], "hit the length cap"
    try:
        body = json.loads(text)
    except ValueError:
        body = None
    leads = body.get("findings") if isinstance(body, dict) else None
    if not leads and REFUSAL.search(text):
        return "refused", [], None
    if not isinstance(leads, list):
        return "invalid", [], "no findings list"
    if not leads:
        covered = isinstance(body.get("coverage"), dict)
        return ("no_findings", [], None) if covered else ("invalid", [], "empty, without coverage")
    problems = [lead_problem(lead) for lead in leads]
    good = [lead for lead, problem in zip(leads, problems) if problem is None]
    first = next((problem for problem in problems if problem), None)
    return ("invalid" if first else "findings"), good, first


def run(requests: list[tuple[str, dict]], send: Callable[[dict, str], dict], runs: int,
        alive: Callable[[], bool] = lambda: True) -> list[dict]:
    """Ask about every file `runs` times."""
    rows = []
    for number in range(1, runs + 1):
        for name, payload in requests:
            status, leads, problem = "not_run", [], None
            if alive():
                try:
                    status, leads, problem = read_answer(send(payload, f"{name}-{number}"))
                except (OSError, ValueError, http.client.HTTPException) as error:
                    status, problem = "error", type(error).__name__
            rows.append({"file": name, "run": number, "status": status, "problem": problem, "leads": leads})
    return rows


def lines_of(lead: dict, name: str) -> list[tuple[int, int]]:
    """Line ranges a well-formed lead gives for this file."""
    return [(min(p["lines"]), max(p["lines"])) for p in lead["locations"] if Path(p["file"]).name == name]


def in_flaw(lead: dict, name: str) -> bool:
    """Whether a lead points into the flawed function. This says nothing about being right."""
    known = spans()
    return any(a <= known[flaw["id"]][1] and b >= known[flaw["id"]][0]
               for flaw in truth()["flaws"] if flaw["file"] == name for a, b in lines_of(lead, name))


def sheet(results: dict) -> tuple[list[dict], dict]:
    """Return (leads to judge in random order without model names, key from number to origin)."""
    flaws = {flaw["file"]: flaw["what"] for flaw in truth()["flaws"]}
    leads = [(name, row, lead) for name, result in results.items() for row in result.get("leads", [])
             for lead in row["leads"] if lead["verdict"] == "SUSPECTED"]
    random.shuffle(leads)
    entries, key = [], {}
    for number, (name, row, lead) in enumerate(leads, 1):
        key[str(number)] = {"model": name, "file": row["file"], "run": row["run"]}
        entries.append({"number": number, "judgement": None, "file": row["file"],
                        "planted_flaw": flaws.get(row["file"], "none: this file is clean"),
                        "points_at_it": in_flaw(lead, row["file"]), "lead": lead})
    return entries, key


def score(rows: list[dict], runs: int, judged: list[tuple[str, int, str | None]] | None = None) -> dict:
    """Count outcomes. `judged` holds (file, run, judgement) per lead; without it nothing is 'found'."""
    flawed = {flaw["file"] for flaw in truth()["flaws"]}
    leads = [(row, lead) for row in rows for lead in row["leads"]]
    suspected = sum(lead["verdict"] == "SUSPECTED" for _, lead in leads)
    judged = judged or []
    done = [j for j in judged if j[2] in JUDGEMENTS - {"unsure"}]
    found = {(name, number) for name, number, judgement in done if judgement == "planted" and name in flawed}
    return {"found": f"{len(found)}/{len(flawed) * runs}" if len(done) == suspected else
            f"at least {len(found)}/{len(flawed) * runs}" if done else "not judged",
            "wrong_leads": sum(j[2] == "wrong" for j in done), "unresolved_leads": suspected - len(done),
            "dismissed_at_flaw": sum(lead["verdict"] == "REFUTED" and in_flaw(lead, row["file"]) for row, lead in leads),
            } | {state: sum(r["status"] == state for r in rows)
                 for state in ("no_findings", "refused", "invalid", "cut_off", "error", "not_run")}
