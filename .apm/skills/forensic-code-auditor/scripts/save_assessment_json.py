#!/usr/bin/env python3
"""Validate and save assessment presentation JSON from stdin or a draft file.

Key Input Dependencies:
    - Assessment presentation JSON (stdin or --input draft file)
    - scripts/render_assessment.py (validate_presentation)

Usage:
    python3 scripts/save_assessment_json.py WORKSPACE/assessment.json --input draft.json

Index:
    main
"""

import argparse
import json
from pathlib import Path
import sys

from render_assessment import validate_presentation


# CLI entrypoint to validate and write formatted presentation JSON.
def main() -> None:
    """Read, validate against presentation schema, and write assessment JSON."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--input", type=Path, help="Read a draft file instead of stdin")
    args = parser.parse_args()
    try:
        source = args.input.read_text(encoding="utf-8") if args.input else sys.stdin.read()
        document = json.loads(source)
        validate_presentation(document)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    args.output.write_bytes(
        (json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    )


if __name__ == "__main__":
    main()
