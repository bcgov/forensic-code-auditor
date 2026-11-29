"""Validate and save assessment presentation JSON from stdin or a draft file."""
import argparse
import json
import sys
from pathlib import Path

from render_assessment import validate_presentation


def main():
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
    args.output.write_bytes((json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8"))


if __name__ == "__main__":
    main()
