#!/usr/bin/env python3
"""
yaml_lite.py — Strict stdlib YAML syntax checker and subset parser.
===================================================================

Purpose:
    Provides strict YAML syntax validation and structured parsing for security
    policy, exception, pre-commit, and workflow YAML files. Delegates to PyYAML
    when installed, and falls back to a deterministic stdlib parser that rejects
    malformed syntax (tabs, unclosed quotes, unclosed brackets, broken blocks).

Key Input Dependencies:
    - Python 3.9+ Standard Library only (optional PyYAML).

Usage:
    from yaml_lite import load_yaml_strict, validate_yaml_syntax

Key Functions:
    - _strip_inline_comment(text): remove unquoted trailing YAML comments.
    - _has_unbalanced_quotes(text): detect unclosed single or double quotes.
    - _parse_scalar(raw): convert scalar YAML token into bool/int/None/str.
    - _check_line_syntax(lineno, line): reject tabs, unclosed quotes, and brackets.
    - _skip_block_scalar(raw_lines, idx, parent_indent): advance past block scalar body.
    - _validate_structure_line(cleaned, lineno): verify line has valid YAML structure.
    - validate_yaml_syntax(text): return list of syntax error strings.
    - _tokenize_lines(text): preprocess non-empty lines into (indent, content, lineno).
    - _parse_list(tokens, start, indent): parse a YAML sequence block.
    - _parse_mapping(tokens, start, indent): parse a YAML mapping block.
    - _parse_block(tokens, start, indent): dispatch sequence vs mapping block.
    - load_yaml_strict(text): parse YAML text into Python objects or raise ValueError.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

try:
    import yaml as _pyyaml  # type: ignore
except ImportError:  # pragma: no cover
    _pyyaml = None

YAML_KEY_RE = re.compile(r"^([A-Za-z0-9_.-]+|'[^']+'|\"[^\"]+\")\s*:(.*)$")
BLOCK_SCALAR_MARKERS = {"|", "|-", "|+", ">", ">-", ">+"}
BLOCK_SCALAR_SUFFIXES = tuple(f": {m}" for m in BLOCK_SCALAR_MARKERS)
SCALAR_LITERALS: Dict[str, Any] = {
    "": None, "null": None, "Null": None, "NULL": None, "~": None,
    "[]": [], "{}": {}, "true": True, "True": True, "false": False, "False": False,
}


# Strip trailing YAML comment outside single or double quotes
def _strip_inline_comment(text: str) -> str:
    """Remove an unquoted '#' comment suffix from a YAML line."""
    quote = ""
    for idx, ch in enumerate(text):
        if ch in ("'", '"'):
            quote = "" if quote == ch else (ch if not quote else quote)
        elif ch == "#" and not quote and (idx == 0 or text[idx - 1].isspace()):
            return text[:idx].rstrip()
    return text.rstrip()


# Detect unclosed single or double quotes in a YAML line
def _has_unbalanced_quotes(text: str) -> bool:
    """Return True if single or double quotes remain unclosed."""
    quote = ""
    for ch in text:
        if ch in ("'", '"'):
            quote = "" if quote == ch else (ch if not quote else quote)
    return bool(quote)


# Convert a YAML scalar token into a native Python bool, int, None, or str
def _parse_scalar(raw: str) -> Any:
    """Parse a YAML scalar or simple inline list token."""
    val = raw.strip()
    if val in SCALAR_LITERALS:
        return SCALAR_LITERALS[val]
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        return [_parse_scalar(part) for part in inner.split(",")] if inner else []
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
        return val[1:-1]
    if re.fullmatch(r"-?[0-9]+", val):
        return int(val)
    return val


# Validate one YAML line for tab indentation, unclosed quotes, and unclosed brackets
def _check_line_syntax(lineno: int, line: str) -> List[str]:
    """Return syntax error messages for a single non-comment YAML line."""
    errors: List[str] = []
    if "\t" in line[: len(line) - len(line.lstrip(" \t"))]:
        errors.append(f"Line {lineno}: tab character used for indentation.")
    cleaned = _strip_inline_comment(line).strip()
    if not cleaned:
        return errors
    if _has_unbalanced_quotes(cleaned):
        errors.append(f"Line {lineno}: unclosed quote in YAML scalar.")
    if cleaned.startswith("[") and not cleaned.endswith("]"):
        errors.append(f"Line {lineno}: unclosed inline sequence '['.")
    return errors


# Skip over literal/folded block scalar lines indented deeper than parent_indent
def _skip_block_scalar(raw_lines: List[str], idx: int, parent_indent: int) -> int:
    """Advance index past indented literal/folded block scalar body lines."""
    total = len(raw_lines)
    while idx < total:
        line = raw_lines[idx]
        if line.strip() and (len(line) - len(line.lstrip(" "))) <= parent_indent:
            break
        idx += 1
    return idx


# Check whether a non-comment line is valid YAML mapping/sequence syntax and starts a block scalar
def _validate_structure_line(cleaned: str, lineno: int) -> Tuple[Optional[str], bool]:
    """Return (error_or_None, starts_block_scalar) for a cleaned YAML line."""
    if cleaned == "-" or cleaned.startswith("- "):
        return None, cleaned.endswith(BLOCK_SCALAR_SUFFIXES)
    match = YAML_KEY_RE.match(cleaned)
    if not match:
        return f"Line {lineno}: expected 'key: value' mapping entry, got '{cleaned[:40]}'.", False
    return None, match.group(2).strip() in BLOCK_SCALAR_MARKERS


# Validate YAML syntax strictly across the entire document
def validate_yaml_syntax(text: str) -> List[str]:
    """Return a list of syntax errors for YAML text (empty list means valid)."""
    if not text.strip():
        return ["Empty YAML document."]
    if _pyyaml is not None:
        try:
            _pyyaml.safe_load(text)
            return []
        except Exception as exc:
            return [f"YAML parse error: {exc}"]
    errors: List[str] = []
    raw_lines = text.splitlines()
    idx = 0
    while idx < len(raw_lines):
        line = raw_lines[idx]
        if not line.strip() or line.lstrip().startswith("#"):
            idx += 1
            continue
        errors.extend(_check_line_syntax(idx + 1, line))
        err, is_block = _validate_structure_line(_strip_inline_comment(line).strip(), idx + 1)
        if err:
            errors.append(err)
        idx = _skip_block_scalar(raw_lines, idx + 1, len(line) - len(line.lstrip(" "))) if is_block else idx + 1
    return errors


# Preprocess non-empty, non-comment YAML lines into (indent, content, lineno) tuples
def _tokenize_lines(text: str) -> List[Tuple[int, str, int]]:
    """Return list of (indent, stripped_content, lineno) skipping blank/comment lines."""
    tokens: List[Tuple[int, str, int]] = []
    raw_lines = text.splitlines()
    idx = 0
    while idx < len(raw_lines):
        raw = raw_lines[idx]
        cleaned = _strip_inline_comment(raw)
        if not cleaned.strip():
            idx += 1
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        content = cleaned.strip()
        tokens.append((indent, content, idx + 1))
        idx = _skip_block_scalar(raw_lines, idx + 1, indent) if content.endswith(BLOCK_SCALAR_SUFFIXES) else idx + 1
    return tokens


# Parse a YAML sequence block starting at tokens[start]
def _parse_list(tokens: List[Tuple[int, str, int]], start: int, indent: int) -> Tuple[List[Any], int]:
    """Parse a YAML block sequence at the given indentation level."""
    items: List[Any] = []
    idx = start
    while idx < len(tokens) and tokens[idx][0] == indent and tokens[idx][1].startswith("-"):
        content = tokens[idx][1][1:].strip()
        idx += 1
        if not content:
            val, idx = _parse_block(tokens, idx, tokens[idx][0]) if idx < len(tokens) and tokens[idx][0] > indent else (None, idx)
            items.append(val)
            continue
        key_match = YAML_KEY_RE.match(content)
        if key_match:
            item_dict: Dict[str, Any] = {key_match.group(1).strip("'\""): _parse_scalar(key_match.group(2).strip()) if key_match.group(2).strip() else None}
            if idx < len(tokens) and tokens[idx][0] > indent:
                sub, idx = _parse_mapping(tokens, idx, tokens[idx][0])
                item_dict.update(sub)
            items.append(item_dict)
        else:
            items.append(_parse_scalar(content))
    return items, idx


# Parse a YAML mapping block starting at tokens[start]
def _parse_mapping(tokens: List[Tuple[int, str, int]], start: int, indent: int) -> Tuple[Dict[str, Any], int]:
    """Parse a YAML block mapping at the given indentation level."""
    mapping: Dict[str, Any] = {}
    idx = start
    while idx < len(tokens) and tokens[idx][0] == indent:
        _, content, lineno = tokens[idx]
        if content.startswith("-"):
            break
        match = YAML_KEY_RE.match(content)
        if not match:
            raise ValueError(f"Line {lineno}: invalid mapping syntax '{content}'.")
        key, val_raw = match.group(1).strip("'\""), match.group(2).strip()
        idx += 1
        if val_raw in BLOCK_SCALAR_MARKERS:
            mapping[key] = ""
        elif val_raw:
            mapping[key] = _parse_scalar(val_raw)
        elif idx < len(tokens) and tokens[idx][0] > indent:
            mapping[key], idx = _parse_block(tokens, idx, tokens[idx][0])
        else:
            mapping[key] = None
    return mapping, idx


# Dispatch block parsing to sequence or mapping parser
def _parse_block(tokens: List[Tuple[int, str, int]], start: int, indent: int) -> Tuple[Any, int]:
    """Parse either a YAML list or mapping block starting at tokens[start]."""
    if start >= len(tokens):
        return None, start
    return _parse_list(tokens, start, indent) if tokens[start][1].startswith("-") else _parse_mapping(tokens, start, indent)


# Parse YAML strictly, raising ValueError on any syntax error
def load_yaml_strict(text: str) -> Any:
    """Validate and parse YAML text into Python objects, raising ValueError on malformed YAML."""
    errors = validate_yaml_syntax(text)
    if errors:
        raise ValueError("; ".join(errors))
    if _pyyaml is not None:
        return _pyyaml.safe_load(text)
    tokens = _tokenize_lines(text)
    return _parse_block(tokens, 0, tokens[0][0])[0] if tokens else None
