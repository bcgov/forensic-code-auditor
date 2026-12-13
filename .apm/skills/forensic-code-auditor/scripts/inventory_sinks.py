#!/usr/bin/env python3
"""Create the same bounded operation candidate inventory used by graph reconciliation.

Key Input Dependencies:
    - TARGET source root directory (--source-root)
    - WORKSPACE evidence root (--evidence-root) and output path (--output)
    - scripts/build_operation_graph.py

Usage:
    python3 scripts/inventory_sinks.py --source-root TARGET --evidence-root WORKSPACE --output WORKSPACE/operations.json

Index:
    main (imported from build_operation_graph)
"""

from build_operation_graph import main

if __name__ == "__main__":
    main()
