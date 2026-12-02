#!/usr/bin/env python3
"""Print the finding count from a scanner JSON output file; exit non-zero on error."""
import json
import sys


def main():
    if len(sys.argv) < 2:
        print("usage: _count_findings.py <json_file>", file=sys.stderr)
        sys.exit(2)
    path = sys.argv[1]
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, list):
            print(len(data))
            return
        if not isinstance(data, dict):
            raise ValueError("top-level JSON value is not a list or object")
        items = data.get("findings", data.get("results", []))
        if not isinstance(items, list):
            raise ValueError("findings/results field is not a list")
        print(len(items))
    except Exception as exc:
        print(f"invalid scanner JSON ({path}): {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
