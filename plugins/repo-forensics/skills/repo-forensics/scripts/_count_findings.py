#!/usr/bin/env python3
"""Print the finding count from a scanner JSON output file (0 on error)."""
import json
import sys


def main():
    if len(sys.argv) < 2:
        print(0)
        return
    try:
        with open(sys.argv[1], "r", encoding="utf-8") as fh:
            data = json.load(fh)
        print(len(data.get("findings", data.get("results", []))))
    except Exception:
        print(0)


if __name__ == "__main__":
    main()
