"""Fail-loud reporting for the per-file scan time budget.

A budget abort used to log to stderr only, so a file padded to blow the
budget came back silently clean. The caller turns these kwargs into a
visible medium scan-incomplete Finding.
"""
import sys


_TITLE = "Scan incomplete: per-file time budget exceeded"


def is_budget_abort(finding):
    return finding.get("category") == "scan-incomplete" and finding.get("title") == _TITLE


def budget_abort(func, scanner, rel_path, idx, total, category, budget):
    print(f"[forensics_core] {func}: per-file budget exceeded ({budget}s) scanning "
          f"{rel_path!r} at line {idx + 1} - aborting remainder of file", file=sys.stderr)
    return dict(
        scanner=scanner, severity="medium", evidence_class="direct",
        title=_TITLE,
        description=(f"Per-file time budget ({budget}s) exceeded scanning {rel_path} "
                     f"at line {idx + 1} of {total} during {category} scan; "
                     f"remaining lines were not scanned."),
        file=rel_path, line=idx + 1, snippet="", category="scan-incomplete")
