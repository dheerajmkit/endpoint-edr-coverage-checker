#!/usr/bin/env python3
"""CLI entry point: analyze EDR agent coverage from an endpoint CSV export.

Usage:
    python3 run.py [--json] samples/endpoints-sample.csv

Exits 1 when unenrolled hosts or stale critical hosts are found,
0 otherwise.
"""
import sys

from edr.loader import load_endpoints
from edr.coverage import compute_coverage, remediation_list
from edr.report import to_text, to_json
from edr.scoring import score_endpoints, severity_counts


def main(argv):
    flags = [a for a in argv[1:] if a.startswith("-")]
    args = [a for a in argv[1:] if not a.startswith("-")]
    if len(args) != 1 or any(f != "--json" for f in flags):
        print("usage: python3 run.py [--json] <endpoints.csv>",
              file=sys.stderr)
        return 2
    endpoints = load_endpoints(args[0])
    stats = compute_coverage(endpoints)
    remediation = remediation_list(endpoints)
    scored = score_endpoints(endpoints)
    if "--json" in flags:
        print(to_json(stats, remediation, scored), end="")
    else:
        print(to_text(stats, remediation), end="")
        print("## Risk scores")
        for item in scored:
            if item["severity"] == "ok":
                continue
            reasons = "; ".join(item["reasons"])
            print(f"- {item['hostname']} [{item['severity']}] "
                  f"score={item['score']} — {reasons}")
        counts = severity_counts(scored)
        summary = ", ".join(f"{sev}: {counts[sev]}" for sev in counts)
        print(f"\nSeverity counts — {summary}")
    return 1 if stats["unenrolled"] or stats["stale_critical"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
