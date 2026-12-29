#!/usr/bin/env python3
"""CLI entry point: analyze EDR agent coverage from an endpoint CSV export.

Usage:
    python3 run.py samples/endpoints-sample.csv

Exits 1 when unenrolled hosts or stale critical hosts are found,
0 otherwise.
"""
import sys

from edr.loader import load_endpoints
from edr.coverage import compute_coverage, remediation_list
from edr.report import to_text


def main(argv):
    if len(argv) != 2:
        print("usage: python3 run.py <endpoints.csv>", file=sys.stderr)
        return 2
    endpoints = load_endpoints(argv[1])
    stats = compute_coverage(endpoints)
    remediation = remediation_list(endpoints)
    print(to_text(stats, remediation), end="")
    return 1 if stats["unenrolled"] or stats["stale_critical"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
