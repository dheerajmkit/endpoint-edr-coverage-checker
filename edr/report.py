"""Plain-text and JSON EDR coverage report rendering."""
import json


def _breakdown_lines(title, groups):
    lines = [title]
    for name in sorted(groups):
        entry = groups[name]
        lines.append(
            f"- {name}: {entry['enrolled']}/{entry['total']} enrolled "
            f"({entry['enrollment_pct']}%), {entry['stale']} stale, "
            f"{entry['outdated']} outdated, {entry['unenrolled']} "
            f"unenrolled, {entry['policy_gaps']} policy gaps, "
            f"{entry['degraded']} degraded")
    return lines


def to_text(stats, remediation):
    """Render the coverage stats and remediation list as plain text."""
    lines = ["# EDR coverage report", ""]
    lines.append(f"Endpoints analyzed : {stats['total']}")
    lines.append(
        f"Sensor enrolled    : {stats['enrolled']} "
        f"({stats['enrollment_pct']}%)")
    lines.append("")
    lines.extend(_breakdown_lines("## Per-OS coverage",
                                  stats["operating_systems"]))
    lines.append("")
    lines.extend(_breakdown_lines("## Per-department coverage",
                                  stats["departments"]))
    lines.append("")
    lines.append(f"## Unenrolled hosts — {len(stats['unenrolled'])}")
    for name in stats["unenrolled"]:
        lines.append(f"- {name}")
    lines.append("")
    lines.append(f"## Stale sensors (unseen 7+ days) — {len(stats['stale'])}")
    for name in stats["stale"]:
        lines.append(f"- {name}")
    lines.append("")
    lines.append("## Stale critical hosts — "
                 f"{len(stats['stale_critical'])}")
    for name in stats["stale_critical"]:
        lines.append(f"- {name}")
    lines.append("")
    lines.append("## Outdated sensors (below OS minimum version) — "
                 f"{len(stats['outdated'])}")
    for name in stats["outdated"]:
        lines.append(f"- {name}")
    lines.append("")
    lines.append(f"## Policy gaps (no policy applied) — "
                 f"{len(stats['policy_gaps'])}")
    for name in stats["policy_gaps"]:
        lines.append(f"- {name}")
    lines.append("")
    lines.append(f"## Prioritized remediation list — {len(remediation)}")
    for rank, (hostname, reason) in enumerate(remediation, start=1):
        lines.append(f"{rank}. {hostname} — {reason}")
    return "\n".join(lines) + "\n"


def to_json(stats, remediation, scored):
    """Render the full report (stats, remediation, risk scores) as JSON."""
    return json.dumps({
        "summary": {
            "total": stats["total"],
            "enrolled": stats["enrolled"],
            "enrollment_pct": stats["enrollment_pct"],
        },
        "operating_systems": stats["operating_systems"],
        "departments": stats["departments"],
        "unenrolled": stats["unenrolled"],
        "stale": stats["stale"],
        "stale_critical": stats["stale_critical"],
        "outdated": stats["outdated"],
        "policy_gaps": stats["policy_gaps"],
        "remediation": [
            {"hostname": hostname, "reason": reason}
            for hostname, reason in remediation
        ],
        "risk_scores": scored,
    }, indent=2) + "\n"
