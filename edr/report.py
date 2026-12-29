"""Plain-text EDR coverage report rendering."""


def _breakdown_lines(title, groups):
    lines = [title]
    for name in sorted(groups):
        entry = groups[name]
        lines.append(
            f"- {name}: {entry['enrolled']}/{entry['total']} enrolled "
            f"({entry['enrollment_pct']}%), {entry['stale']} stale, "
            f"{entry['unenrolled']} unenrolled, "
            f"{entry['policy_gaps']} policy gaps")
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
    lines.append(f"## Policy gaps (no policy applied) — "
                 f"{len(stats['policy_gaps'])}")
    for name in stats["policy_gaps"]:
        lines.append(f"- {name}")
    lines.append("")
    lines.append(f"## Prioritized remediation list — {len(remediation)}")
    for rank, (hostname, reason) in enumerate(remediation, start=1):
        lines.append(f"{rank}. {hostname} — {reason}")
    return "\n".join(lines) + "\n"
