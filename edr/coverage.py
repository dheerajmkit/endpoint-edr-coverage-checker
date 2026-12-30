"""EDR coverage math: enrollment rates, staleness, policy gaps.

"Critical" is a documented heuristic for the sample dataset: the
departments IT, Security and DevOps, plus hostnames starting with
"srv-". A real deployment would source criticality from the asset
inventory or CMDB itself.
"""
from datetime import date

from .versions import is_outdated

CRITICAL_DEPARTMENTS = {"IT", "Security", "DevOps"}

STALE_DAYS = 7


def is_enrolled(endpoint):
    """True when an EDR sensor version is recorded for the host."""
    return bool(endpoint["agent_version"])


def is_critical(endpoint):
    """True for hosts in critical departments or srv- servers."""
    return (endpoint["department"] in CRITICAL_DEPARTMENTS
            or endpoint["hostname"].startswith("srv-"))


def _parse_date(raw):
    try:
        year, month, day = (int(part) for part in raw.split("-"))
        return date(year, month, day)
    except (ValueError, AttributeError):
        return None


def is_stale(endpoint, today=None):
    """True when an enrolled host was last seen 7+ days ago (or never).

    Unenrolled hosts are not counted as stale here: they already appear
    in the unenrolled list, so keeping the categories disjoint avoids
    double-counting the same host in two findings.
    """
    if not is_enrolled(endpoint):
        return False
    today = today or date.today()
    last = _parse_date(endpoint["last_seen"])
    if last is None:
        return True  # enrolled but never seen: treat as stale
    return (today - last).days >= STALE_DAYS


def has_policy_gap(endpoint):
    """True when an enrolled host has no sensor policy applied."""
    return is_enrolled(endpoint) and not endpoint["policy_applied"]


def _pct(part, whole):
    return round(100.0 * part / whole, 1) if whole else 0.0


def _breakdown(endpoints, key, today):
    """Per-group counts: total, enrolled, unenrolled, stale, outdated,
    policy gaps, and degraded sensors."""
    groups = {}
    for endpoint in endpoints:
        entry = groups.setdefault(
            endpoint[key],
            {"total": 0, "enrolled": 0, "unenrolled": 0, "stale": 0,
             "outdated": 0, "policy_gaps": 0, "degraded": 0})
        entry["total"] += 1
        if is_enrolled(endpoint):
            entry["enrolled"] += 1
        else:
            entry["unenrolled"] += 1
        if is_stale(endpoint, today):
            entry["stale"] += 1
        if is_outdated(endpoint):
            entry["outdated"] += 1
        if has_policy_gap(endpoint):
            entry["policy_gaps"] += 1
        if endpoint["sensor_health"] == "degraded":
            entry["degraded"] += 1
    for entry in groups.values():
        entry["enrollment_pct"] = _pct(entry["enrolled"], entry["total"])
    return groups


def compute_coverage(endpoints, today=None):
    """Return coverage stats overall, per OS, and per department."""
    today = today or date.today()
    enrolled = [e for e in endpoints if is_enrolled(e)]
    stats = {
        "total": len(endpoints),
        "enrolled": len(enrolled),
        "enrollment_pct": _pct(len(enrolled), len(endpoints)),
        "unenrolled": sorted(e["hostname"] for e in endpoints
                             if not is_enrolled(e)),
        "stale": sorted(e["hostname"] for e in endpoints
                        if is_stale(e, today)),
        "stale_critical": sorted(
            e["hostname"] for e in endpoints
            if is_critical(e) and is_stale(e, today)),
        "policy_gaps": sorted(e["hostname"] for e in endpoints
                              if has_policy_gap(e)),
        "outdated": sorted(e["hostname"] for e in endpoints
                           if is_outdated(e)),
        "operating_systems": _breakdown(endpoints, "os", today),
        "departments": _breakdown(endpoints, "department", today),
    }
    return stats


def _remediation_priority(endpoint, today):
    if is_critical(endpoint) and not is_enrolled(endpoint):
        return (0, "critical host, no EDR sensor installed")
    if is_critical(endpoint) and is_stale(endpoint, today):
        return (1, "critical host, sensor stale (unseen 7+ days)")
    if not is_enrolled(endpoint):
        return (2, "no EDR sensor installed")
    if is_critical(endpoint) and is_outdated(endpoint):
        return (3, "critical host, outdated sensor version "
                   f"{endpoint['agent_version']}")
    if is_stale(endpoint, today):
        return (4, "sensor stale (unseen 7+ days)")
    if is_outdated(endpoint):
        return (5, "outdated sensor version "
                   f"{endpoint['agent_version']}")
    if has_policy_gap(endpoint):
        return (6, "no sensor policy applied")
    return (7, "covered")


def remediation_list(endpoints, today=None):
    """Prioritized (hostname, reason) remediation list, highest risk first."""
    ranked = []
    for endpoint in endpoints:
        priority, reason = _remediation_priority(endpoint, today)
        if priority < 7:
            ranked.append((priority, endpoint["hostname"], reason))
    ranked.sort()
    return [(hostname, reason) for _, hostname, reason in ranked]
