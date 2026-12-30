"""Per-host risk scoring for EDR coverage gaps.

Severity ladder (highest first):
    critical — critical host unenrolled, or critical host stale
    high     — unenrolled host, or critical host running an outdated
               sensor, or critical host with a policy gap
    medium   — stale sensor, or outdated sensor
    low      — policy gap, or degraded sensor health
    ok       — enrolled, current version, seen recently, policy
               applied, healthy sensor

The severity comes from the single worst finding; the reasons list
collects every finding that applies to the host.
"""
from .coverage import is_critical, is_enrolled, is_stale, has_policy_gap
from .versions import is_outdated

SEVERITIES = ("critical", "high", "medium", "low", "ok")

SCORES = {"critical": 100, "high": 75, "medium": 50, "low": 25, "ok": 0}


def score_endpoint(endpoint, today=None):
    """Return a (score, severity, reasons) tuple for one endpoint."""
    reasons = []
    if is_critical(endpoint):
        reasons.append("critical host")
    if not is_enrolled(endpoint):
        reasons.append("no EDR sensor installed")
        severity = "critical" if is_critical(endpoint) else "high"
    else:
        stale = is_stale(endpoint, today)
        outdated = is_outdated(endpoint)
        gap = has_policy_gap(endpoint)
        degraded = endpoint["sensor_health"] == "degraded"
        if stale:
            reasons.append("sensor stale (unseen 7+ days)")
        if outdated:
            reasons.append(
                f"outdated sensor version {endpoint['agent_version']}")
        if gap:
            reasons.append("no sensor policy applied")
        if degraded:
            reasons.append("degraded sensor health")
        if stale:
            severity = "critical" if is_critical(endpoint) else "medium"
        elif outdated:
            severity = "high" if is_critical(endpoint) else "medium"
        elif gap:
            severity = "high" if is_critical(endpoint) else "low"
        elif degraded:
            severity = "low"
        else:
            severity = "ok"
    return SCORES[severity], severity, reasons


def score_endpoints(endpoints, today=None):
    """Score every endpoint; returns dicts sorted by score, then hostname."""
    scored = []
    for endpoint in endpoints:
        score, severity, reasons = score_endpoint(endpoint, today)
        scored.append({
            "hostname": endpoint["hostname"],
            "os": endpoint["os"],
            "department": endpoint["department"],
            "score": score,
            "severity": severity,
            "reasons": reasons,
        })
    scored.sort(key=lambda item: (-item["score"], item["hostname"]))
    return scored


def severity_counts(scored):
    """Count scored endpoints per severity band."""
    counts = {sev: 0 for sev in SEVERITIES}
    for item in scored:
        counts[item["severity"]] += 1
    return counts
