"""Unit tests for the endpoint EDR coverage checker.

Run with:  python3 -m pytest tests/ -v   (from the repo root)
"""
import json
import os
import sys
from datetime import date

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from edr.loader import load_endpoints
from edr.coverage import (compute_coverage, remediation_list, is_critical,
                          is_enrolled, is_stale, has_policy_gap)
from edr.versions import is_outdated, parse_version, minimum_version
from edr.scoring import score_endpoint, score_endpoints, severity_counts
from edr.report import to_text, to_json

SAMPLE = os.path.join(os.path.dirname(__file__), "..",
                      "samples", "endpoints-sample.csv")
TODAY = date(2026, 12, 10)


def _endpoint(**overrides):
    base = {"hostname": "ws-test-001", "os": "Windows 11",
            "department": "Engineering", "agent_version": "7.4.2",
            "last_seen": "2026-12-10", "policy_applied": "standard",
            "sensor_health": "healthy"}
    base.update(overrides)
    return base


def test_loader_reads_sample_csv():
    endpoints = load_endpoints(SAMPLE)
    assert len(endpoints) == 20
    assert endpoints[0]["hostname"] == "ws-eng-001"
    assert endpoints[0]["agent_version"] == "7.4.2"
    assert endpoints[0]["sensor_health"] == "healthy"


def test_loader_rejects_missing_column(tmp_path):
    bad = tmp_path / "bad.csv"
    bad.write_text("hostname,os\nws-test-001,Windows 11\n")
    try:
        load_endpoints(str(bad))
    except ValueError as exc:
        assert "missing required columns" in str(exc)
    else:
        raise AssertionError("expected ValueError")


def test_coverage_enrollment_pct():
    endpoints = load_endpoints(SAMPLE)
    stats = compute_coverage(endpoints, TODAY)
    assert stats["total"] == 20
    assert stats["enrolled"] == 17
    assert stats["enrollment_pct"] == 85.0


def test_unenrolled_detection():
    endpoints = load_endpoints(SAMPLE)
    stats = compute_coverage(endpoints, TODAY)
    assert stats["unenrolled"] == ["lt-hr-002", "ws-eng-003", "ws-it-003"]
    assert not is_enrolled(_endpoint(agent_version=""))
    assert is_enrolled(_endpoint(agent_version="7.4.2"))


def test_stale_detection():
    assert is_stale(_endpoint(last_seen="2026-11-28"), TODAY)
    assert is_stale(_endpoint(last_seen="2026-12-03"), TODAY)
    assert not is_stale(_endpoint(last_seen="2026-12-04"), TODAY)
    assert not is_stale(_endpoint(last_seen="2026-12-10"), TODAY)
    assert is_stale(_endpoint(last_seen=""), TODAY)
    # Unenrolled hosts are reported as unenrolled, not stale.
    assert not is_stale(_endpoint(agent_version="", last_seen="2026-01-01"),
                        TODAY)


def test_stale_critical_hosts():
    endpoints = load_endpoints(SAMPLE)
    stats = compute_coverage(endpoints, TODAY)
    assert stats["stale"] == ["lt-fin-002", "srv-it-002", "ws-dev-002",
                              "ws-sec-002"]
    assert stats["stale_critical"] == ["srv-it-002", "ws-dev-002",
                                       "ws-sec-002"]


def test_policy_gap_detection():
    assert has_policy_gap(_endpoint(policy_applied=""))
    assert not has_policy_gap(_endpoint(policy_applied="standard"))
    assert not has_policy_gap(_endpoint(agent_version="",
                                        policy_applied=""))
    endpoints = load_endpoints(SAMPLE)
    stats = compute_coverage(endpoints, TODAY)
    assert stats["policy_gaps"] == ["ws-sales-002"]


def test_critical_heuristic():
    assert is_critical(_endpoint(department="IT"))
    assert is_critical(_endpoint(department="Security"))
    assert is_critical(_endpoint(hostname="srv-db-001",
                                 department="Finance"))
    assert not is_critical(_endpoint(department="Engineering"))


def test_version_parsing():
    assert parse_version("7.4.2") == (7, 4, 2)
    assert parse_version("7.10.0") > parse_version("7.4.2")
    assert parse_version("") == ()


def test_outdated_detection():
    assert is_outdated(_endpoint(agent_version="7.3.1"))
    assert not is_outdated(_endpoint(agent_version="7.4.0"))
    assert not is_outdated(_endpoint(agent_version="7.10.0"))
    assert not is_outdated(_endpoint(agent_version="7.3.0",
                                     os="macOS 15"))
    assert not is_outdated(_endpoint(agent_version="7.3.5",
                                     os="macOS 15"))
    # No minimum defined for an unknown OS: never flagged.
    assert not is_outdated(_endpoint(agent_version="1.0.0",
                                     os="FreeBSD 14"))
    # Unenrolled hosts have no version to judge.
    assert not is_outdated(_endpoint(agent_version=""))
    assert minimum_version("Windows 11") == "7.4.0"
    assert minimum_version("FreeBSD 14") is None


def test_outdated_list():
    endpoints = load_endpoints(SAMPLE)
    stats = compute_coverage(endpoints, TODAY)
    assert stats["outdated"] == ["lt-fin-002", "srv-it-002", "ws-dev-002",
                                 "ws-eng-002", "ws-legal-002",
                                 "ws-sales-001"]


def test_department_breakdown():
    endpoints = load_endpoints(SAMPLE)
    stats = compute_coverage(endpoints, TODAY)
    hr = stats["departments"]["HR"]
    assert hr["total"] == 2
    assert hr["enrolled"] == 1
    assert hr["unenrolled"] == 1
    assert hr["enrollment_pct"] == 50.0
    it = stats["departments"]["IT"]
    assert it["stale"] == 1
    assert it["outdated"] == 1
    assert it["degraded"] == 1


def test_os_breakdown():
    endpoints = load_endpoints(SAMPLE)
    stats = compute_coverage(endpoints, TODAY)
    win11 = stats["operating_systems"]["Windows 11"]
    assert win11["total"] == 9
    assert win11["enrolled"] == 8
    assert win11["outdated"] == 3


def test_remediation_lists_critical_first():
    endpoints = load_endpoints(SAMPLE)
    remediation = remediation_list(endpoints, TODAY)
    assert remediation[0][0] == "ws-it-003"
    assert "critical host, no EDR sensor" in remediation[0][1]
    assert remediation[1][0] == "srv-it-002"
    assert all(hostname != "ws-eng-001"
               for hostname, _ in remediation)


def test_scoring_severities():
    assert score_endpoint(_endpoint(department="IT", agent_version="",
                                    last_seen=""), TODAY)[1] == "critical"
    assert score_endpoint(_endpoint(department="IT", agent_version="7.1.0",
                                    last_seen="2026-12-10"), TODAY)[1] == "high"
    assert score_endpoint(_endpoint(last_seen="2026-11-01"), TODAY)[1] == "medium"
    assert score_endpoint(_endpoint(agent_version="7.3.1"), TODAY)[1] == "medium"
    assert score_endpoint(_endpoint(policy_applied=""), TODAY)[1] == "low"
    assert score_endpoint(_endpoint(), TODAY)[1] == "ok"


def test_scoring_sorted_by_score():
    endpoints = load_endpoints(SAMPLE)
    scored = score_endpoints(endpoints, TODAY)
    scores = [s["score"] for s in scored]
    assert scores == sorted(scores, reverse=True)
    assert scored[0]["severity"] == "critical"


def test_severity_counts_add_up():
    endpoints = load_endpoints(SAMPLE)
    counts = severity_counts(score_endpoints(endpoints, TODAY))
    assert sum(counts.values()) == 20
    assert counts == {"critical": 4, "high": 2, "medium": 4, "low": 1,
                      "ok": 9}


def test_text_report_sections():
    endpoints = load_endpoints(SAMPLE)
    text = to_text(compute_coverage(endpoints, TODAY),
                   remediation_list(endpoints, TODAY))
    assert "# EDR coverage report" in text
    assert "## Per-OS coverage" in text
    assert "## Per-department coverage" in text
    assert "## Outdated sensors" in text
    assert "## Prioritized remediation list" in text


def test_json_report_parses():
    endpoints = load_endpoints(SAMPLE)
    payload = to_json(compute_coverage(endpoints, TODAY),
                      remediation_list(endpoints, TODAY),
                      score_endpoints(endpoints, TODAY))
    data = json.loads(payload)
    assert data["summary"]["total"] == 20
    assert len(data["risk_scores"]) == 20
    assert len(data["outdated"]) == 6
