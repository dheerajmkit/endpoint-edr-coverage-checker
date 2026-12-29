"""Load endpoint exports (CSV) into stable endpoint dicts.

Expected columns:
    hostname, os, department, agent_version, last_seen, policy_applied,
    sensor_health

- ``agent_version``: the installed EDR sensor version, e.g. "7.4.2";
  empty when no sensor is installed (the host is unenrolled)
- ``last_seen``: YYYY-MM-DD, or empty when the host was never seen
- ``policy_applied``: the sensor policy name, e.g. "standard"; empty when
  no policy is applied to the host
- ``sensor_health``: "healthy", "degraded", "offline", or empty
"""
import csv

REQUIRED_COLUMNS = ("hostname", "os", "department", "agent_version",
                    "last_seen", "policy_applied", "sensor_health")


def load_endpoints(path):
    """Read a CSV export and return a list of endpoint dicts."""
    endpoints = []
    with open(path, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        missing = [c for c in REQUIRED_COLUMNS if c not in (reader.fieldnames or [])]
        if missing:
            raise ValueError(
                "CSV is missing required columns: " + ", ".join(missing))
        for lineno, row in enumerate(reader, start=2):
            hostname = (row.get("hostname") or "").strip()
            if not hostname:
                raise ValueError(f"row {lineno}: hostname is required")
            endpoints.append({
                "hostname": hostname,
                "os": (row.get("os") or "").strip() or "Unknown",
                "department": (row.get("department") or "").strip() or "Unknown",
                "agent_version": (row.get("agent_version") or "").strip(),
                "last_seen": (row.get("last_seen") or "").strip(),
                "policy_applied": (row.get("policy_applied") or "").strip(),
                "sensor_health": (row.get("sensor_health") or "").strip().lower(),
            })
    return endpoints
