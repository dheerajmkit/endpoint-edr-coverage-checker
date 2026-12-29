# endpoint-edr-coverage-checker

Reads a CSV export of endpoints and produces an EDR agent coverage
report: unenrolled hosts, stale sensors (unseen 7+ days), and policy
gaps, with per-OS and per-department breakdowns and a prioritized
remediation list.

This is a **personal portfolio project** exploring endpoint-security
reporting and security automation. It is a learning exercise, not a
production tool, and it has never been deployed at any employer.

## Quickstart

No dependencies to install — the standard library is all you need:

```bash
python3 run.py samples/endpoints-sample.csv
```

Input CSV columns:

`hostname`, `os`, `department`, `agent_version`, `last_seen`,
`policy_applied`, `sensor_health`

- `agent_version`: the installed EDR sensor version, e.g. `7.4.2`, or
  empty when no sensor is installed (the host is unenrolled)
- `last_seen`: `YYYY-MM-DD`, or empty when the host was never seen
- `policy_applied`: the sensor policy name, e.g. `standard`, or empty
  when no policy is applied to the host
- `sensor_health`: `healthy`, `degraded`, `offline`, or empty

The exit code is `1` when unenrolled hosts or stale critical hosts are
found and `0` otherwise, so the report can gate a review workflow.

## What it reports (day 1)

- Overall EDR sensor enrollment percentage
- Per-OS and per-department coverage breakdowns
- Unenrolled hosts (no sensor installed)
- Stale sensors (enrolled hosts unseen for 7+ days)
- Stale critical hosts (IT, Security, DevOps, or `srv-` servers)
- Policy gaps (enrolled hosts with no sensor policy applied)
- A prioritized remediation list (critical + unenrolled first)

"Critical" here is a documented heuristic for the sample dataset:
departments `IT`, `Security`, `DevOps`, plus `srv-` servers. A real
deployment would source criticality from the asset inventory or CMDB
itself.

## Layout

```
run.py                  # CLI: python3 run.py <endpoints.csv>
edr/
  __init__.py
  loader.py             # CSV loading into stable endpoint dicts
  coverage.py           # enrollment math, staleness, policy gaps
  report.py             # plain-text report rendering
samples/
  endpoints-sample.csv  # 20 realistic fake endpoints across 8 departments
```

## Roadmap

- **Day 2:** sensor-version policy checks (minimum version per OS),
  per-host risk scoring, richer per-department breakdowns, and JSON
  output (`--json`).
- **Day 3:** pytest unit tests, usage docs, and a sample remediation
  playbook.
