# endpoint-edr-coverage-checker

Reads a CSV export of endpoints and produces an EDR agent coverage
report: unenrolled hosts, stale sensors (unseen 7+ days), outdated
sensor versions, and policy gaps, with per-OS and per-department
breakdowns, per-host risk scores, and a prioritized remediation list.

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

Machine-readable output is available with `--json`:

```bash
python3 run.py --json samples/endpoints-sample.csv > report.json
```

## Features

- **Enrollment math** — overall and per-OS / per-department sensor
  enrollment percentages from a plain CSV export.
- **Staleness analysis** — enrolled hosts unseen for 7+ days (or never)
  count as stale, with critical hosts called out separately.
- **Sensor-version policy** — each OS has a minimum sensor version
  (Windows 11/10: `7.4.0`, macOS 15: `7.3.0`, Ubuntu 24.04 / RHEL 9:
  `7.2.0`); hosts below it are listed as outdated.
- **Risk scoring** — every host gets a 0–100 score and a severity band:
  critical host unenrolled or stale is critical, plain unenrolled is
  high, stale or outdated is medium, policy gap or degraded health
  is low.
- **JSON output** (`--json`) with the full stats, remediation list, and
  per-host risk scores for piping into other tools.

## What it reports

- Overall EDR sensor enrollment percentage
- Per-OS and per-department coverage breakdowns (enrolled, stale,
  outdated, unenrolled, policy gaps, degraded)
- Unenrolled hosts (no sensor installed)
- Stale sensors (enrolled hosts unseen for 7+ days)
- Stale critical hosts (IT, Security, DevOps, or `srv-` servers)
- Outdated sensors (below the minimum version for their OS)
- Policy gaps (enrolled hosts with no sensor policy applied)
- A prioritized remediation list (critical + unenrolled first)
- Per-host risk scores with severity counts

"Critical" here is a documented heuristic for the sample dataset:
departments `IT`, `Security`, `DevOps`, plus `srv-` servers. A real
deployment would source criticality from the asset inventory or CMDB
itself.

## Try it

```bash
python3 run.py samples/endpoints-sample.csv        # text report + risk scores
python3 run.py --json samples/endpoints-sample.csv # JSON report
python3 -m pytest tests/ -v                        # unit tests
```

See [docs/USAGE.md](docs/USAGE.md) for the input format, staleness
rules, version policy, and risk-scoring ladder, and
[examples/remediation-playbook.md](examples/remediation-playbook.md) for
a sample remediation workflow.

## Layout

```
run.py                  # CLI: python3 run.py [--json] <endpoints.csv>
edr/
  __init__.py
  loader.py             # CSV loading into stable endpoint dicts
  coverage.py           # enrollment math, staleness, policy gaps
  versions.py           # minimum sensor version per OS, version compare
  scoring.py            # per-host risk scores and severity bands
  report.py             # plain-text and JSON report rendering
samples/
  endpoints-sample.csv  # 20 realistic fake endpoints across 8 departments
tests/                  # pytest unit tests
docs/USAGE.md           # full usage guide
examples/               # sample remediation playbook
```
