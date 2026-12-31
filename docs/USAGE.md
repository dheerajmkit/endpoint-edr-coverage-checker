# Usage guide

endpoint-edr-coverage-checker is a personal portfolio project: an EDR
agent coverage reporter in pure Python 3 (standard library only). It
has never been deployed at any employer — it exists to demonstrate
endpoint-security reporting and security-automation skills.

## Install

Nothing to install beyond Python 3. Clone the repo and run from its root:

```bash
git clone https://github.com/dheerajmkit/endpoint-edr-coverage-checker.git
cd endpoint-edr-coverage-checker
```

## Input format

A CSV export with these columns:

```
hostname,os,department,agent_version,last_seen,policy_applied,sensor_health
```

- `agent_version`: the installed EDR sensor version, e.g. `7.4.2`, or
  empty when no sensor is installed (the host is unenrolled)
- `last_seen`: `YYYY-MM-DD`, or empty when the host was never seen
- `policy_applied`: the sensor policy name, e.g. `standard`, or empty
  when no policy is applied to the host
- `sensor_health`: `healthy`, `degraded`, `offline`, or empty

## Basic report

```bash
python3 run.py samples/endpoints-sample.csv
```

Exit code `1` means unenrolled hosts or stale critical hosts were
found; `0` means none. The report shows overall and per-OS /
per-department enrollment, unenrolled hosts, stale sensors, stale
critical hosts, outdated sensors, policy gaps, and a prioritized
remediation list, followed by per-host risk scores.

## JSON mode

For piping into other tools:

```bash
python3 run.py --json samples/endpoints-sample.csv > report.json
```

The JSON payload contains `summary`, `operating_systems`,
`departments`, `unenrolled`, `stale`, `stale_critical`, `outdated`,
`policy_gaps`, `remediation`, and `risk_scores`.

## Staleness

An enrolled host is stale when it was last seen 7+ days ago (or never
seen). The threshold is `STALE_DAYS` in `edr/coverage.py`. Unenrolled
hosts are not counted as stale — they already appear in the unenrolled
list, so the categories stay disjoint.

## Sensor-version policy

Each OS has a minimum sensor version, defined in
`MINIMUM_VERSIONS` in `edr/versions.py`:

| OS | Minimum version |
| -- | --------------- |
| Windows 11 | 7.4.0 |
| Windows 10 | 7.4.0 |
| macOS 15 | 7.3.0 |
| Ubuntu 24.04 | 7.2.0 |
| RHEL 9 | 7.2.0 |

Versions compare as integer tuples, so `7.10.0` correctly sorts above
`7.4.2`. Operating systems without a defined minimum are never flagged
as outdated, and unenrolled hosts have no version to judge. Edit
`MINIMUM_VERSIONS` to match your policy.

## Risk scoring

| Severity | Meaning | Score |
| -------- | ------- | ----- |
| critical | critical host unenrolled, or critical host stale | 100 |
| high | unenrolled host, or critical host outdated / policy gap | 75 |
| medium | stale sensor, or outdated sensor | 50 |
| low | policy gap, or degraded sensor health | 25 |
| ok | enrolled, current, seen recently, policy applied, healthy | 0 |

"Critical" is a heuristic for the sample dataset (IT, Security, DevOps
departments plus `srv-` servers). Point it at a real asset inventory
by adjusting `CRITICAL_DEPARTMENTS` in `edr/coverage.py`.

## Remediation playbook

See `examples/remediation-playbook.md` for a sample step-by-step
workflow built on the report output.

## Tests

```bash
python3 -m pytest tests/ -v
```
