# Sample EDR remediation playbook

A worked example of turning the checker's output into an action plan.
All hostnames are fictional.

## 1. Generate the report

```bash
python3 run.py --json quarterly-export.csv > edr-report.json
```

## 2. Triage the criticals first

Unenrolled critical hosts and stale critical hosts are the highest
blast radius: a server with no sensor (or one that stopped checking
in) is a blind spot an attacker can live in undetected. For each host
in `unenrolled` and `stale_critical`:

1. Confirm with the host owner (or their manager) whether the host is
   still in service.
2. If decommissioned: remove it from the asset inventory so it stops
   polluting the report.
3. If still in service: install or repair the sensor, confirm the host
   checks in, and verify the correct policy is applied.

## 3. Close the version gap

Hosts in `outdated` are enrolled but running a sensor below the
minimum version for their OS — they may miss newer detections. Push
the sensor update per OS group (the `operating_systems` breakdown
shows which OS fleets lag most), starting with critical hosts, and
re-run the report to confirm the outdated list shrinks.

## 4. Fix policy gaps and degraded sensors

`policy_gaps` hosts are enrolled but running with no policy applied —
they report telemetry but enforce nothing. Assign the right policy
(`strict` for critical hosts, `standard` elsewhere) and re-check.
Degraded sensors usually need a sensor restart or reinstall; treat a
host that stays degraded after a restart as a candidate for rebuild.

## 5. Drive the long tail

`medium` and `low` findings are bulk hygiene work: send the
per-department coverage percentages to each department lead, set a
target date, and re-run the report weekly until enrollment crosses
your policy threshold.

## 6. Re-run and diff

```bash
python3 run.py --json quarterly-export.csv > edr-report-new.json
diff <(python3 -c "import json;print(json.load(open('edr-report.json'))['summary'])") \
     <(python3 -c "import json;print(json.load(open('edr-report-new.json'))['summary'])")
```

Enrollment should only move in one direction.
