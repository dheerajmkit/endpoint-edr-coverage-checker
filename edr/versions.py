"""Sensor-version policy checks: minimum EDR sensor version per OS.

Versions are dotted numeric strings ("7.4.2") compared as integer
tuples, so "7.10.0" correctly sorts above "7.4.2". The minimums below
are a documented policy for the sample dataset — a real deployment
would source them from the sensor vendor's release notes or the
organisation's patch policy. Operating systems not listed here have
no minimum defined and are never flagged as outdated.
"""

MINIMUM_VERSIONS = {
    "Windows 11": "7.4.0",
    "Windows 10": "7.4.0",
    "macOS 15": "7.3.0",
    "Ubuntu 24.04": "7.2.0",
    "RHEL 9": "7.2.0",
}


def parse_version(raw):
    """Parse a dotted version string into a tuple of ints.

    Non-numeric trailing parts (e.g. "7.4.2-rc1") are ignored; an
    empty or unparseable version returns an empty tuple.
    """
    parts = []
    for part in (raw or "").strip().split("."):
        try:
            parts.append(int(part))
        except ValueError:
            break
    return tuple(parts)


def _pad(version, length):
    return version + (0,) * (length - len(version))


def is_outdated(endpoint):
    """True when an enrolled host runs below its OS minimum version.

    Unenrolled hosts have no version to judge, and OSes without a
    defined minimum are never flagged.
    """
    if not endpoint["agent_version"]:
        return False
    minimum = MINIMUM_VERSIONS.get(endpoint["os"])
    if minimum is None:
        return False
    installed = parse_version(endpoint["agent_version"])
    required = parse_version(minimum)
    width = max(len(installed), len(required))
    return _pad(installed, width) < _pad(required, width)


def minimum_version(os_name):
    """Return the minimum sensor version for an OS, or None."""
    return MINIMUM_VERSIONS.get(os_name)
