"""endpoint-edr-coverage-checker: EDR coverage analysis from endpoint CSV exports."""

from .loader import load_endpoints
from .coverage import compute_coverage, remediation_list
from .report import to_text, to_json
from .scoring import score_endpoints, severity_counts
from .versions import is_outdated, minimum_version

__all__ = ["load_endpoints", "compute_coverage", "remediation_list",
           "to_text", "to_json", "score_endpoints", "severity_counts",
           "is_outdated", "minimum_version"]
__version__ = "0.2.0"
