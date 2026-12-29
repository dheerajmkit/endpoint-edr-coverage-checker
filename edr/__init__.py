"""endpoint-edr-coverage-checker: EDR coverage analysis from endpoint CSV exports."""

from .loader import load_endpoints
from .coverage import compute_coverage, remediation_list
from .report import to_text

__all__ = ["load_endpoints", "compute_coverage", "remediation_list", "to_text"]
__version__ = "0.1.0"
