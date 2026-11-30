"""Risk rating: likelihood x business impact (CONVENTIONS.md §6). Severity is not risk.

Example: an outdated jQuery XSS on a marketing page (likelihood high, impact low) -> medium;
the same flaw on a checkout page with card data (high, high) -> critical.
"""

from __future__ import annotations

LEVELS = ("low", "medium", "high")

_MATRIX = {
    ("high", "low"): "medium", ("high", "medium"): "high", ("high", "high"): "critical",
    ("medium", "low"): "low", ("medium", "medium"): "medium", ("medium", "high"): "high",
    ("low", "low"): "low", ("low", "medium"): "low", ("low", "high"): "medium",
}

# Phase 1 default: likelihood follows the technical severity. Phase 2 refines it with
# internet exposure, CISA KEV and EPSS (SPEC.md §5).
_LIKELIHOOD_FROM_SEVERITY = {"critical": "high", "high": "high", "medium": "medium", "low": "low", "info": "low"}

# Until the customer sets how critical an asset is, every asset counts as medium impact.
DEFAULT_BUSINESS_IMPACT = "medium"


def risk_rating(likelihood: str, business_impact: str) -> str:
    """Look up the matrix. Example: risk_rating("high", "medium") -> "high"."""
    if likelihood not in LEVELS or business_impact not in LEVELS:
        raise ValueError(f"likelihood and impact must be one of {LEVELS}")
    return _MATRIX[(likelihood, business_impact)]


def default_likelihood(severity: str) -> str:
    """Phase 1 likelihood from severity. Example: "critical" -> "high"."""
    return _LIKELIHOOD_FROM_SEVERITY.get(severity, "low")
