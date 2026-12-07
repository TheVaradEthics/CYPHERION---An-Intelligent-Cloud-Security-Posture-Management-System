"""Shared risk-score formula (single source of truth for /risk and /dashboard).

Formula (explainable, bounded 0-100):
    penalty = sum over OPEN findings of SEVERITY_WEIGHTS[severity]
              (critical=10, high=5, medium=2, low=1)
    score   = max(0, 100 - 100 * penalty / (penalty + 50))

An empty finding set scores 100. The penalty saturates: each additional
finding matters less than the last, so the score can never go negative and
never collapses to 0 from a handful of findings. Equivalent formulations
must keep these properties: 100 with no findings, strictly decreasing in
penalty, bounded in [0, 100].
"""
from app.services.rule_catalog import SEVERITY_WEIGHTS

FINDING_RISK_SCORES = {"critical": 90.0, "high": 70.0, "medium": 45.0, "low": 20.0}


def compute_security_score(open_findings) -> float:
    """open_findings: iterable of objects/dicts with a .severity / ['severity']."""
    penalty = 0
    for f in open_findings:
        sev = f.severity if hasattr(f, "severity") else f.get("severity")
        penalty += SEVERITY_WEIGHTS.get(str(sev).lower(), 1)
    if penalty == 0:
        return 100.0
    return round(max(0.0, 100 - 100 * penalty / (penalty + 50)), 2)


def finding_risk_score(severity: str) -> float:
    return FINDING_RISK_SCORES.get(str(severity).lower(), 20.0)
