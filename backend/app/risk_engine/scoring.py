"""Risk engine — explainable scoring on top of app/services/risk.py.

Canonical formula (single source of truth lives in app/services/risk.py;
this module extends it, never duplicates it):
    penalty = sum over OPEN findings of SEVERITY_WEIGHTS[severity]
              (critical=10, high=5, medium=2, low=1)
    score   = max(0, 100 - 100 * penalty / (penalty + 50))
Empty finding set -> 100. Bounded in [0, 100], strictly decreasing in
penalty. Demo and live scans both use these functions.

Explainability: every RiskAssessment row stores factors
{severity, exposure, asset_importance, impact, exploitability} plus a
human-readable "explanation" string inside the same factors JSON (the
RiskAssessment table has no separate explanation column).
"""
from __future__ import annotations

from app.services.risk import (
    FINDING_RISK_SCORES,
    compute_security_score,
    finding_risk_score,
)
from app.services.rule_catalog import SEVERITY_WEIGHTS

__all__ = [
    "compute_security_score",
    "finding_risk_score",
    "FINDING_RISK_SCORES",
    "SEVERITY_WEIGHTS",
    "resource_risk_score",
    "account_score",
    "explain_finding",
    "explain_resource",
]

EXPOSURE_LABELS = {"high": 1.0, "medium": 0.6, "low": 0.3}
ASSET_IMPORTANCE_LABELS = {"high": 1.0, "medium": 0.6, "low": 0.3}


def _severity_of(finding) -> str:
    if isinstance(finding, dict):
        return str(finding.get("severity", "low")).lower()
    return str(getattr(finding, "severity", "low")).lower()


def _evidence_of(finding) -> dict:
    if isinstance(finding, dict):
        return finding.get("evidence") or {}
    return getattr(finding, "evidence", None) or {}


def _config_of(resource) -> dict:
    if resource is None:
        return {}
    if isinstance(resource, dict):
        return resource.get("config") or {}
    return getattr(resource, "config", None) or {}


def _tags_of(resource) -> dict:
    if resource is None:
        return {}
    if isinstance(resource, dict):
        return resource.get("tags") or {}
    return getattr(resource, "tags", None) or {}


def exposure_of(finding, resource=None) -> str:
    """How reachable the issue is: high if internet-exposed (public bucket,
    0.0.0.0/0 ingress, public RDS/URL), medium if network-reachable but not
    public, low if internal-only (encryption, logging, rotation)."""
    evidence = _evidence_of(finding)
    config = _config_of(resource)
    rule_id = finding.get("rule_id") if isinstance(finding, dict) else getattr(finding, "rule_id", "")
    public_signals = (
        evidence.get("public") is True or config.get("public") is True
        or evidence.get("cidr") == "0.0.0.0/0"
        or evidence.get("auth_type") == "NONE"
        or str(rule_id) in ("CYP-S3-001", "CYP-S3-006", "CYP-EC2-001", "CYP-EC2-002",
                            "CYP-EC2-004", "CYP-RDS-001", "CYP-LAMBDA-002"))
    if public_signals:
        return "high"
    if _severity_of(finding) in ("critical", "high"):
        return "medium"
    return "low"


def asset_importance_of(resource) -> str:
    """Production assets matter most; staging/test less so."""
    tags = _tags_of(resource)
    name = ""
    if isinstance(resource, dict):
        name = str(resource.get("name", ""))
    elif resource is not None:
        name = str(getattr(resource, "name", ""))
    env = str(tags.get("env", "")).lower()
    if env == "prod" or name.startswith("prod"):
        return "high"
    if env == "staging" or name.startswith("staging"):
        return "medium"
    return "low"


def explain_finding(finding, resource=None) -> dict:
    """Explain one finding: factors + a human-readable explanation string.

    Returns {"factors": {...}, "explanation": str, "score": float}.
    factors = {severity, exposure, asset_importance, impact, exploitability,
               severity_weight, rule_id, service, explanation}.
    impact/exploitability are 0..1 derived values: impact follows severity,
    exploitability follows exposure.
    """
    severity = _severity_of(finding)
    exposure = exposure_of(finding, resource)
    importance = asset_importance_of(resource)
    impact = {"critical": 1.0, "high": 0.75, "medium": 0.5, "low": 0.25}.get(severity, 0.25)
    exploitability = EXPOSURE_LABELS[exposure]
    score = finding_risk_score(severity)
    rule_id = finding.get("rule_id") if isinstance(finding, dict) else getattr(finding, "rule_id", "")
    service = finding.get("service") if isinstance(finding, dict) else getattr(finding, "service", "")
    name = ""
    if isinstance(resource, dict):
        name = str(resource.get("name", ""))
    elif resource is not None:
        name = str(getattr(resource, "name", ""))
    explanation = (
        f"{rule_id} is a {severity} finding on {name or 'this resource'} ({service}). "
        f"Exposure is {exposure} — "
        + ("the issue is reachable from the internet, so an attacker can attempt it directly. "
           if exposure == "high" else
           "the issue is not directly internet-reachable, but it weakens the account's defences. "
           if exposure == "medium" else
           "the issue is internal-only, so it matters for defence in depth rather than direct attack. ")
        + f"Asset importance is {importance} and the estimated impact is {impact:.2f} "
        f"(exploitability {exploitability:.2f}), giving a finding risk score of {score:.0f}/100."
    )
    factors = {
        "severity": severity,
        "severity_weight": SEVERITY_WEIGHTS.get(severity, 1),
        "exposure": exposure,
        "asset_importance": importance,
        "impact": impact,
        "exploitability": exploitability,
        "rule_id": rule_id,
        "service": service,
        "explanation": explanation,
    }
    return {"factors": factors, "explanation": explanation, "score": score}


def explain_resource(resource, findings) -> dict:
    """Explain a whole resource: aggregate score + explanation."""
    findings = list(findings)
    score = resource_risk_score(findings)
    worst = max((_severity_of(f) for f in findings),
                key=lambda s: SEVERITY_WEIGHTS.get(s, 1), default=None)
    name = resource.get("name") if isinstance(resource, dict) else getattr(resource, "name", "resource")
    explanation = (
        f"Resource {name} has {len(findings)} open finding(s); "
        f"worst severity is {worst or 'none'}, giving a resource risk score of {score:.1f}/100 "
        f"(0 = riskiest, 100 = clean, using the shared penalty formula)."
        if findings else
        f"Resource {name} has no open findings, so its risk score is 100/100."
    )
    return {"score": score, "explanation": explanation,
            "findings_count": len(findings), "worst_severity": worst}


def resource_risk_score(findings) -> float:
    """Risk score for one resource (0..100, 100 = clean).

    Uses the shared account formula over that resource's open findings, so a
    resource's score is directly comparable to the account score.
    """
    return compute_security_score(list(findings))


def account_score(findings) -> dict:
    """Aggregate account posture from open findings.

    Returns {"score", "penalty", "findings_count", "by_severity",
             "explanation"}. Score uses the canonical formula in
    app/services/risk.py (100 with no findings, bounded 0..100).
    """
    findings = list(findings)
    penalty = sum(SEVERITY_WEIGHTS.get(_severity_of(f), 1) for f in findings)
    score = compute_security_score(findings)
    by_severity: dict[str, int] = {}
    for f in findings:
        sev = _severity_of(f)
        by_severity[sev] = by_severity.get(sev, 0) + 1
    explanation = (
        f"Account score {score:.1f}/100 from {len(findings)} open finding(s) "
        f"(penalty {penalty}: critical x10, high x5, medium x2, low x1). "
        f"Formula: score = max(0, 100 - 100*penalty/(penalty+50))."
    )
    return {"score": score, "penalty": penalty, "findings_count": len(findings),
            "by_severity": by_severity, "explanation": explanation}
