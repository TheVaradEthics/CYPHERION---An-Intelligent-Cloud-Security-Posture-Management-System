"""Compliance assessment: totals computed from ComplianceControl rows +
open findings, per framework.

A control is:
- compliant: at least one mapped rule was evaluated (ScanResult rows exist)
  AND no OPEN finding exists for any mapped rule ID.
- non_compliant: a mapped rule was evaluated AND an open finding maps to it.
- not_evaluated: none of its mapped rules has been evaluated yet (no scan
  ran). It counts as neither passed nor failed — coverage reports it.
- not_applicable: only when the stored status says so.

Coverage = share of controls whose mapped rules were actually evaluated.
compliance_pct = passed / (passed + failed); 0.0 when nothing was assessed.
"""
from __future__ import annotations

from sqlalchemy.orm import Session

from app.compliance.mappings import mappings_for
from app.models.models import ComplianceControl, ComplianceFramework, ScanResult, SecurityFinding


def compute_assessment(db: Session, framework: str) -> dict:
    fw = db.query(ComplianceFramework).filter(ComplianceFramework.name == framework).first()
    if fw is None:
        return {"framework": framework, "total": 0, "passed": 0, "failed": 0,
                "not_applicable": 0, "not_evaluated": 0,
                "coverage": 0.0, "compliance_pct": 0.0, "controls": []}
    controls = db.query(ComplianceControl).filter(
        ComplianceControl.framework_id == fw.id).order_by(ComplianceControl.id).all()
    mapping = mappings_for(framework)
    open_rule_ids = {row[0] for row in db.query(SecurityFinding.rule_id).filter(
        SecurityFinding.status == "open").distinct()}
    evaluated_rule_ids = {row[0] for row in db.query(ScanResult.rule_id).distinct()}

    total = len(controls)
    passed = failed = not_applicable = not_evaluated = 0
    detail = []
    for c in controls:
        rule_ids = list(mapping.get(c.control_id, {}).get("rule_ids", []))
        if c.rule_id and c.rule_id not in rule_ids:
            rule_ids.append(c.rule_id)
        evaluated = any(r in evaluated_rule_ids for r in rule_ids)
        if c.status == "not_applicable":
            not_applicable += 1
            status = "not_applicable"
        elif not evaluated:
            not_evaluated += 1
            status = "not_evaluated"
        elif any(r in open_rule_ids for r in rule_ids):
            failed += 1
            status = "non_compliant"
        else:
            passed += 1
            status = "compliant"
        detail.append({"control_id": c.control_id, "title": c.title,
                       "status": status, "severity": c.severity,
                       "rule_ids": rule_ids,
                       "verified": mapping.get(c.control_id, {}).get("verified", False)})
    assessed = passed + failed
    compliance_pct = round(100 * passed / assessed, 2) if assessed else 0.0
    coverage = round(100 * (total - not_applicable - not_evaluated) / total, 2) if total else 0.0
    return {"framework": framework, "version": fw.version, "total": total,
            "passed": passed, "failed": failed, "not_applicable": not_applicable,
            "not_evaluated": not_evaluated, "coverage": coverage,
            "compliance_pct": compliance_pct, "controls": detail}
