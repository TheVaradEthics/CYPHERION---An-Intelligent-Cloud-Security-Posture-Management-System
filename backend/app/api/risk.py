"""Risk overview — computed live from the DB.

Overall score formula (see app/services/risk.py for the canonical version):
    penalty = sum of severity weights over OPEN findings
              (critical=10, high=5, medium=2, low=1)
    score   = max(0, 100 - 100 * penalty / (penalty + 50))
Empty DB -> 100. Bounded in [0, 100], strictly decreasing in penalty.
"""
from collections import Counter

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.deps import get_db
from app.core.security import get_current_user
from app.models.models import CloudResource, SecurityFinding, User
from app.risk_engine.scoring import account_score, explain_resource, resource_risk_score
from app.services.risk import compute_security_score

router = APIRouter(prefix="/risk", tags=["risk"])


@router.get("/overview", response_model=dict)
def risk_overview(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    open_findings = db.query(SecurityFinding).filter(SecurityFinding.status == "open").all()
    score = compute_security_score(open_findings)
    by_severity = dict(Counter(f.severity for f in open_findings))
    by_service = dict(Counter(f.service for f in open_findings))
    # Top risky resources: sum risk_score of open findings per resource
    resource_scores: dict[int, float] = {}
    for f in open_findings:
        if f.resource_id:
            resource_scores[f.resource_id] = resource_scores.get(f.resource_id, 0.0) + f.risk_score
    top = []
    for rid, total in sorted(resource_scores.items(), key=lambda kv: -kv[1])[:5]:
        res = db.query(CloudResource).filter(CloudResource.id == rid).first()
        top.append({"id": rid, "resource_id": rid, "name": res.name if res else str(rid),
                    "service": res.service if res else "AWS", "risk_score": total})
    return {
        "overall_score": score,
        "open_findings": len(open_findings),
        "findings_by_severity": by_severity,
        "findings_by_service": by_service,
        "top_risky_resources": top,
        "formula": "score = max(0, 100 - 100*penalty/(penalty+50)); penalty = sum of severity weights (critical=10, high=5, medium=2, low=1) over open findings",
        "account": account_score(open_findings),
    }


@router.get("/resource/{resource_id}", response_model=dict)
def resource_risk(resource_id: int, db: Session = Depends(get_db),
                  current_user: User = Depends(get_current_user)):
    """Risk score + explanation for one resource (0..100, 100 = clean)."""
    from fastapi import HTTPException
    res = db.query(CloudResource).filter(CloudResource.id == resource_id).first()
    if not res:
        raise HTTPException(status_code=404, detail="Resource not found")
    findings = db.query(SecurityFinding).filter(
        SecurityFinding.resource_id == resource_id,
        SecurityFinding.status == "open").all()
    explanation = explain_resource(res, findings)
    return {"resource_id": resource_id, "name": res.name, "service": res.service,
            "risk_score": resource_risk_score(findings),
            "open_findings": len(findings),
            "explanation": explanation["explanation"],
            "worst_severity": explanation["worst_severity"]}
