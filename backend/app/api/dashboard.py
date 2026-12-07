"""Dashboard overview — all figures computed live from the DB."""
from collections import Counter

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.deps import get_db
from app.core.security import get_current_user
from app.models.models import (
    AWSAccount, CloudResource, ComplianceControl, RemediationAction,
    ScanJob, SecurityFinding, User,
)
from app.schemas.schemas import DashboardOverview, ScanJobResponse
from app.services.risk import compute_security_score

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/overview", response_model=DashboardOverview)
def dashboard_overview(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    open_findings = db.query(SecurityFinding).filter(SecurityFinding.status == "open").all()
    all_findings = db.query(SecurityFinding).all()
    score = compute_security_score(open_findings)
    by_severity = dict(Counter(f.severity for f in all_findings))
    by_service = dict(Counter(f.service for f in all_findings))
    controls = db.query(ComplianceControl).all()
    compliant = sum(1 for c in controls if c.status == "compliant")
    compliance_pct = round(100 * compliant / len(controls), 2) if controls else 0.0
    jobs = db.query(ScanJob).order_by(ScanJob.id.desc()).limit(5).all()
    # One point per scan: date + the security score of that scan's own
    # findings (100 when a scan found nothing). The frontend charts
    # `date`/`score`, so both keys must be present.
    posture_history = []
    for j in db.query(ScanJob).order_by(ScanJob.id).all():
        job_findings = db.query(SecurityFinding).filter(
            SecurityFinding.scan_job_id == j.id).all()
        posture_history.append({
            "scan_job_id": j.id,
            "created_at": j.created_at.isoformat() if j.created_at else None,
            "date": j.created_at.date().isoformat() if j.created_at else None,
            "score": compute_security_score(job_findings),
            "status": j.status, "findings_count": j.findings_count, "mode": j.mode,
        })
    # Top risky resources by summed open-finding risk
    totals: dict[int, float] = {}
    for f in open_findings:
        if f.resource_id:
            totals[f.resource_id] = totals.get(f.resource_id, 0.0) + f.risk_score
    top = []
    for rid, total in sorted(totals.items(), key=lambda kv: -kv[1])[:5]:
        res = db.query(CloudResource).filter(CloudResource.id == rid).first()
        top.append({"id": rid, "resource_id": rid, "name": res.name if res else str(rid),
                    "service": res.service if res else "AWS", "risk_score": total})
    actions = db.query(RemediationAction).all()
    executed = sum(1 for a in actions if a.status in ("executed_simulated", "executed"))
    remediation_progress = {
        "total_actions": len(actions),
        "approved": sum(1 for a in actions if a.status == "approved"),
        "executed_simulated": sum(1 for a in actions if a.status == "executed_simulated"),
        "executed": sum(1 for a in actions if a.status == "executed"),
        "resolved_findings": sum(1 for f in all_findings if f.status == "resolved"),
    }
    mode = "demo" if db.query(AWSAccount).filter(AWSAccount.mode == "demo").first() else "live"
    scan_responses = []
    for j in jobs:
        resp = ScanJobResponse.model_validate(j)
        acc = db.query(AWSAccount).filter(AWSAccount.id == j.account_id).first()
        resp.account_name = acc.name if acc else f"AWS Account #{j.account_id}"
        scan_responses.append(resp)
    return DashboardOverview(
        security_score=score,
        accounts_count=db.query(AWSAccount).count(),
        assets_count=db.query(CloudResource).count(),
        findings_count=len(all_findings),
        critical_count=sum(1 for f in all_findings if f.severity == "critical" and f.status == "open"),
        compliance_pct=compliance_pct,
        findings_by_severity=by_severity,
        findings_by_service=by_service,
        posture_history=posture_history,
        recent_scans=scan_responses,
        top_risky_resources=top,
        remediation_progress=remediation_progress,
        mode=mode,
    )
