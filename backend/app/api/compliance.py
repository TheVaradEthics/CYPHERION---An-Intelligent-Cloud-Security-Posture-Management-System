"""Compliance — aggregates from ComplianceControl rows in the DB."""
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.compliance.assessment import compute_assessment
from app.core.deps import get_db
from app.core.security import get_current_user
from app.models.models import ComplianceControl, ComplianceFramework, User
from app.schemas.schemas import ComplianceControlResponse, ComplianceFrameworkResponse

router = APIRouter(prefix="/compliance", tags=["compliance"])


@router.get("", response_model=dict)
def compliance_overview(framework: str = Query("CIS", pattern=r"^(CIS|NIST|ISO27001)$"),
                        db: Session = Depends(get_db),
                        current_user: User = Depends(get_current_user)):
    fw = db.query(ComplianceFramework).filter(ComplianceFramework.name == framework).first()
    if not fw:
        raise HTTPException(status_code=404, detail=f"Framework {framework} not seeded")
    controls = db.query(ComplianceControl).filter(ComplianceControl.framework_id == fw.id).all()
    total = len(controls)
    compliant = sum(1 for c in controls if c.status == "compliant")
    pct = round(100 * compliant / total, 2) if total else 0.0
    by_status: dict[str, int] = {}
    for c in controls:
        by_status[c.status] = by_status.get(c.status, 0) + 1
    # Assessment computed from findings + evaluation coverage (additive keys;
    # the stored-status keys above keep the original contract).
    assessment = compute_assessment(db, framework)
    return {
        "framework": framework, "version": fw.version, "total_controls": total,
        "compliant": compliant, "compliance_pct": pct, "by_status": by_status,
        "controls": [ComplianceControlResponse.model_validate(c) for c in controls],
        "passed": assessment["passed"], "failed": assessment["failed"],
        "not_applicable": assessment["not_applicable"],
        "not_evaluated": assessment["not_evaluated"],
        "coverage": assessment["coverage"],
        "assessment_compliance_pct": assessment["compliance_pct"],
    }


@router.get("/frameworks", response_model=list[ComplianceFrameworkResponse])
def list_frameworks(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    return db.query(ComplianceFramework).order_by(ComplianceFramework.id).all()


@router.get("/controls", response_model=list[ComplianceControlResponse])
def list_controls(framework: str | None = Query(None), status: str | None = Query(None),
                  db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    q = db.query(ComplianceControl)
    if framework:
        fw = db.query(ComplianceFramework).filter(ComplianceFramework.name == framework).first()
        if not fw:
            raise HTTPException(status_code=404, detail=f"Framework {framework} not found")
        q = q.filter(ComplianceControl.framework_id == fw.id)
    if status:
        q = q.filter(ComplianceControl.status == status)
    return q.order_by(ComplianceControl.id).all()
