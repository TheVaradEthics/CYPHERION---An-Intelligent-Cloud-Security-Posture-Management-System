"""Remediation: list actions, approve (analyst+), execute.

Execute is DEMO-ONLY and SIMULATED: it marks the action executed_simulated
and audit-logs it. Live-mode findings return 409 — nothing is ever executed
against real AWS from this endpoint without an explicit approval flow +
worker, which does not exist yet.
"""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.deps import get_db
from app.core.security import get_current_user, require_role
from app.models.models import AuditLog, RemediationAction, SecurityFinding, User
from app.remediation.templates import approval_workflow, remediation_detail
from app.schemas.schemas import RemediationActionResponse

router = APIRouter(prefix="/remediation", tags=["remediation"])


def _audit(db, user_id, action, entity_id, details):
    db.add(AuditLog(user_id=user_id, action=action, entity_type="remediation_action",
                    entity_id=entity_id, details=details))


@router.get("", response_model=list[RemediationActionResponse])
def list_remediation(status: str | None = None, db: Session = Depends(get_db),
                     current_user: User = Depends(get_current_user)):
    q = db.query(RemediationAction)
    if status:
        q = q.filter(RemediationAction.status == status)
    return q.order_by(RemediationAction.id.desc()).all()


@router.get("/templates/{rule_id}", response_model=dict)
def get_remediation_template(rule_id: str, db: Session = Depends(get_db),
                             current_user: User = Depends(get_current_user)):
    """Full remediation packet for one rule: steps, CLI, Terraform (or the
    reason Terraform cannot express it), and rollback guidance."""
    detail = remediation_detail(rule_id)
    if not detail.get("found"):
        raise HTTPException(status_code=404, detail=f"Rule {rule_id} not found")
    return detail


@router.post("/{finding_id}/approve", response_model=RemediationActionResponse, status_code=201)
def approve_remediation(finding_id: int, db: Session = Depends(get_db),
                        current_user: User = Depends(require_role("analyst"))):
    finding = db.query(SecurityFinding).filter(SecurityFinding.id == finding_id).first()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    action = RemediationAction(
        finding_id=finding.id, action_type=finding.remediation.get("steps", ["remediate"])[0][:100]
        if isinstance(finding.remediation, dict) else "remediate",
        status="approved", executed_by=current_user.id,
        details={"rule_id": finding.rule_id, "remediation": finding.remediation},
        mode=finding.mode, result="Approved by " + (current_user.email or "user"),
    )
    db.add(action)
    db.commit()
    db.refresh(action)
    _audit(db, current_user.id, "remediation.approve", action.id, {"finding_id": finding_id})
    db.commit()
    return action


@router.post("/{finding_id}/execute", response_model=RemediationActionResponse)
def execute_remediation(finding_id: int, db: Session = Depends(get_db),
                        current_user: User = Depends(require_role("analyst"))):
    finding = db.query(SecurityFinding).filter(SecurityFinding.id == finding_id).first()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    decision = approval_workflow({"mode": finding.mode}, approver_role=current_user.role)
    if not decision["allowed"]:
        raise HTTPException(status_code=409, detail=decision["reason"])
    action = db.query(RemediationAction).filter(
        RemediationAction.finding_id == finding_id,
        RemediationAction.status == "approved").order_by(RemediationAction.id.desc()).first()
    if not action:
        action = RemediationAction(
            finding_id=finding.id, action_type="remediate", status="approved",
            executed_by=current_user.id, details={"rule_id": finding.rule_id},
            mode="demo")
        db.add(action)
        db.flush()
    action.status = "executed_simulated"
    action.executed_by = current_user.id
    action.result = ("SIMULATED execution (demo mode): no real AWS change was made. "
                     "Steps that would run: " + "; ".join(
                         (finding.remediation or {}).get("steps", []) or ["(none recorded)"]))
    db.commit()
    db.refresh(action)
    _audit(db, current_user.id, "remediation.execute_simulated", action.id,
           {"finding_id": finding_id, "simulated": True})
    db.commit()
    return action
