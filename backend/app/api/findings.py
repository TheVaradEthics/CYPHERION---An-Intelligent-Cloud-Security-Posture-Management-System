"""Finding endpoints: list with filters, get one, update status (analyst+)."""
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.core.deps import get_db
from app.core.security import get_current_user, require_role
from app.models.models import AuditLog, SecurityFinding, User
from app.schemas.schemas import FindingResponse, FindingStatusUpdate, Pagination, paginate

router = APIRouter(prefix="/findings", tags=["findings"])


@router.get("", response_model=dict)
def list_findings(severity: str | None = Query(None), service: str | None = Query(None),
                  status: str | None = Query(None), search: str | None = Query(None),
                  mode: str | None = Query(None), page: int = Query(1, ge=1),
                  page_size: int = Query(20, ge=1, le=100),
                  size: int | None = Query(None, ge=1, le=100),
                  db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    q = db.query(SecurityFinding)
    if severity:
        q = q.filter(SecurityFinding.severity == severity)
    if service:
        q = q.filter(SecurityFinding.service == service)
    if status:
        q = q.filter(SecurityFinding.status == status)
    if mode:
        q = q.filter(SecurityFinding.mode == mode)
    if search:
        q = q.filter(SecurityFinding.title.ilike(f"%{search}%"))
    items, meta = paginate(q.order_by(SecurityFinding.risk_score.desc(), SecurityFinding.id), page, size or page_size)
    return {"items": [FindingResponse.model_validate(i) for i in items], "pagination": meta, "total": meta.total}


@router.get("/{finding_id}", response_model=FindingResponse)
def get_finding(finding_id: int, db: Session = Depends(get_db),
                current_user: User = Depends(get_current_user)):
    f = db.query(SecurityFinding).filter(SecurityFinding.id == finding_id).first()
    if not f:
        raise HTTPException(status_code=404, detail="Finding not found")
    return f


@router.patch("/{finding_id}", response_model=FindingResponse)
def update_finding(finding_id: int, payload: FindingStatusUpdate,
                   db: Session = Depends(get_db),
                   current_user: User = Depends(require_role("analyst"))):
    f = db.query(SecurityFinding).filter(SecurityFinding.id == finding_id).first()
    if not f:
        raise HTTPException(status_code=404, detail="Finding not found")
    old = f.status
    f.status = payload.status
    db.add(AuditLog(user_id=current_user.id, action="finding.status_update",
                    entity_type="finding", entity_id=f.id,
                    details={"from": old, "to": payload.status}))
    db.commit()
    db.refresh(f)
    return f
