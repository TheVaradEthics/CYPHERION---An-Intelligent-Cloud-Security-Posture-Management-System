"""Monitoring: scan history + scan schedules (cron validated simply).
Celery beat picks schedules up via scheduled_scan_task (see celery_app)."""
import re

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.core.deps import get_db
from app.core.security import get_current_user, require_role
from app.models.models import AWSAccount, ScanJob, ScanSchedule, SecurityFinding, User
from app.monitoring.drift import compare_latest_two, compare_scans
from app.monitoring.history import posture_trend
from app.schemas.schemas import (
    Pagination, ScanJobResponse, ScanScheduleCreate, ScanScheduleResponse, ScanScheduleUpdate, paginate,
)

router = APIRouter(prefix="/monitoring", tags=["monitoring"])

_CRON_FIELD = r"(\*|\d+(,\d+)*|\*/\d+)"
CRON_RE = re.compile(rf"^{_CRON_FIELD} {_CRON_FIELD} {_CRON_FIELD} {_CRON_FIELD} {_CRON_FIELD}$")


def _validate_cron(expr: str) -> None:
    if not CRON_RE.match(expr.strip()):
        raise HTTPException(
            status_code=400,
            detail="Invalid cron expression: expected 5 fields (minute hour day-of-month month day-of-week), e.g. '0 2 * * *'",
        )


@router.get("/history", response_model=dict)
def scan_history(account_id: int | None = Query(None), page: int = Query(1, ge=1),
                 page_size: int = Query(20, ge=1, le=100),
                  size: int | None = Query(None, ge=1, le=100),
                 db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    q = db.query(ScanJob)
    if account_id:
        q = q.filter(ScanJob.account_id == account_id)
    items, meta = paginate(q.order_by(ScanJob.id.desc()), page, size or page_size)
    scan_items = []
    for i in items:
        resp = ScanJobResponse.model_validate(i)
        acc = db.query(AWSAccount).filter(AWSAccount.id == i.account_id).first()
        resp.account_name = acc.name if acc else f"AWS Account #{i.account_id}"
        scan_items.append(resp)
    # Real comparisons: posture trend across completed scans + drift between
    # the two most recent completed scans (additive keys; items/pagination
    # keep the original contract).
    return {"items": scan_items, "pagination": meta, "total": meta.total,
            "trend": posture_trend(db, account_id),
            "drift": compare_latest_two(db, account_id)}


@router.get("/drift", response_model=dict)
def scan_drift(latest_scan_id: int | None = Query(None),
               previous_scan_id: int | None = Query(None),
               account_id: int | None = Query(None),
               db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    """Drift between two scans: new / resolved / persisting findings.

    Give both scan ids, or an account_id to compare its two latest
    completed scans. Returns null drift when fewer than two scans exist.
    """
    if latest_scan_id and previous_scan_id:
        for sid in (latest_scan_id, previous_scan_id):
            if not db.query(ScanJob).filter(ScanJob.id == sid).first():
                raise HTTPException(status_code=404, detail=f"Scan {sid} not found")
        return compare_scans(db, latest_scan_id, previous_scan_id)
    drift = compare_latest_two(db, account_id)
    if drift is None:
        return {"drift": None, "detail": "Fewer than two completed scans exist; nothing to compare."}
    return drift


@router.post("/schedules", response_model=ScanScheduleResponse, status_code=201)
def create_schedule(payload: ScanScheduleCreate, db: Session = Depends(get_db),
                    current_user: User = Depends(require_role("analyst"))):
    _validate_cron(payload.cron_expression)
    account = db.query(AWSAccount).filter(AWSAccount.id == payload.account_id).first()
    if not account:
        raise HTTPException(status_code=404, detail="Account not found")
    sched = ScanSchedule(account_id=payload.account_id, name=payload.name,
                         cron_expression=payload.cron_expression, regions=payload.regions,
                         enabled=payload.enabled, mode=account.mode)
    db.add(sched)
    db.commit()
    db.refresh(sched)
    return sched


@router.get("/schedules", response_model=list[ScanScheduleResponse])
def list_schedules(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    return db.query(ScanSchedule).order_by(ScanSchedule.id).all()


@router.patch("/schedules/{schedule_id}", response_model=ScanScheduleResponse)
def update_schedule(schedule_id: int, payload: ScanScheduleUpdate, db: Session = Depends(get_db),
                    current_user: User = Depends(require_role("analyst"))):
    sched = db.query(ScanSchedule).filter(ScanSchedule.id == schedule_id).first()
    if not sched:
        raise HTTPException(status_code=404, detail="Schedule not found")
    if payload.cron_expression is not None:
        _validate_cron(payload.cron_expression)
        sched.cron_expression = payload.cron_expression
    if payload.name is not None:
        sched.name = payload.name
    if payload.regions is not None:
        sched.regions = payload.regions
    if payload.enabled is not None:
        sched.enabled = payload.enabled
    db.commit()
    db.refresh(sched)
    return sched


@router.delete("/schedules/{schedule_id}", status_code=204)
def delete_schedule(schedule_id: int, db: Session = Depends(get_db),
                    current_user: User = Depends(require_role("analyst"))):
    sched = db.query(ScanSchedule).filter(ScanSchedule.id == schedule_id).first()
    if not sched:
        raise HTTPException(status_code=404, detail="Schedule not found")
    db.delete(sched)
    db.commit()
    return None


@router.get("/mitre", response_model=list[dict])
def list_mitre_techniques(current_user: User = Depends(get_current_user)):
    from app.threat_intel.mitre import DEFAULT_PROVIDER
    from app.services.rule_catalog import RULE_CATALOG
    techs = DEFAULT_PROVIDER.list_techniques()
    for t in techs:
        tid = t["id"]
        t["mapped_rules"] = [r["rule_id"] for r in RULE_CATALOG if tid in r.get("mitre_techniques", [])]
    return techs
