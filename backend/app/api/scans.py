"""Scan endpoints.

Demo accounts: the scan runs synchronously via the deterministic demo
scanner and returns a completed job with real synthetic findings.
Live accounts: if a Celery worker is configured AND Redis is reachable the
job is enqueued (202 queued); otherwise it runs synchronously in-process
ONLY when the request explicitly sets allow_sync_live=true. Without either,
the job stays queued with an honest message — results are NEVER faked.
"""
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy.orm import Session

from app.core.deps import get_db
from app.core.security import get_current_user, require_role
from app.models.models import AWSAccount, ScanJob, SecurityFinding, User
from app.schemas.schemas import (
    FindingResponse, Pagination, ScanCreate, ScanJobResponse, paginate,
)
from app.services.aws_service import run_live_scan, worker_available
from app.services.demo_scanner import run_demo_scan

router = APIRouter(prefix="/scans", tags=["scans"])


@router.post("", response_model=ScanJobResponse, status_code=201)
def create_scan(payload: ScanCreate, response: Response, db: Session = Depends(get_db),
                current_user: User = Depends(require_role("analyst"))):
    account = db.query(AWSAccount).filter(AWSAccount.id == payload.account_id).first()
    if not account:
        raise HTTPException(status_code=404, detail="Account not found")
    job = ScanJob(account_id=account.id, regions=payload.regions,
                  status="queued", mode=account.mode,
                  source="synthetic" if account.mode == "demo" else "aws",
                  message="Scan created")
    db.add(job)
    db.commit()
    db.refresh(job)
    if account.mode == "demo":
        run_demo_scan(db, job)
        db.refresh(job)
        return job
    if worker_available():
        # A worker is configured and Redis answers: hand the job to Celery.
        try:
            from app.core.celery_app import run_scan_task
            run_scan_task.delay(job.id)
            job.message = ("Live scan queued to worker: run_scan_task will AssumeRole "
                           "and scan with boto3. No results have been generated yet.")
            db.commit()
            db.refresh(job)
            response.status_code = 202
            return job
        except Exception:
            pass  # fall through to the honest queued path below
    if payload.allow_sync_live:
        # Explicit opt-in only: run in-process. No AWS credentials exist in
        # this VM, so this fails honestly (job status "failed") rather than
        # fabricating results.
        run_live_scan(db, account, payload.regions or None)
        db.refresh(job)
        return job
    job.status = "queued"
    job.message = ("Live scan queued: live scanning requires a configured worker "
                   "with AWS credentials (role ARN). No results have been generated.")
    db.commit()
    db.refresh(job)
    response.status_code = 202
    return job


@router.get("", response_model=dict)
def list_scans(account_id: int | None = Query(None), page: int = Query(1, ge=1),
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
    return {"items": scan_items, "pagination": meta, "total": meta.total}


@router.get("/{scan_id}", response_model=ScanJobResponse)
def get_scan(scan_id: int, db: Session = Depends(get_db),
             current_user: User = Depends(get_current_user)):
    job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Scan not found")
    return job


@router.get("/{scan_id}/findings", response_model=dict)
def get_scan_findings(scan_id: int, page: int = Query(1, ge=1),
                      page_size: int = Query(20, ge=1, le=100),
                  size: int | None = Query(None, ge=1, le=100),
                      db: Session = Depends(get_db),
                      current_user: User = Depends(get_current_user)):
    job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Scan not found")
    q = db.query(SecurityFinding).filter(SecurityFinding.scan_job_id == scan_id)
    items, meta = paginate(q.order_by(SecurityFinding.risk_score.desc()), page, size or page_size)
    return {"items": [FindingResponse.model_validate(i) for i in items], "pagination": meta, "total": meta.total}
