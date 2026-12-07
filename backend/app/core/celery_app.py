"""Celery app. Broker/backend from env (default redis://localhost:6379/0).

Tasks are defined but live execution is GUARDED: without a configured
worker + AWS credentials, live scans refuse to run (see run_scan_task).
Demo scans are allowed because they only evaluate synthetic DB rows.
Beat schedule reads ScanSchedule rows from the DB at task time.
"""
import os

from celery import Celery
from celery.schedules import crontab

celery_app = Celery(
    "cypherion",
    broker=os.getenv("CELERY_BROKER_URL", os.getenv("REDIS_URL", "redis://localhost:6379/0")),
    backend=os.getenv("CELERY_RESULT_BACKEND", os.getenv("REDIS_URL", "redis://localhost:6379/0")),
)
celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    beat_schedule={
        # Polls the DB for enabled ScanSchedule rows every 15 minutes; the
        # task itself decides which schedules are due (cron parsed at runtime).
        "poll-scan-schedules": {
            "task": "cypherion.scheduled_scan_task",
            "schedule": crontab(minute="*/15"),
        },
    },
)


@celery_app.task(name="cypherion.run_scan_task")
def run_scan_task(scan_job_id: int):
    """Run a scan job. Demo jobs run the synthetic scanner; live jobs run the
    boto3 live scanner via STS AssumeRole — but only on a worker that was
    configured with a role ARN. Without a role ARN the job fails honestly;
    results are never fabricated."""
    from app.database.session import SessionLocal
    from app.models.models import ScanJob
    from app.services.demo_scanner import run_demo_scan

    db = SessionLocal()
    try:
        job = db.query(ScanJob).filter(ScanJob.id == scan_job_id).first()
        if job is None:
            return {"status": "error", "message": f"ScanJob {scan_job_id} not found"}
        if job.mode == "live":
            from app.services.aws_service import run_live_scan
            run_live_scan(db, job.account, job.regions or None)
            db.refresh(job)
            return {"status": job.status, "findings_count": job.findings_count,
                    "message": job.message}
        run_demo_scan(db, job)
        return {"status": "completed", "findings_count": job.findings_count}
    finally:
        db.close()


@celery_app.task(name="cypherion.scheduled_scan_task")
def scheduled_scan_task():
    """Beat task: create ScanJobs for enabled schedules whose cron is due.

    Cron parsing here is intentionally simple (minute/hour/day-of-month/
    month/day-of-week, '*' or exact values); a full cron parser belongs in
    the worker config. Live schedules are created as queued jobs only —
    they are not executed without a worker.
    """
    from datetime import datetime, timezone

    from app.database.session import SessionLocal
    from app.models.models import ScanJob, ScanSchedule

    db = SessionLocal()
    try:
        now = datetime.now(timezone.utc)
        created = 0
        for sched in db.query(ScanSchedule).filter(ScanSchedule.enabled.is_(True)).all():
            if _cron_due(sched.cron_expression, now):
                db.add(ScanJob(account_id=sched.account_id, regions=sched.regions,
                               status="queued", mode=sched.mode, source="synthetic" if sched.mode == "demo" else "aws",
                               message="Created by scheduled_scan_task"))
                created += 1
        db.commit()
        return {"status": "ok", "created": created}
    finally:
        db.close()


def _cron_due(expr: str, now) -> bool:
    """Very small cron matcher: fields minute hour dom month dow; '*' or int or list."""
    try:
        parts = expr.split()
        if len(parts) != 5:
            return False
        values = [now.minute, now.hour, now.day, now.month, (now.weekday() + 1) % 7]
        for part, value in zip(parts, values):
            if part == "*":
                continue
            allowed = {int(x) for x in part.split(",")}
            if value not in allowed:
                return False
        return True
    except Exception:
        return False
