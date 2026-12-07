"""Posture history: security-score trend across ScanJobs.

Each point is one completed scan: {scan_id, account_id, finished_at,
findings_count, critical/high/medium/low counts, security_score} where the
score uses the canonical formula from app/services/risk.py over that scan's
open findings. No points are invented for scans that never ran.
"""
from __future__ import annotations

from sqlalchemy.orm import Session

from app.models.models import ScanJob, SecurityFinding
from app.services.risk import compute_security_score


def posture_trend(db: Session, account_id: int | None = None, limit: int = 30) -> list[dict]:
    q = db.query(ScanJob).filter(ScanJob.status == "completed")
    if account_id:
        q = q.filter(ScanJob.account_id == account_id)
    scans = q.order_by(ScanJob.id.asc()).limit(limit).all()
    trend = []
    for job in scans:
        findings = db.query(SecurityFinding).filter(
            SecurityFinding.scan_job_id == job.id,
            SecurityFinding.status == "open").all()
        by_severity: dict[str, int] = {}
        for f in findings:
            by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
        trend.append({
            "scan_id": job.id, "account_id": job.account_id,
            "finished_at": job.finished_at.isoformat() if job.finished_at else None,
            "mode": job.mode, "findings_count": len(findings),
            "by_severity": by_severity,
            "security_score": compute_security_score(findings),
        })
    return trend
