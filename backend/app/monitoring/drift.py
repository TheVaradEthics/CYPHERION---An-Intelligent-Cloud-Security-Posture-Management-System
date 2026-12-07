"""Drift detection: compare two scans' findings.

A finding's identity is (rule_id, resource_id). Comparing the latest scan
with the previous scan for the same account yields:
- new: in latest, not in previous
- resolved: in previous, not in latest
- persisting: in both
Each drift event is a dict {type, rule_id, resource_id, resource_name,
severity, service}. Findings are matched on identity only, never invented.
"""
from __future__ import annotations

from sqlalchemy.orm import Session

from app.models.models import CloudResource, ScanJob, SecurityFinding


def _finding_key(f: SecurityFinding) -> tuple:
    return (f.rule_id, f.resource_id)


def _summarise(f: SecurityFinding, resource_name: str | None) -> dict:
    return {"rule_id": f.rule_id, "resource_id": f.resource_id,
            "resource_name": resource_name or str(f.resource_id),
            "severity": f.severity, "service": f.service,
            "finding_id": f.id, "title": f.title}


def compare_scans(db: Session, latest_scan_id: int, previous_scan_id: int) -> dict:
    """Compare two scans and return new/resolved/persisting findings + events."""
    latest = db.query(SecurityFinding).filter(
        SecurityFinding.scan_job_id == latest_scan_id).all()
    previous = db.query(SecurityFinding).filter(
        SecurityFinding.scan_job_id == previous_scan_id).all()
    resource_names = {r.id: r.name for r in db.query(CloudResource).all()}

    latest_map = {_finding_key(f): f for f in latest}
    previous_map = {_finding_key(f): f for f in previous}

    new, resolved, persisting = [], [], []
    events: list[dict] = []
    for key, f in latest_map.items():
        item = _summarise(f, resource_names.get(f.resource_id))
        if key not in previous_map:
            new.append(item)
            events.append({"type": "new", **item})
        else:
            persisting.append(item)
    for key, f in previous_map.items():
        if key not in latest_map:
            item = _summarise(f, resource_names.get(f.resource_id))
            resolved.append(item)
            events.append({"type": "resolved", **item})
    for item in persisting:
        events.append({"type": "persisting", **item})

    return {"latest_scan_id": latest_scan_id, "previous_scan_id": previous_scan_id,
            "new": new, "resolved": resolved, "persisting": persisting,
            "new_findings": new, "resolved_findings": resolved, "persisting_findings": persisting,
            "new_count": len(new), "resolved_count": len(resolved),
            "persisting_count": len(persisting), "drift_events": events}


def compare_latest_two(db: Session, account_id: int | None = None) -> dict | None:
    """Compare the two most recent completed scans (optionally for one account).

    Returns None when fewer than two completed scans exist.
    """
    q = db.query(ScanJob).filter(ScanJob.status == "completed")
    if account_id:
        q = q.filter(ScanJob.account_id == account_id)
    scans = q.order_by(ScanJob.id.desc()).limit(2).all()
    if len(scans) < 2:
        return None
    return compare_scans(db, scans[0].id, scans[1].id)
