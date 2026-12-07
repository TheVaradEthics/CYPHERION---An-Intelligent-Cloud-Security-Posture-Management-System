"""Reports: generate real CSV/JSON from DB findings, or a real PDF via
reportlab. Generated-report metadata is stored and listable. No fake PDFs:
if reportlab were missing the PDF path would return 501 (it is a pinned
dependency, so this branch is defensive only).
"""
import csv
import io
import json
import os
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.core.deps import get_db
from app.core.security import get_current_user, require_role
from app.models.models import GeneratedReport, SecurityFinding, User
from app.schemas.schemas import GeneratedReportResponse, ReportGenerateRequest

router = APIRouter(prefix="/reports", tags=["reports"])

REPORT_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "generated_reports")


def _findings_query(db: Session, payload: ReportGenerateRequest):
    q = db.query(SecurityFinding)
    if payload.severity:
        q = q.filter(SecurityFinding.severity == payload.severity)
    if payload.status:
        q = q.filter(SecurityFinding.status == payload.status)
    return q.order_by(SecurityFinding.risk_score.desc()).all()


def _rows(findings):
    return [{
        "id": f.id, "rule_id": f.rule_id, "title": f.title, "service": f.service,
        "severity": f.severity, "risk_score": f.risk_score, "status": f.status,
        "cis_control": f.cis_control, "cis_verified": f.cis_verified,
        "source": f.source, "mode": f.mode,
        "description": f.description or "",
    } for f in findings]


def _render_pdf(rows: list[dict]) -> bytes:
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
        from reportlab.lib import colors
        from reportlab.lib.styles import getSampleStyleSheet
    except ImportError as exc:
        raise HTTPException(status_code=501, detail="PDF generation unavailable: reportlab is not installed") from exc
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, title="CYPHERION Security Findings Report")
    styles = getSampleStyleSheet()
    story = [Paragraph("CYPHERION — Security Findings Report", styles["Title"]),
             Paragraph(f"Generated {datetime.now(timezone.utc).isoformat()} — {len(rows)} findings", styles["Normal"]),
             Spacer(1, 12)]
    data = [["ID", "Rule", "Severity", "Score", "Service", "Title"]]
    for r in rows[:200]:
        data.append([str(r["id"]), r["rule_id"], r["severity"], str(r["risk_score"]), r["service"], r["title"][:60]])
    table = Table(data, repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e3a5f")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
    ]))
    story.append(table)
    doc.build(story)
    return buf.getvalue()


@router.post("/generate")
def generate_report(payload: ReportGenerateRequest, db: Session = Depends(get_db),
                    current_user: User = Depends(require_role("analyst"))):
    findings = _findings_query(db, payload)
    rows = _rows(findings)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    os.makedirs(REPORT_DIR, exist_ok=True)
    if payload.format == "csv":
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=list(rows[0].keys()) if rows else
                                ["id", "rule_id", "title", "service", "severity", "risk_score", "status"])
        writer.writeheader()
        writer.writerows(rows)
        body, media = buf.getvalue().encode(), "text/csv"
        fname = f"cypherion-findings-{stamp}.csv"
    elif payload.format == "json":
        body = json.dumps({"generated_at": stamp, "count": len(rows), "findings": rows}, indent=2).encode()
        media, fname = "application/json", f"cypherion-findings-{stamp}.json"
    else:  # pdf
        body = _render_pdf(rows)
        media, fname = "application/pdf", f"cypherion-findings-{stamp}.pdf"
    path = os.path.join(REPORT_DIR, fname)
    with open(path, "wb") as fh:
        fh.write(body)
    rec = GeneratedReport(name=fname, format=payload.format, file_path=path,
                          findings_count=len(rows), created_by=current_user.id, mode="demo")
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return Response(content=body, media_type=media,
                    headers={"Content-Disposition": f'attachment; filename="{fname}"',
                             "X-Report-Id": str(rec.id)})


@router.get("", response_model=list[GeneratedReportResponse])
def list_reports(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    return db.query(GeneratedReport).order_by(GeneratedReport.id.desc()).all()


@router.get("/{report_id}/download")
def download_report(report_id: int, db: Session = Depends(get_db),
                    current_user: User = Depends(get_current_user)):
    rep = db.query(GeneratedReport).filter(GeneratedReport.id == report_id).first()
    if not rep:
        raise HTTPException(status_code=404, detail="Report not found")
    if not rep.file_path or not os.path.exists(rep.file_path):
        raise HTTPException(status_code=404, detail="Report file not found on disk")
    media = {
        "csv": "text/csv",
        "json": "application/json",
        "pdf": "application/pdf",
    }.get(rep.format, "application/octet-stream")
    with open(rep.file_path, "rb") as f:
        content = f.read()
    return Response(
        content=content,
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{rep.name}"'},
    )
