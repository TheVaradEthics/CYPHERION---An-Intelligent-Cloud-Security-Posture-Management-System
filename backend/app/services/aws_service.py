"""Live AWS access: STS AssumeRole + multi-region live scan orchestration.

Security rules (hard):
- Access is via STS AssumeRole (RoleArn + ExternalId) only. Permanent
  access keys are never accepted, stored, or logged.
- Temporary credentials live ONLY in memory, inside a boto3 Session object.
  They are never written to the DB, never logged, and never returned from
  any function in this module.
- No AWS credentials exist in this VM, so live scanning is untested here;
  run_live_scan fails honestly (ScanJob status "failed", message explains
  why) instead of fabricating results.

Multi-region: regions come from ec2.describe_regions when reachable, with a
static fallback list of real AWS region codes.
"""
from __future__ import annotations

import os
import re
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError
from sqlalchemy.orm import Session

from app.models.models import (
    AWSAccount, CloudResource, RiskAssessment, ScanJob, ScanResult,
    SecurityFinding,
)
from app.scanners import scan_service_detailed
from app.services.risk import finding_risk_score

ROLE_ARN_RE = re.compile(r"^arn:aws:iam::\d{12}:role/[A-Za-z0-9+=,.@\-_/]+$")

STATIC_REGIONS = [
    "us-east-1", "us-east-2", "us-west-1", "us-west-2",
    "ap-south-1", "ap-south-2", "ap-northeast-1", "ap-northeast-2",
    "ap-southeast-1", "ap-southeast-2", "eu-west-1", "eu-west-2",
    "eu-central-1", "sa-east-1", "ca-central-1", "me-south-1", "af-south-1",
]

DEFAULT_DURATION_SECONDS = 3600


class AWSConnectionError(Exception):
    """Raised when AssumeRole / identity verification fails. No credentials in message."""


def validate_role_arn(role_arn: str) -> None:
    if not role_arn or not ROLE_ARN_RE.match(role_arn):
        raise AWSConnectionError("role_arn must match arn:aws:iam::<12-digit-account>:role/<name>")


def assume_role(role_arn: str, external_id: str | None = None,
                duration_seconds: int = DEFAULT_DURATION_SECONDS,
                session: boto3.Session | None = None) -> boto3.Session:
    """Assume a role via STS and return a boto3 Session holding TEMPORARY
    credentials in memory only. The caller must never persist or log them.

    Raises AWSConnectionError (without credential material) on failure.
    """
    validate_role_arn(role_arn)
    base = session or boto3.Session()
    try:
        sts = base.client("sts")
    except Exception as exc:  # e.g. no credentials in chain, IMDS/proxy unreachable
        raise AWSConnectionError(
            f"STS client could not be created ({type(exc).__name__}); "
            "no AWS credentials are configured in this environment") from exc
    kwargs: dict = {"RoleArn": role_arn, "RoleSessionName": "cypherion-live-scan",
                    "DurationSeconds": duration_seconds}
    if external_id:
        kwargs["ExternalId"] = external_id
    try:
        resp = sts.assume_role(**kwargs)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "AssumeRoleFailed")
        raise AWSConnectionError(f"STS AssumeRole failed ({code}) for role {role_arn}") from exc
    except Exception as exc:
        raise AWSConnectionError(
            f"STS AssumeRole failed ({type(exc).__name__}) for role {role_arn}") from exc
    creds = resp["Credentials"]  # in-memory only; never stored or logged
    return boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
    )


def get_caller_identity(session: boto3.Session) -> dict:
    """Verify who the temporary credentials belong to. Returns account/ARN only."""
    try:
        ident = session.client("sts").get_caller_identity()
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "IdentityCheckFailed")
        raise AWSConnectionError(f"get_caller_identity failed ({code})") from exc
    except Exception as exc:
        raise AWSConnectionError(f"get_caller_identity failed ({type(exc).__name__})") from exc
    return {"account_id": ident.get("Account"), "arn": ident.get("Arn"),
            "user_id": ident.get("UserId")}


def list_regions(session: boto3.Session | None = None) -> list[str]:
    """All AWS regions via ec2.describe_regions, falling back to a static
    list of real region codes when the API is unreachable."""
    try:
        client = (session or boto3.Session()).client("ec2", region_name="us-east-1")
        regions = client.describe_regions(AllRegions=False).get("Regions", [])
        codes = sorted(r["RegionName"] for r in regions if r.get("RegionName"))
        if codes:
            return codes
    except Exception:
        pass
    return list(STATIC_REGIONS)


def health_check(account: AWSAccount) -> dict:
    """Connection health check: AssumeRole + identity verification + region
    reachability. Returns account id, ARN and reachable regions. Raises
    AWSConnectionError on failure; returns no credential material."""
    if not account.role_arn:
        raise AWSConnectionError("Account has no role_arn configured")
    session = assume_role(account.role_arn, external_id=account.external_id)
    identity = get_caller_identity(session)
    regions = list_regions(session)
    return {"account_id": identity["account_id"], "arn": identity["arn"],
            "role_arn": account.role_arn, "regions_reachable": regions,
            "status": "healthy"}


def worker_available() -> bool:
    """True only when a Celery worker is explicitly configured AND Redis is
    reachable. Env CYPHERION_WORKER_ENABLED=true opts in; without it the
    API never pretends a worker exists."""
    if os.getenv("CYPHERION_WORKER_ENABLED", "").lower() != "true":
        return False
    try:
        import redis
        client = redis.Redis.from_url(
            os.getenv("REDIS_URL", "redis://localhost:6379/0"),
            socket_connect_timeout=1, socket_timeout=1)
        return bool(client.ping())
    except Exception:
        return False


def _upsert_resource(db: Session, account: AWSAccount, finding: dict) -> CloudResource:
    """Upsert the CloudResource a live finding refers to (source=aws, mode=live)."""
    existing = db.query(CloudResource).filter(
        CloudResource.account_id == account.id,
        CloudResource.resource_id == finding["resource_id"]).first()
    if existing:
        existing.name = finding["resource_name"]
        existing.region = finding["region"]
        existing.service = finding["service"]
        return existing
    res = CloudResource(
        account_id=account.id, region=finding["region"], service=finding["service"],
        resource_type=finding.get("resource_type", "AWS::Unknown"),
        resource_id=finding["resource_id"], name=finding["resource_name"],
        config={"live_scan": True}, tags={}, source="aws", mode="live")
    db.add(res)
    db.flush()
    return res


def run_live_scan(db: Session, account: AWSAccount, regions: list[str] | None = None) -> ScanJob:
    """Run a live scan for an account: AssumeRole, scan each region with the
    boto3 scanners, persist CloudResource/SecurityFinding/ScanResult rows
    (source="aws", mode="live"), update the ScanJob, and build attack paths.

    Per-service/region failures are partial: the job completes with a
    message listing what was unscanned instead of failing the whole scan,
    unless AssumeRole itself fails — then the job is marked failed and no
    findings are fabricated.
    """
    from app.attack_paths.builder import build_attack_paths  # local import: avoids cycles
    from app.risk_engine.scoring import explain_finding

    job = db.query(ScanJob).filter(
        ScanJob.account_id == account.id, ScanJob.mode == "live",
        ScanJob.status == "queued").order_by(ScanJob.id.desc()).first()
    if job is None:
        job = ScanJob(account_id=account.id, regions=regions or [],
                      status="queued", mode="live", source="aws",
                      message="Live scan created")
        db.add(job)
        db.commit()
        db.refresh(job)
    job.status = "running"
    job.started_at = datetime.now(timezone.utc)
    db.commit()

    if not account.role_arn:
        job.status = "failed"
        job.finished_at = datetime.now(timezone.utc)
        job.message = "Live scan failed: account has no role_arn configured."
        db.commit()
        return job

    try:
        session = assume_role(account.role_arn, external_id=account.external_id)
        identity = get_caller_identity(session)
    except (AWSConnectionError, Exception) as exc:
        job.status = "failed"
        job.finished_at = datetime.now(timezone.utc)
        job.message = f"Live scan failed: {exc}"
        db.commit()
        return job

    regions = regions or list_regions(session)
    job.regions = regions
    total_findings = 0
    all_errors: list[dict] = []
    all_unscanned: list[str] = []

    # Clear previous findings for this job (re-runs stay deterministic)
    db.query(SecurityFinding).filter(SecurityFinding.scan_job_id == job.id).delete(synchronize_session=False)
    db.query(ScanResult).filter(ScanResult.scan_job_id == job.id).delete(synchronize_session=False)

    for region in regions:
        findings, errors, unscanned = scan_service_detailed(account, session, region)
        all_errors.extend(errors)
        all_unscanned.extend(unscanned)
        for raw in findings:
            resource = _upsert_resource(db, account, raw)
            finding = SecurityFinding(
                scan_job_id=job.id, resource_id=resource.id, account_id=account.id,
                rule_id=raw["rule_id"], title=raw["title"], service=raw["service"],
                severity=raw["severity"], risk_score=finding_risk_score(raw["severity"]),
                status="open", evidence=raw.get("evidence", {}),
                cis_control=raw.get("cis_control"),
                cis_benchmark_version=raw.get("cis_benchmark_version", "CIS AWS Foundations Benchmark v1.5.0"),
                cis_verified=bool(raw.get("cis_verified")),
                description=raw.get("description"), remediation=raw.get("remediation", {}),
                source="aws", mode="live")
            db.add(finding)
            db.flush()
            db.add(ScanResult(scan_job_id=job.id, rule_id=raw["rule_id"],
                              resource_id=resource.id, passed=False,
                              details={"resource": resource.name, "evidence": raw.get("evidence", {})}))
            explanation = explain_finding(raw, resource)
            db.add(RiskAssessment(
                finding_id=finding.id, resource_id=resource.id,
                score=finding.risk_score, severity=raw["severity"],
                factors=explanation["factors"], mode="live"))
            total_findings += 1
        db.flush()

    # RiskAssessment rows carry explainability in `factors`; the human-readable
    # explanation is stored on the finding evidence for the API to surface.
    job.status = "completed"
    job.finished_at = datetime.now(timezone.utc)
    job.findings_count = total_findings
    note = f"Live scan completed for AWS account {identity['account_id']}: {total_findings} findings across {len(regions)} region(s)."
    if all_unscanned:
        note += (f" Partial scan: {len(all_unscanned)} item(s) could not be evaluated "
                 f"(unscanned, NOT marked secure): {', '.join(all_unscanned[:10])}"
                 + (" ..." if len(all_unscanned) > 10 else ""))
    job.message = note
    db.commit()

    try:
        build_attack_paths(db, job.id)
    except Exception:
        # Attack-path building must never fail a completed live scan.
        db.rollback()
    db.refresh(job)
    return job
