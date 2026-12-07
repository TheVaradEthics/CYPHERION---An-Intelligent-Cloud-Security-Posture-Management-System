"""Live scanner registry + per-service orchestration.

scan_service(account, session, region, rules) -> list of raw finding dicts.
The returned list contains finding dicts and, when a service could not be
fully evaluated, error records (dicts with "error_record": True) so callers
can persist an "unscanned" note instead of ever marking unscanned resources
secure. scan_service_detailed returns (findings, errors, unscanned) split out.
"""
from __future__ import annotations

from app.scanners import cloudtrail, ec2, iam, kms, lambda_svc, rds, s3, vpc
from app.scanners.base import error_record
from app.services.rule_catalog import RULE_CATALOG

# service name -> (boto3 client name, scanner module)
SERVICE_CLIENTS = {
    "S3": ("s3", s3),
    "EC2": ("ec2", ec2),
    "IAM": ("iam", iam),
    "RDS": ("rds", rds),
    "VPC": ("ec2", vpc),  # VPC is scanned through the EC2 client
    "CloudTrail": ("cloudtrail", cloudtrail),
    "KMS": ("kms", kms),
    "Lambda": ("lambda", lambda_svc),
}


def scan_service_detailed(account, session, region: str, rules: list[dict] | None = None):
    """Run every service scanner for one region. Returns (findings, errors, unscanned)."""
    rules = rules if rules is not None else RULE_CATALOG
    findings, errors, unscanned = [], [], []
    iam_client = None
    for service, (client_name, module) in SERVICE_CLIENTS.items():
        try:
            client = session.client(client_name, region_name=region)
        except Exception as exc:  # endpoint / credential / network failure
            errors.append(error_record(service, region, exc))
            unscanned.append(f"{service}:client")
            continue
        try:
            if service == "Lambda":
                if iam_client is None:
                    try:
                        iam_client = session.client("iam", region_name=region)
                    except Exception:
                        iam_client = None
                result = module.scan(client, region, rules, iam_client=iam_client)
            elif service == "IAM":
                iam_client = client
                result = module.scan(client, region, rules)
            else:
                result = module.scan(client, region, rules)
        except Exception as exc:  # a scanner must never kill the whole scan
            errors.append(error_record(service, region, exc))
            unscanned.append(f"{service}:scan")
            continue
        findings.extend(result.get("findings", []))
        errors.extend(result.get("errors", []))
        unscanned.extend(result.get("unscanned", []))
    return findings, errors, unscanned


def scan_service(account, session, region: str, rules: list[dict] | None = None) -> list[dict]:
    """One-region scan returning a flat list of raw finding dicts.

    Error records are included in the list (marked "error_record": True) so
    a caller that only persists this list still records what was unscanned.
    """
    findings, errors, _unscanned = scan_service_detailed(account, session, region, rules)
    return findings + errors


__all__ = ["SERVICE_CLIENTS", "scan_service", "scan_service_detailed"]
