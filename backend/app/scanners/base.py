"""Shared helpers for the live (boto3) scanners.

Every scanner returns {"findings": [...], "errors": [...], "unscanned": [...]}:
- findings: raw finding dicts in the same shape the demo scanner writes
  (rule_id, resource info, evidence) so live + demo share persistence.
- errors: per-service/per-resource error records (AccessDenied, throttling,
  endpoint errors). A resource that errored is NEVER reported secure: it
  appears in "unscanned" and the scan notes it as unscanned.
- unscanned: resource identifiers that could not be evaluated.

No scanner ever hardcodes a result; all findings come from boto3 responses.
"""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

DENIED_CODES = {
    "AccessDenied", "AccessDeniedException", "UnauthorizedOperation",
    "NotAuthorized", "AuthFailure", "SignatureDoesNotMatch",
    "InvalidClientTokenId", "ExpiredToken",
}
THROTTLE_CODES = {"Throttling", "ThrottlingException", "ThrottledException",
                  "RequestLimitExceeded", "TooManyRequestsException"}
NOT_FOUND_CODES = {
    "NoSuchBucket", "NoSuchEntity", "NoSuchPublicAccessBlockConfiguration",
    "ServerSideEncryptionConfigurationNotFoundError", "NoSuchKey",
    "ResourceNotFoundException", "DBInstanceNotFound", "InvalidInstanceID.NotFound",
    "InvalidGroup.NotFound", "InvalidVolume.NotFound",
}


def error_code(exc: BaseException) -> str:
    """Best-effort AWS error code for a botocore exception."""
    if isinstance(exc, ClientError):
        return str(exc.response.get("Error", {}).get("Code", "ClientError"))
    return type(exc).__name__


def error_message(exc: BaseException) -> str:
    if isinstance(exc, ClientError):
        return str(exc.response.get("Error", {}).get("Message", str(exc)))
    return str(exc)


def is_denied(exc: BaseException) -> bool:
    return error_code(exc) in DENIED_CODES


def is_throttled(exc: BaseException) -> bool:
    return error_code(exc) in THROTTLE_CODES


def is_not_found(exc: BaseException) -> bool:
    return error_code(exc) in NOT_FOUND_CODES


def error_record(service: str, region: str, exc: BaseException, resource: str | None = None) -> dict:
    """A per-service error record. Never contains credentials."""
    return {
        "error_record": True,
        "service": service,
        "region": region,
        "resource": resource,
        "error_code": error_code(exc),
        "error": error_message(exc),
        "partial": True,
        "unscanned_note": (
            "This resource/service could not be evaluated in this scan and is "
            "NOT marked secure; re-run with sufficient permissions."
        ),
    }


def make_finding(rule: dict, resource_id: str, resource_name: str,
                 resource_type: str, region: str, evidence: dict) -> dict:
    """Build a raw finding dict from a catalogue rule + observed evidence."""
    return {
        "rule_id": rule["rule_id"],
        "service": rule["service"],
        "severity": rule["severity"],
        "title": f"{rule['name']} — {resource_name}",
        "description": rule["description"],
        "resource_id": resource_id,
        "resource_name": resource_name,
        "resource_type": resource_type,
        "region": region,
        "evidence": evidence,
        "cis_control": rule.get("cis_control"),
        "cis_benchmark_version": rule.get("cis_benchmark_version", "CIS AWS Foundations Benchmark v1.5.0"),
        "cis_verified": bool(rule.get("cis_verified")),
        "remediation": rule.get("remediation", {}),
        "mitre_techniques": list(rule.get("mitre_techniques", [])),
        "source": "aws",
        "mode": "live",
    }


def rules_for(rules: list[dict], service: str) -> dict[str, dict]:
    """Catalogue rules for a service, keyed by rule_id."""
    return {r["rule_id"]: r for r in rules if r["service"] == service}


def paginate(client, operation: str, result_key: str, **kwargs):
    """Yield items from a boto3 paginator, falling back to a direct call
    when the operation has no paginator model (e.g. some moto mocks)."""
    try:
        paginator = client.get_paginator(operation)
    except Exception:
        resp = getattr(client, operation)(**kwargs)
        yield from resp.get(result_key, [])
        return
    for page in paginator.paginate(**kwargs):
        yield from page.get(result_key, [])


def policy_statements(policy_doc) -> list[dict]:
    """Parse an IAM/S3/KMS policy document (dict or JSON string) into statements."""
    if isinstance(policy_doc, str):
        try:
            policy_doc = json.loads(policy_doc)
        except (ValueError, TypeError):
            return []
    if not isinstance(policy_doc, dict):
        return []
    stmts = policy_doc.get("Statement", [])
    return stmts if isinstance(stmts, list) else [stmts]


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def statement_is_public(stmt: dict) -> bool:
    """True if an Allow statement grants to the public principal (*)."""
    if stmt.get("Effect") != "Allow":
        return False
    principal = stmt.get("Principal", {})
    if principal == "*":
        return True
    if isinstance(principal, dict):
        aws = principal.get("AWS", [])
        return "*" in _as_list(aws)
    return False


def statement_has_wildcard_action(stmt: dict) -> bool:
    actions = _as_list(stmt.get("Action", []))
    return "*" in actions or any(str(a).endswith(":*") and str(a).split(":")[0] == "*" for a in actions) or any(a == "*" for a in actions)


def statement_has_wildcard_resource(stmt: dict) -> bool:
    return "*" in _as_list(stmt.get("Resource", []))
