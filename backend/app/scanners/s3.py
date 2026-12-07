"""Live S3 scanner (boto3 only). Rules CYP-S3-001..007.

Detection (per bucket, in the scanned region):
- public ACL grant to AllUsers/AuthenticatedUsers -> CYP-S3-001
- bucket policy statement with Principal "*" -> CYP-S3-006
- Block Public Access missing or any setting False -> CYP-S3-005
- server access logging off -> CYP-S3-002
- no default encryption -> CYP-S3-003
- versioning not Enabled -> CYP-S3-004; versioning on but MFA Delete off -> CYP-S3-007
"""
from __future__ import annotations

from botocore.exceptions import ClientError

from app.scanners.base import (
    error_record, is_not_found, make_finding, policy_statements,
    rules_for, statement_is_public,
)

PUBLIC_URIS = {
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}


def _bucket_region(s3, bucket: str) -> str | None:
    try:
        loc = s3.get_bucket_location(Bucket=bucket).get("LocationConstraint")
    except ClientError:
        return None
    # us-east-1 buckets return None in real AWS.
    return loc or "us-east-1"


def scan(client, region: str, rules: list[dict]) -> dict:
    r = rules_for(rules, "S3")
    findings, errors, unscanned = [], [], []

    def emit(rule_id, bucket, evidence):
        if rule_id in r:
            findings.append(make_finding(
                r[rule_id], f"arn:aws:s3:::{bucket}", bucket,
                "AWS::S3::Bucket", region, evidence))

    try:
        buckets = [b["Name"] for b in client.list_buckets().get("Buckets", [])]
    except ClientError as exc:
        errors.append(error_record("S3", region, exc))
        return {"findings": findings, "errors": errors, "unscanned": ["s3:list_buckets"]}
    except Exception as exc:  # endpoint / network errors
        errors.append(error_record("S3", region, exc))
        return {"findings": findings, "errors": errors, "unscanned": ["s3:list_buckets"]}

    for bucket in buckets:
        if _bucket_region(client, bucket) != region:
            continue  # another region's scanner owns this bucket
        # --- ACL (public grant) ---
        try:
            acl = client.get_bucket_acl(Bucket=bucket)
            public = any(
                g.get("Grantee", {}).get("URI") in PUBLIC_URIS
                for g in acl.get("Grants", []))
            if public:
                emit("CYP-S3-001", bucket, {"acl": "public grant to AllUsers/AuthenticatedUsers",
                                            "grants": acl.get("Grants", [])})
        except ClientError as exc:
            if not is_not_found(exc):
                errors.append(error_record("S3", region, exc, bucket))
                unscanned.append(f"s3:{bucket}:acl")
        # --- Bucket policy (public principal) ---
        try:
            policy = client.get_bucket_policy(Bucket=bucket).get("Policy", "")
            if any(statement_is_public(s) for s in policy_statements(policy)):
                emit("CYP-S3-006", bucket, {"policy": "statement grants Principal *"})
        except ClientError as exc:
            if error_code_of(exc) not in ("NoSuchBucketPolicy",):
                if not is_not_found(exc):
                    errors.append(error_record("S3", region, exc, bucket))
                    unscanned.append(f"s3:{bucket}:policy")
        # --- Block Public Access ---
        try:
            pab = client.get_public_access_block(Bucket=bucket).get("PublicAccessBlockConfiguration", {})
            if not all(pab.get(k) for k in ("BlockPublicAcls", "IgnorePublicAcls",
                                            "BlockPublicPolicy", "RestrictPublicBuckets")):
                emit("CYP-S3-005", bucket, {"public_access_block": pab})
        except ClientError as exc:
            if error_code_of(exc) == "NoSuchPublicAccessBlockConfiguration":
                emit("CYP-S3-005", bucket, {"public_access_block": "not configured"})
            elif not is_not_found(exc):
                errors.append(error_record("S3", region, exc, bucket))
                unscanned.append(f"s3:{bucket}:public_access_block")
        # --- Logging ---
        try:
            logging = client.get_bucket_logging(Bucket=bucket)
            if not logging.get("LoggingEnabled"):
                emit("CYP-S3-002", bucket, {"logging": "disabled"})
        except ClientError as exc:
            if not is_not_found(exc):
                errors.append(error_record("S3", region, exc, bucket))
                unscanned.append(f"s3:{bucket}:logging")
        # --- Encryption ---
        try:
            client.get_bucket_encryption(Bucket=bucket)
        except ClientError as exc:
            if error_code_of(exc) == "ServerSideEncryptionConfigurationNotFoundError":
                emit("CYP-S3-003", bucket, {"encryption": "no default encryption"})
            elif not is_not_found(exc):
                errors.append(error_record("S3", region, exc, bucket))
                unscanned.append(f"s3:{bucket}:encryption")
        # --- Versioning / MFA Delete ---
        try:
            ver = client.get_bucket_versioning(Bucket=bucket)
            if ver.get("Status") != "Enabled":
                emit("CYP-S3-004", bucket, {"versioning": ver.get("Status", "Suspended/Disabled")})
            elif ver.get("MFADelete") != "Enabled":
                emit("CYP-S3-007", bucket, {"versioning": "Enabled", "mfa_delete": ver.get("MFADelete", "Disabled")})
        except ClientError as exc:
            if not is_not_found(exc):
                errors.append(error_record("S3", region, exc, bucket))
                unscanned.append(f"s3:{bucket}:versioning")

    return {"findings": findings, "errors": errors, "unscanned": unscanned}


def error_code_of(exc: ClientError) -> str:
    return str(exc.response.get("Error", {}).get("Code", ""))
