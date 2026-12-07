"""Live KMS scanner (boto3 only). Rules CYP-KMS-001..004.

- Key rotation disabled -> 001
- Key policy Principal "*" -> 002; kms:Decrypt granted broadly -> 003;
  key policy grants an external AWS account -> 004
"""
from __future__ import annotations

from botocore.exceptions import ClientError

from app.scanners.base import (
    error_record, make_finding, paginate, policy_statements, rules_for,
    statement_is_public,
)


def _account_from_arn(arn: str) -> str:
    parts = str(arn).split(":")
    return parts[4] if len(parts) > 4 else ""


def scan(client, region: str, rules: list[dict]) -> dict:
    r = rules_for(rules, "KMS")
    findings, errors, unscanned = [], [], []

    def emit(rule_id, key_id, evidence):
        if rule_id in r:
            findings.append(make_finding(
                r[rule_id], key_id, key_id, "AWS::KMS::Key", region, evidence))

    try:
        keys = list(paginate(client, "list_keys", "Keys"))
    except ClientError as exc:
        errors.append(error_record("KMS", region, exc))
        return {"findings": findings, "errors": errors, "unscanned": ["kms:keys"]}
    except Exception as exc:
        errors.append(error_record("KMS", region, exc))
        return {"findings": findings, "errors": errors, "unscanned": ["kms:keys"]}

    for key in keys:
        kid = key["KeyId"]
        try:
            meta = client.describe_key(KeyId=kid).get("KeyMetadata", {})
        except ClientError as exc:
            errors.append(error_record("KMS", region, exc, kid))
            unscanned.append(f"kms:{kid}:describe")
            continue
        if meta.get("KeyManager") != "CUSTOMER":
            continue  # AWS-managed keys cannot be rotated/configured by the customer
        arn = meta.get("Arn", kid)
        own_account = _account_from_arn(arn)
        # Rotation
        try:
            rot = client.get_key_rotation_status(KeyId=kid)
            if not rot.get("KeyRotationEnabled"):
                emit("CYP-KMS-001", arn, {"rotation": False})
        except ClientError as exc:
            errors.append(error_record("KMS", region, exc, kid))
            unscanned.append(f"kms:{kid}:rotation")
        # Key policy
        try:
            policy = client.get_key_policy(KeyId=kid, PolicyName="default").get("Policy", "")
            stmts = policy_statements(policy)
            if any(statement_is_public(s) for s in stmts):
                emit("CYP-KMS-002", arn, {"key_policy": "Principal *"})
            for s in stmts:
                actions = s.get("Action", [])
                actions = actions if isinstance(actions, list) else [actions]
                if s.get("Effect") == "Allow" and "kms:Decrypt" in actions:
                    principal = s.get("Principal", {})
                    aws_principals = principal.get("AWS", []) if isinstance(principal, dict) else []
                    aws_principals = aws_principals if isinstance(aws_principals, list) else [aws_principals]
                    if "*" in aws_principals or len(aws_principals) > 5:
                        emit("CYP-KMS-003", arn, {"kms_decrypt": "broad principals"})
                        break
                    external = [p for p in aws_principals
                                if isinstance(p, str) and p.startswith("arn:aws:iam::")
                                and _account_from_arn(p) not in ("", own_account)]
                    if external:
                        emit("CYP-KMS-004", arn, {"external_accounts": external})
                        break
        except ClientError as exc:
            errors.append(error_record("KMS", region, exc, kid))
            unscanned.append(f"kms:{kid}:policy")

    return {"findings": findings, "errors": errors, "unscanned": unscanned}
