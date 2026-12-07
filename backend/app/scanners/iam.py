"""Live IAM scanner (boto3 only). Rules CYP-IAM-001..006.

- Users: login profile + no MFA device -> 001; AdministratorAccess attached -> 002;
  access key older than 90 days -> 003; password never used / user inactive
  > 90 days -> 005.
- Account password policy: no max age or > 90 days -> 004 (account-level).
- Roles: attached AdministratorAccess or wildcard policy -> 006.
"""
from __future__ import annotations

from datetime import datetime, timezone

from botocore.exceptions import ClientError

from app.scanners.base import (
    error_record, make_finding, paginate, policy_statements, rules_for,
    statement_has_wildcard_action,
)

ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"


def _age_days(ts) -> int | None:
    if not ts:
        return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - ts).days


def _policy_doc_has_wildcard(iam, policy_arn: str) -> bool:
    try:
        pol = iam.get_policy(PolicyArn=policy_arn)["Policy"]
        ver = iam.get_policy_version(
            PolicyArn=policy_arn, VersionId=pol["DefaultVersionId"])["PolicyVersion"]
        return any(statement_has_wildcard_action(s)
                   for s in policy_statements(ver.get("Document", {})))
    except ClientError:
        return False


def scan(client, region: str, rules: list[dict]) -> dict:
    r = rules_for(rules, "IAM")
    findings, errors, unscanned = [], [], []

    def emit(rule_id, resource_id, name, rtype, evidence):
        if rule_id in r:
            findings.append(make_finding(r[rule_id], resource_id, name, rtype, region, evidence))

    # --- Account password policy (004) ---
    try:
        pol = client.get_account_password_policy().get("PasswordPolicy", {})
        max_age = pol.get("MaxPasswordAge")
        if max_age is None or max_age > 90:
            emit("CYP-IAM-004", "account", "account", "AWS::IAM::Account",
                 {"max_password_age": max_age})
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "NoSuchEntity":
            emit("CYP-IAM-004", "account", "account", "AWS::IAM::Account",
                 {"max_password_age": None, "policy": "none"})
        else:
            errors.append(error_record("IAM", region, exc))
            unscanned.append("iam:password_policy")

    # --- Users ---
    try:
        users = list(paginate(client, "list_users", "Users"))
    except ClientError as exc:
        errors.append(error_record("IAM", region, exc))
        return {"findings": findings, "errors": errors, "unscanned": ["iam:users"]}
    except Exception as exc:
        errors.append(error_record("IAM", region, exc))
        return {"findings": findings, "errors": errors, "unscanned": ["iam:users"]}

    for user in users:
        uname, arn = user["UserName"], user["Arn"]
        # Console access?
        try:
            client.get_login_profile(UserName=uname)
            console = True
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "NoSuchEntity":
                console = False
            else:
                errors.append(error_record("IAM", region, exc, uname))
                unscanned.append(f"iam:{uname}:login_profile")
                console = False
        # MFA?
        try:
            mfa = client.list_mfa_devices(UserName=uname).get("MFADevices", [])
        except ClientError as exc:
            errors.append(error_record("IAM", region, exc, uname))
            unscanned.append(f"iam:{uname}:mfa")
            mfa = []
        if console and not mfa:
            emit("CYP-IAM-001", arn, uname, "AWS::IAM::User",
                 {"console_access": True, "mfa_devices": 0})
        # Admin policy?
        try:
            attached = client.list_attached_user_policies(UserName=uname).get("AttachedPolicies", [])
            if any(p["PolicyArn"] == ADMIN_POLICY_ARN for p in attached):
                emit("CYP-IAM-002", arn, uname, "AWS::IAM::User",
                     {"policy": "AdministratorAccess"})
        except ClientError as exc:
            errors.append(error_record("IAM", region, exc, uname))
            unscanned.append(f"iam:{uname}:policies")
        # Access keys: age + inactivity
        try:
            keys = client.list_access_keys(UserName=uname).get("AccessKeyMetadata", [])
            for key in keys:
                age = _age_days(key.get("CreateDate"))
                if age is not None and age > 90:
                    emit("CYP-IAM-003", arn, uname, "AWS::IAM::User",
                         {"access_key_id": key["AccessKeyId"], "key_age_days": age})
        except ClientError as exc:
            errors.append(error_record("IAM", region, exc, uname))
            unscanned.append(f"iam:{uname}:access_keys")
        # Inactivity: no password use for > 90 days and account created > 90 days ago
        last_used = user.get("PasswordLastUsed")
        created = user.get("CreateDate")
        if _age_days(last_used) is not None and _age_days(last_used) > 90:
            emit("CYP-IAM-005", arn, uname, "AWS::IAM::User",
                 {"inactive_days": _age_days(last_used)})
        elif last_used is None and _age_days(created) is not None and _age_days(created) > 90:
            emit("CYP-IAM-005", arn, uname, "AWS::IAM::User",
                 {"inactive_days": _age_days(created), "never_used_password": True})

    # --- Roles: wildcard permissions (006) ---
    try:
        roles = list(paginate(client, "list_roles", "Roles"))
    except ClientError as exc:
        errors.append(error_record("IAM", region, exc))
        unscanned.append("iam:roles")
        roles = []
    for role in roles:
        rname, rarn = role["RoleName"], role["Arn"]
        try:
            attached = client.list_attached_role_policies(RoleName=rname).get("AttachedPolicies", [])
            wildcard = any(p["PolicyArn"] == ADMIN_POLICY_ARN for p in attached)
            if not wildcard:
                wildcard = any(_policy_doc_has_wildcard(client, p["PolicyArn"]) for p in attached)
            inline = client.list_role_policies(RoleName=rname).get("PolicyNames", [])
            for pname in inline:
                doc = client.get_role_policy(RoleName=rname, PolicyName=pname).get("PolicyDocument", {})
                if any(statement_has_wildcard_action(s) for s in policy_statements(doc)):
                    wildcard = True
            if wildcard:
                emit("CYP-IAM-006", rarn, rname, "AWS::IAM::Role",
                     {"wildcard_permissions": True})
        except ClientError as exc:
            errors.append(error_record("IAM", region, exc, rname))
            unscanned.append(f"iam:{rname}:policies")

    return {"findings": findings, "errors": errors, "unscanned": unscanned}
