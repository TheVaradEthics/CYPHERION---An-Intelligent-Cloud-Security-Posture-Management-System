"""Live Lambda scanner (boto3 only). Rules CYP-LAMBDA-001..005.

- Execution role with AdministratorAccess / wildcard policy -> 001
- Function URL with AuthType NONE -> 002
- Deprecated runtime -> 003
- Environment variables that look like plaintext secrets -> 004
- X-Ray tracing not Active -> 005
"""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from app.scanners.base import (
    error_record, make_finding, paginate, policy_statements, rules_for,
    statement_has_wildcard_action,
)

DEPRECATED_RUNTIMES = {
    "python3.8", "python3.9", "nodejs14.x", "nodejs16.x", "nodejs18.x",
    "java8", "java8.al2", "dotnetcore3.1", "dotnet6", "go1.x", "ruby2.7",
    "provided", "provided.al2",
}
SECRET_KEY_RE = re.compile(r"(SECRET|PASSWORD|PASSWD|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY)", re.I)
ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"


def _role_name_from_arn(arn: str) -> str:
    return str(arn).rstrip("/").split("/")[-1]


def scan(client, region: str, rules: list[dict], iam_client=None) -> dict:
    r = rules_for(rules, "Lambda")
    findings, errors, unscanned = [], [], []

    def emit(rule_id, resource_id, name, evidence):
        if rule_id in r:
            findings.append(make_finding(
                r[rule_id], resource_id, name, "AWS::Lambda::Function", region, evidence))

    try:
        functions = list(paginate(client, "list_functions", "Functions"))
    except ClientError as exc:
        errors.append(error_record("Lambda", region, exc))
        return {"findings": findings, "errors": errors, "unscanned": ["lambda:functions"]}
    except Exception as exc:
        errors.append(error_record("Lambda", region, exc))
        return {"findings": findings, "errors": errors, "unscanned": ["lambda:functions"]}

    for fn in functions:
        name = fn["FunctionName"]
        arn = fn.get("FunctionArn", name)
        # Execution role breadth (001) — needs the IAM client
        role_arn = fn.get("Role")
        if role_arn and iam_client is not None:
            try:
                role_name = _role_name_from_arn(role_arn)
                attached = iam_client.list_attached_role_policies(
                    RoleName=role_name).get("AttachedPolicies", [])
                if any(p["PolicyArn"] == ADMIN_POLICY_ARN for p in attached):
                    emit("CYP-LAMBDA-001", arn, name, {"role": role_arn, "policy": "AdministratorAccess"})
                else:
                    for pname in iam_client.list_role_policies(RoleName=role_name).get("PolicyNames", []):
                        doc = iam_client.get_role_policy(
                            RoleName=role_name, PolicyName=pname).get("PolicyDocument", {})
                        if any(statement_has_wildcard_action(s) for s in policy_statements(doc)):
                            emit("CYP-LAMBDA-001", arn, name,
                                 {"role": role_arn, "policy": pname, "wildcard": True})
                            break
            except ClientError as exc:
                errors.append(error_record("Lambda", region, exc, name))
                unscanned.append(f"lambda:{name}:role")
        # Function URL (002)
        try:
            url_cfg = client.get_function_url_config(FunctionName=name)
            if url_cfg.get("AuthType") == "NONE":
                emit("CYP-LAMBDA-002", arn, name,
                     {"function_url": url_cfg.get("FunctionUrl"), "auth_type": "NONE"})
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
                errors.append(error_record("Lambda", region, exc, name))
                unscanned.append(f"lambda:{name}:url")
        # Runtime (003)
        runtime = fn.get("Runtime", "")
        if runtime in DEPRECATED_RUNTIMES:
            emit("CYP-LAMBDA-003", arn, name, {"runtime": runtime})
        # Environment secrets (004)
        env_vars = (fn.get("Environment") or {}).get("Variables", {}) or {}
        secret_keys = [k for k in env_vars if SECRET_KEY_RE.search(k)]
        if secret_keys:
            emit("CYP-LAMBDA-004", arn, name, {"secret_like_env_vars": secret_keys})
        # Tracing (005)
        tracing = (fn.get("TracingConfig") or {}).get("Mode", "PassThrough")
        if tracing != "Active":
            emit("CYP-LAMBDA-005", arn, name, {"tracing": tracing})

    return {"findings": findings, "errors": errors, "unscanned": unscanned}
