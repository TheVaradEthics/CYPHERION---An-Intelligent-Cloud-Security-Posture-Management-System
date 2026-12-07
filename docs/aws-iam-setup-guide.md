# AWS IAM Setup Guide

This guide connects a real AWS account to Cypherion in **read-only** mode. Do it once per AWS account, in the AWS account you want scanned (the *target* account). Cypherion itself runs elsewhere; it never needs your AWS root credentials, access keys, or console password.

**Time needed:** ~15 minutes. **Cost:** no AWS charges for the IAM role itself; the read-only API calls are normal, low-volume AWS API usage.

## 1. What you are creating

A single IAM role in the target account that Cypherion is allowed to assume. The role:

- can be assumed **only** by the Cypherion backend (identified by its own AWS account/role, or — for a local demo — by the operator's own IAM user/role) **and only when the correct ExternalId is presented**;
- grants **read-only** permissions (describe/list/get);
- is **revocable at any time** from the AWS console (delete the role, or remove the trust, and Cypherion immediately loses access).

## 2. Prerequisites

- An AWS account you control (the target account), with console access as an IAM administrator.
- The AWS account ID (12 digits) of the account/identity that runs Cypherion, if Cypherion itself runs in AWS. For a local/Docker run on your own machine, you will instead let your own IAM user assume the role — see step 3 note.
- A random ExternalId. Generate one now (keep it secret; it goes into Cypherion's `.env`/account record, never into the repo):
  - Linux/macOS: `openssl rand -hex 16`
  - PowerShell: `[guid]::NewGuid().ToString() + [guid]::NewGuid().ToString()`

## 3. Create the role (console)

1. Sign in to the **target** AWS account as an administrator.
2. Go to **IAM → Roles → Create role**.
3. Trusted entity type: **AWS account** → **Another AWS account**. Enter the account ID that runs Cypherion (or, for a local run, your own account ID — the trust is to the *account*, and the ExternalId below is what actually gates access).
4. Tick **Require external ID** and paste the ExternalId you generated.
5. Click **Next**. Do **not** attach any AWS managed policy yet — you will attach the least-privilege policy in step 5.
6. Name the role **`CypherionReadOnly`** and add a description: `Read-only cross-account role for the Cypherion CSPM platform (student project).`
7. Create the role, then copy its ARN — it looks like:
   `arn:aws:iam::123456789012:role/CypherionReadOnly`
   (replace `123456789012` with your target account ID).

## 4. Trust policy (what the role trusts)

After creating the role, open it and check the **Trust relationships** tab. It should look like this (replace the account ID and ExternalId with yours):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::111122223333:root" },
      "Action": "sts:AssumeRole",
      "Condition": {
        "StringEquals": {
          "sts:ExternalId": "YOUR-EXTERNAL-ID-HERE"
        }
      }
    }
  ]
}
```

- `Principal` — the AWS account that is allowed to assume the role. Use the Cypherion host account's ID (`111122223333` is a placeholder); for a purely local run, use your own account ID.
- `sts:ExternalId` — the confused-deputy defence. Even if someone learns the role ARN, they cannot assume the role without this value, which only you and Cypherion hold.
- Only `sts:AssumeRole` is allowed. Nothing else.

## 5. Permissions policy (least-privilege, read-only)

Attach **one inline policy** to the role with the JSON below. It is deliberately narrow: the AWS managed `ReadOnlyAccess` policy is broad (it allows reading *everything*, including some data-plane reads), so this policy **does not** use it — it grants only the specific read actions Cypherion needs, service by service.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CypherionReadOnlyInventory",
      "Effect": "Allow",
      "Action": [
        "s3:GetBucketPolicy",
        "s3:GetBucketAcl",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketEncryption",
        "s3:GetBucketLogging",
        "s3:GetBucketVersioning",
        "s3:GetEncryptionConfiguration",
        "s3:ListBucket",
        "s3:ListAllMyBuckets",
        "ec2:DescribeInstances",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeVolumes",
        "ec2:DescribeVpcs",
        "ec2:DescribeSubnets",
        "ec2:DescribeNetworkAcls",
        "ec2:DescribeRouteTables",
        "ec2:DescribeFlowLogs",
        "ec2:DescribeImages",
        "iam:GetUser",
        "iam:GetRole",
        "iam:GetPolicy",
        "iam:GetPolicyVersion",
        "iam:ListUsers",
        "iam:ListRoles",
        "iam:ListPolicies",
        "iam:ListAttachedUserPolicies",
        "iam:ListAttachedRolePolicies",
        "iam:GetUserPolicy",
        "iam:GetRolePolicy",
        "iam:ListAccessKeys",
        "iam:GetAccessKeyLastUsed",
        "iam:ListMFADevices",
        "iam:GetAccountPasswordPolicy",
        "iam:GetAccountSummary",
        "rds:DescribeDBInstances",
        "rds:DescribeDBClusters",
        "rds:DescribeDBSnapshots",
        "rds:ListTagsForResource",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
        "cloudtrail:GetEventSelectors",
        "cloudtrail:ListTrails",
        "kms:DescribeKey",
        "kms:ListKeys",
        "kms:ListAliases",
        "kms:GetKeyPolicy",
        "kms:GetKeyRotationStatus",
        "lambda:GetFunction",
        "lambda:GetFunctionConfiguration",
        "lambda:ListFunctions",
        "lambda:ListTags",
        "sts:GetCallerIdentity",
        "organizations:ListAccounts",
        "organizations:DescribeOrganization"
      ],
      "Resource": "*"
    }
  ]
}
```

Notes on the policy:

- `Resource: "*"` is required because most `Describe*`/`List*`/`Get*` actions do not support resource-level permissions; the restriction is on the **actions**, not the resources.
- `organizations:ListAccounts` / `DescribeOrganization` are included only so multi-account setups can enumerate member accounts; if you do not use AWS Organizations, delete those two lines.
- If a rule needs an action that is missing, the scan for that rule returns `error` for that resource (visible in `scan_results`) rather than failing the whole scan — add the missing read action and re-run.

## 6. What this policy does NOT allow (explicitly)

- **No write, no delete, no modify** — no `Put*`, `Create*`, `Delete*`, `Update*`, `Modify*`, `Attach*`, `Detach*` or `Tag*` actions anywhere.
- **No access to object contents** — there is no `s3:GetObject`, so Cypherion cannot read the files inside your buckets; it can only read bucket *configuration* (policy, ACL, encryption, logging).
- **No secret retrieval** — there is no `secretsmanager:GetSecretValue`, `ssm:GetParameter` (with decryption), `kms:Decrypt` or `iam:CreateAccessKey`. Cypherion cannot read secrets, decrypt data, or create credentials.
- **No data-plane access** — no `rds:Connect`, no EC2 instance access, no Lambda invocation (`lambda:InvokeFunction` is absent).
- **No privilege escalation** — no `iam:PassRole`, no `iam:CreateRole`, no `sts:AssumeRole` *out* of the role to another role.

If you ever see Cypherion attempt an action outside this list, that is a defect — revoke the role and report it.

## 7. Connect Cypherion to the role

In the Cypherion UI (**AWS Accounts → Connect**) or via the API (`POST /api/v1/aws/connect`), provide:

| Field | Value |
|---|---|
| Account ID | Your 12-digit target account ID |
| Name | e.g. `production` |
| Role ARN | `arn:aws:iam::<account-id>:role/CypherionReadOnly` |
| ExternalId | The value from step 2 |
| Regions | The regions to scan (e.g. `ap-south-1`, `us-east-1`) |

Cypherion verifies the role with a test `AssumeRole` + `sts:GetCallerIdentity` before saving. If verification fails, check the trust policy (step 4) and the ExternalId first.

## 8. Test with the AWS CLI

From a machine with AWS CLI credentials for the *Cypherion-side* identity:

```bash
# 1. Assume the role (replace ARN + ExternalId)
aws sts assume-role \
  --role-arn arn:aws:iam::123456789012:role/CypherionReadOnly \
  --role-session-name cypherion-test \
  --external-id YOUR-EXTERNAL-ID-HERE

# 2. Export the returned credentials, then verify read access works…
aws s3api get-bucket-encryption --bucket <a-bucket-name>

# …and that a write is denied (this MUST fail):
aws s3api put-bucket-policy --bucket <a-bucket-name> --policy '{}'
# Expected: An error occurred (AccessDenied) — this confirms read-only.
```

If step 1 fails with `AccessDenied`, the trust policy or ExternalId is wrong. If the write in step 2 *succeeds*, stop and re-check the permissions policy — the role is not read-only.

## 9. Multi-account / multi-region notes

- **One role per target account.** Repeat steps 3–5 in each account; Cypherion stores one `aws_accounts` row per account.
- **Regions** are enabled per account in Cypherion (`aws_regions`); a scan only touches enabled regions. Enable new regions in the UI when you expand.
- **AWS Organizations:** if you manage many accounts, create the role in each member account (via StackSets or Control Tower) with the same name and ExternalId scheme; Cypherion connects to each account separately.
- **Revocation:** delete the role (or edit the trust policy to remove the principal) in any account and Cypherion loses access to that account immediately; existing findings stay in Cypherion as history but are marked stale (their `last_seen_at` stops advancing).

## 10. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `AssumeRole` → AccessDenied | Wrong ExternalId, or wrong principal account | Re-check steps 2 and 4; ExternalId is case-sensitive |
| Role test passes, scan finds 0 resources | Wrong regions enabled | Enable the regions that actually hold resources |
| Some rules return `error` | Missing read action in the policy | Find the action in the worker logs, add that one `Describe*`/`Get*`/`List*` action |
| Scan fails immediately | Role deleted, or session duration | Re-create the role; check the worker logs for the exact AWS error |
