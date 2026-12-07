"""Live scanner tests with moto-mocked boto3 (no real AWS)."""
import boto3
from botocore.exceptions import ClientError
from moto import mock_aws
from unittest.mock import MagicMock

from app.scanners import ec2 as ec2_scanner
from app.scanners import s3 as s3_scanner
from app.scanners import scan_service
from app.services.rule_catalog import RULE_CATALOG


def _s3_public_bucket(s3):
    s3.create_bucket(Bucket="public-bucket")
    s3.put_bucket_acl(Bucket="public-bucket", ACL="public-read")


def test_s3_public_bucket_detected():
    with mock_aws():
        s3 = boto3.client("s3", region_name="us-east-1")
        _s3_public_bucket(s3)
        result = s3_scanner.scan(s3, "us-east-1", RULE_CATALOG)
        rule_ids = {f["rule_id"] for f in result["findings"]}
        assert "CYP-S3-001" in rule_ids
        public = [f for f in result["findings"] if f["rule_id"] == "CYP-S3-001"][0]
        assert public["resource_id"] == "arn:aws:s3:::public-bucket"
        assert public["source"] == "aws" and public["mode"] == "live"


def test_s3_clean_bucket_no_public_finding():
    with mock_aws():
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="clean-bucket")
        result = s3_scanner.scan(s3, "us-east-1", RULE_CATALOG)
        rule_ids = {f["rule_id"] for f in result["findings"]}
        assert "CYP-S3-001" not in rule_ids
        assert "CYP-S3-006" not in rule_ids


def test_ec2_open_ssh_detected():
    with mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        sg = ec2.create_security_group(GroupName="web-sg", Description="web")["GroupId"]
        ec2.authorize_security_group_ingress(
            GroupId=sg, IpPermissions=[{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
        result = ec2_scanner.scan(ec2, "us-east-1", RULE_CATALOG)
        ssh = [f for f in result["findings"] if f["rule_id"] == "CYP-EC2-001"]
        assert len(ssh) == 1
        assert ssh[0]["resource_id"] == sg
        assert "CYP-EC2-002" not in {f["rule_id"] for f in result["findings"]}


def test_clean_resources_produce_no_target_findings():
    with mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        ec2.create_security_group(GroupName="clean-sg", Description="clean")
        result = ec2_scanner.scan(ec2, "us-east-1", RULE_CATALOG)
        rule_ids = {f["rule_id"] for f in result["findings"]}
        assert "CYP-EC2-001" not in rule_ids
        assert "CYP-EC2-002" not in rule_ids
        assert "CYP-EC2-004" not in rule_ids


def test_access_denied_handled_as_partial_not_secure():
    client = MagicMock()
    client.list_buckets.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "denied"}}, "ListBuckets")
    result = s3_scanner.scan(client, "us-east-1", RULE_CATALOG)
    assert result["findings"] == []
    assert len(result["errors"]) == 1
    assert result["errors"][0]["error_code"] == "AccessDenied"
    assert result["errors"][0]["partial"] is True
    assert result["unscanned"]  # never reported secure


def test_scan_service_aggregates_across_services():
    with mock_aws():
        session = boto3.Session(region_name="us-east-1")
        s3 = session.client("s3", region_name="us-east-1")
        _s3_public_bucket(s3)
        ec2 = session.client("ec2", region_name="us-east-1")
        sg = ec2.create_security_group(GroupName="web-sg", Description="web")["GroupId"]
        ec2.authorize_security_group_ingress(
            GroupId=sg, IpPermissions=[{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
        out = scan_service(None, session, "us-east-1", RULE_CATALOG)
        rule_ids = {d["rule_id"] for d in out if not d.get("error_record")}
        assert "CYP-S3-001" in rule_ids
        assert "CYP-EC2-001" in rule_ids
        # every returned dict is either a finding or an error record
        assert all(("rule_id" in d) or d.get("error_record") for d in out)
