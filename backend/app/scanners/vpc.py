"""Live VPC scanner (boto3 only, via the EC2 client). Rules CYP-VPC-001..005.

- No flow logs for the VPC -> 001
- Default security group open -> 002
- Subnet auto-assigns public IPs -> 003
- NACL allows all inbound from 0.0.0.0/0 -> 004
- No S3 gateway VPC endpoint -> 005
"""
from __future__ import annotations

from botocore.exceptions import ClientError

from app.scanners.base import error_record, make_finding, paginate, rules_for


def scan(client, region: str, rules: list[dict]) -> dict:
    r = rules_for(rules, "VPC")
    findings, errors, unscanned = [], [], []

    def emit(rule_id, resource_id, name, rtype, evidence):
        if rule_id in r:
            findings.append(make_finding(r[rule_id], resource_id, name, rtype, region, evidence))

    try:
        vpcs = list(paginate(client, "describe_vpcs", "Vpcs"))
    except ClientError as exc:
        errors.append(error_record("VPC", region, exc))
        return {"findings": findings, "errors": errors, "unscanned": ["vpc:vpcs"]}
    except Exception as exc:
        errors.append(error_record("VPC", region, exc))
        return {"findings": findings, "errors": errors, "unscanned": ["vpc:vpcs"]}

    # Flow logs (all VPCs at once)
    try:
        flow_logs = list(paginate(client, "describe_flow_logs", "FlowLogs"))
        logged = {fl.get("ResourceId") for fl in flow_logs}
    except ClientError as exc:
        errors.append(error_record("VPC", region, exc))
        unscanned.append("vpc:flow_logs")
        logged = set()
    # S3 gateway endpoints
    try:
        endpoints = list(paginate(client, "describe_vpc_endpoints", "VpcEndpoints"))
        s3_endpoint_vpcs = {ep.get("VpcId") for ep in endpoints
                            if "s3" in str(ep.get("ServiceName", "")).lower()
                            and ep.get("VpcEndpointType") == "Gateway"}
    except ClientError as exc:
        errors.append(error_record("VPC", region, exc))
        unscanned.append("vpc:endpoints")
        s3_endpoint_vpcs = set()

    for vpc in vpcs:
        vid = vpc["VpcId"]
        name = next((t["Value"] for t in vpc.get("Tags", []) if t.get("Key") == "Name"), vid)
        if vid not in logged:
            emit("CYP-VPC-001", vid, name, "AWS::EC2::VPC", {"flow_logs": False})
        if vid not in s3_endpoint_vpcs:
            emit("CYP-VPC-005", vid, name, "AWS::EC2::VPC", {"s3_gateway_endpoint": False})

    # Default security groups
    try:
        groups = list(paginate(client, "describe_security_groups", "SecurityGroups"))
        for sg in groups:
            if sg.get("GroupName") != "default":
                continue
            open_ingress = any(
                "0.0.0.0/0" in [x.get("CidrIp") for x in p.get("IpRanges", [])]
                for p in sg.get("IpPermissions", []))
            open_egress = any(
                "0.0.0.0/0" in [x.get("CidrIp") for x in p.get("IpRanges", [])]
                for p in sg.get("IpPermissionsEgress", []))
            if open_ingress or open_egress:
                emit("CYP-VPC-002", sg["GroupId"], sg["GroupId"],
                     "AWS::EC2::SecurityGroup", {"default_sg_open": True})
    except ClientError as exc:
        errors.append(error_record("VPC", region, exc))
        unscanned.append("vpc:security_groups")

    # Subnets: auto-assign public IP
    try:
        for subnet in paginate(client, "describe_subnets", "Subnets"):
            if subnet.get("MapPublicIpOnLaunch"):
                emit("CYP-VPC-003", subnet["SubnetId"], subnet["SubnetId"],
                     "AWS::EC2::Subnet", {"map_public_ip_on_launch": True})
    except ClientError as exc:
        errors.append(error_record("VPC", region, exc))
        unscanned.append("vpc:subnets")

    # NACLs: allow-all inbound
    try:
        for acl in paginate(client, "describe_network_acls", "NetworkAcls"):
            for entry in acl.get("Entries", []):
                if entry.get("Egress"):
                    continue
                if entry.get("RuleAction") == "allow" and entry.get("CidrBlock") == "0.0.0.0/0" \
                        and entry.get("Protocol") == "-1":
                    emit("CYP-VPC-004", acl["NetworkAclId"], acl["NetworkAclId"],
                         "AWS::EC2::NetworkAcl", {"rule": entry.get("RuleNumber")})
                    break
    except ClientError as exc:
        errors.append(error_record("VPC", region, exc))
        unscanned.append("vpc:nacls")

    return {"findings": findings, "errors": errors, "unscanned": unscanned}
