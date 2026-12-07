"""Live EC2 scanner (boto3 only). Rules CYP-EC2-001..007.

- Security groups: port 22 / 3389 open to 0.0.0.0/0 -> 001/002;
  all-protocol ingress from 0.0.0.0/0 -> 004; default SG open -> 006.
- Volumes: Encrypted False -> 003.
- Instances: IMDSv1 (HttpTokens != required) -> 005; public IP -> 007.
"""
from __future__ import annotations

from botocore.exceptions import ClientError

from app.scanners.base import error_record, make_finding, paginate, rules_for


def _open_to_world(perm: dict, from_port=None, to_port=None) -> bool:
    ranges = [r.get("CidrIp") for r in perm.get("IpRanges", [])]
    if "0.0.0.0/0" not in ranges and "::/0" not in [r.get("CidrIpv6") for r in perm.get("Ipv6Ranges", [])]:
        return False
    if from_port is None:
        return True
    return perm.get("FromPort") in (None, from_port) and perm.get("ToPort") in (None, to_port) \
        or (perm.get("FromPort") is not None and perm.get("FromPort") <= from_port
            and perm.get("ToPort") is not None and perm.get("ToPort") >= to_port)


def _port_open(perm: dict, port: int) -> bool:
    cidrs = [r.get("CidrIp") for r in perm.get("IpRanges", [])]
    cidrs6 = [r.get("CidrIpv6") for r in perm.get("Ipv6Ranges", [])]
    if "0.0.0.0/0" not in cidrs and "::/0" not in cidrs6:
        return False
    proto = perm.get("IpProtocol")
    if proto not in ("tcp", "-1"):
        return False
    fp, tp = perm.get("FromPort"), perm.get("ToPort")
    if fp is None or tp is None:
        return proto == "-1"
    return fp <= port <= tp


def scan(client, region: str, rules: list[dict]) -> dict:
    r = rules_for(rules, "EC2")
    findings, errors, unscanned = [], [], []

    def emit(rule_id, resource_id, name, rtype, evidence):
        if rule_id in r:
            findings.append(make_finding(r[rule_id], resource_id, name, rtype, region, evidence))

    # --- Security groups ---
    try:
        groups = list(paginate(client, "describe_security_groups", "SecurityGroups"))
    except ClientError as exc:
        errors.append(error_record("EC2", region, exc))
        return {"findings": findings, "errors": errors, "unscanned": ["ec2:security_groups"]}
    except Exception as exc:
        errors.append(error_record("EC2", region, exc))
        return {"findings": findings, "errors": errors, "unscanned": ["ec2:security_groups"]}

    for sg in groups:
        gid = sg["GroupId"]
        name = sg.get("GroupName", gid)
        ingress = sg.get("IpPermissions", [])
        egress = sg.get("IpPermissionsEgress", [])
        if any(_port_open(p, 22) for p in ingress):
            emit("CYP-EC2-001", gid, name, "AWS::EC2::SecurityGroup",
                 {"port": 22, "cidr": "0.0.0.0/0"})
        if any(_port_open(p, 3389) for p in ingress):
            emit("CYP-EC2-002", gid, name, "AWS::EC2::SecurityGroup",
                 {"port": 3389, "cidr": "0.0.0.0/0"})
        if any(p.get("IpProtocol") == "-1" and _open_to_world(p) for p in ingress):
            emit("CYP-EC2-004", gid, name, "AWS::EC2::SecurityGroup",
                 {"protocol": "all", "cidr": "0.0.0.0/0"})
        if name == "default" and any(_open_to_world(p) for p in ingress + egress):
            emit("CYP-EC2-006", gid, name, "AWS::EC2::SecurityGroup",
                 {"group": "default", "open": True})

    # --- Instances (IMDS + public IP) ---
    try:
        instances = []
        for res in paginate(client, "describe_instances", "Reservations"):
            instances.extend(res.get("Instances", []))
    except ClientError as exc:
        errors.append(error_record("EC2", region, exc))
        instances = []
        unscanned.append("ec2:instances")
    except Exception as exc:
        errors.append(error_record("EC2", region, exc))
        instances = []
        unscanned.append("ec2:instances")

    for inst in instances:
        iid = inst["InstanceId"]
        name = next((t["Value"] for t in inst.get("Tags", []) if t.get("Key") == "Name"), iid)
        meta = inst.get("MetadataOptions", {})
        if meta and meta.get("HttpTokens") != "required":
            emit("CYP-EC2-005", iid, name, "AWS::EC2::Instance",
                 {"http_tokens": meta.get("HttpTokens"), "http_endpoint": meta.get("HttpEndpoint")})
        if inst.get("PublicIpAddress"):
            emit("CYP-EC2-007", iid, name, "AWS::EC2::Instance",
                 {"public_ip": inst["PublicIpAddress"]})

    # --- Volumes (EBS encryption) ---
    try:
        volumes = list(paginate(client, "describe_volumes", "Volumes"))
    except ClientError as exc:
        errors.append(error_record("EC2", region, exc))
        unscanned.append("ec2:volumes")
        volumes = []
    except Exception as exc:
        errors.append(error_record("EC2", region, exc))
        unscanned.append("ec2:volumes")
        volumes = []
    for vol in volumes:
        if not vol.get("Encrypted"):
            emit("CYP-EC2-003", vol["VolumeId"], vol["VolumeId"], "AWS::EC2::Volume",
                 {"encrypted": False})

    return {"findings": findings, "errors": errors, "unscanned": unscanned}
