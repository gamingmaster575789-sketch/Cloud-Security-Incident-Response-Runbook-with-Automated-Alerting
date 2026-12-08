"""Automated Playbook 2: Remediate overly permissive EC2 Security Group ingress rules."""

from __future__ import annotations

from typing import Any

from botocore.exceptions import ClientError

from common import (
    extract_actor_context,
    extract_cloudtrail_detail,
    get_boto3_client,
    logger,
    parse_csv_env,
    publish_sns_alert,
)

OPEN_IPV4_CIDR = "0.0.0.0/0"
OPEN_IPV6_CIDR = "::/0"


def _extract_group_id(detail: dict[str, Any]) -> str:
    """Extract the target Security Group ID from a CloudTrail event detail."""
    params = detail.get("requestParameters") or {}
    if params.get("groupId"):
        return str(params["groupId"])

    modify_req = params.get("ModifySecurityGroupRulesRequest") or {}
    if modify_req.get("GroupId"):
        return str(modify_req["GroupId"])

    for resource in detail.get("resources") or []:
        if isinstance(resource, dict) and resource.get("type") == "AWS::EC2::SecurityGroup":
            arn = str(resource.get("ARN", ""))
            if "/sg-" in arn:
                return "sg-" + arn.split("/sg-", 1)[1]

    raise ValueError("Unable to determine Security Group groupId from event.")


def _is_port_explicitly_allowed(permission: dict[str, Any], allowed_ports: set[str]) -> bool:
    """Return True only if the rule is single-port TCP and in ALLOWED_PUBLIC_PORTS."""
    if not allowed_ports:
        return False
    if permission.get("IpProtocol") != "tcp":
        return False
    from_port = permission.get("FromPort")
    to_port = permission.get("ToPort")
    if from_port is None or to_port is None or from_port != to_port:
        return False
    return str(from_port) in allowed_ports


def find_offending_ingress_rules(
    ip_permissions: list[dict[str, Any]],
    allowed_ports: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Return minimal IpPermissions entries containing only 0.0.0.0/0 or ::/0 ranges."""
    allowed = allowed_ports or set()
    offending: list[dict[str, Any]] = []

    for perm in ip_permissions:
        if _is_port_explicitly_allowed(perm, allowed):
            continue

        open_ipv4 = [
            r for r in perm.get("IpRanges", []) if r.get("CidrIp") == OPEN_IPV4_CIDR
        ]
        open_ipv6 = [
            r for r in perm.get("Ipv6Ranges", []) if r.get("CidrIpv6") == OPEN_IPV6_CIDR
        ]

        if not open_ipv4 and not open_ipv6:
            continue

        entry: dict[str, Any] = {"IpProtocol": perm["IpProtocol"]}
        if "FromPort" in perm:
            entry["FromPort"] = perm["FromPort"]
        if "ToPort" in perm:
            entry["ToPort"] = perm["ToPort"]
        if open_ipv4:
            entry["IpRanges"] = open_ipv4
        if open_ipv6:
            entry["Ipv6Ranges"] = open_ipv6
        offending.append(entry)

    return offending


def remediate_security_group(
    ec2_client: Any,
    group_id: str,
    allowed_ports: set[str] | None = None,
) -> dict[str, Any]:
    """Inspect a Security Group and revoke overly permissive public ingress rules."""
    resp = ec2_client.describe_security_groups(GroupIds=[group_id])
    groups = resp.get("SecurityGroups", [])
    if not groups:
        raise ValueError(f"Security group '{group_id}' not found.")

    ip_permissions = groups[0].get("IpPermissions", [])
    offending = find_offending_ingress_rules(ip_permissions, allowed_ports=allowed_ports)

    if not offending:
        return {
            "group_id": group_id,
            "revoked_rules": [],
            "remediated": False,
        }

    ec2_client.revoke_security_group_ingress(
        GroupId=group_id,
        IpPermissions=offending,
    )
    return {
        "group_id": group_id,
        "revoked_rules": offending,
        "remediated": True,
    }


def lambda_handler(
    event: dict[str, Any],
    context: Any = None,
    ec2_client: Any | None = None,
    sns_client: Any | None = None,
) -> dict[str, Any]:
    """AWS Lambda entry point for Security Group auto-remediation."""
    detail = extract_cloudtrail_detail(event)
    actor = extract_actor_context(detail)
    group_id = _extract_group_id(detail)

    exempt_groups = parse_csv_env("EXEMPT_SECURITY_GROUPS")
    if group_id in exempt_groups:
        logger.info("Security Group '%s' is in EXEMPT_SECURITY_GROUPS; skipping.", group_id)
        report = {
            "playbook": "OPEN_SECURITY_GROUP_REMEDIATION",
            "status": "SKIPPED_EXEMPT",
            "group_id": group_id,
            "actor": actor,
        }
        publish_sns_alert(
            subject=f"[INFO] Exempt Security Group modified: {group_id}",
            payload=report,
            sns_client=sns_client,
        )
        return {"statusCode": 200, "report": report}

    allowed_ports = parse_csv_env("ALLOWED_PUBLIC_PORTS")
    ec2 = ec2_client or get_boto3_client("ec2")

    try:
        result = remediate_security_group(ec2, group_id, allowed_ports=allowed_ports)
        status = "REMEDIATED" if result["remediated"] else "NO_ACTION_NEEDED"
        report = {
            "playbook": "OPEN_SECURITY_GROUP_REMEDIATION",
            "status": status,
            "nist_phase": "Containment",
            "event_name": detail.get("eventName", "unknown"),
            "actor": actor,
            **result,
        }
        if result["remediated"]:
            publish_sns_alert(
                subject=f"[REMEDIATED] Revoked public ingress on {group_id}",
                payload=report,
                sns_client=sns_client,
            )
        return {"statusCode": 200, "report": report}
    except ClientError as exc:
        error_msg = str(exc)
        logger.error("Failed to remediate Security Group '%s': %s", group_id, error_msg)
        report = {
            "playbook": "OPEN_SECURITY_GROUP_REMEDIATION",
            "status": "REMEDIATION_FAILED",
            "nist_phase": "Containment (Manual Intervention Required)",
            "group_id": group_id,
            "actor": actor,
            "error": error_msg,
            "manual_action": (
                f"Run: aws ec2 describe-security-groups --group-ids {group_id} && "
                f"aws ec2 revoke-security-group-ingress --group-id {group_id} "
                "--protocol tcp --port 22 --cidr 0.0.0.0/0"
            ),
        }
        publish_sns_alert(
            subject=f"[CRITICAL] Auto-Remediation FAILED for SG {group_id}",
            payload=report,
            sns_client=sns_client,
        )
        return {"statusCode": 500, "report": report}
