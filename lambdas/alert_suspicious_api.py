"""Lambda function to detect and alert on suspicious AWS API calls via SNS."""

from __future__ import annotations

from typing import Any

from common import (
    extract_actor_context,
    extract_cloudtrail_detail,
    logger,
    publish_sns_alert,
)

# Mapping of high-risk CloudTrail API calls to severity, category, and recommended action.
SUSPICIOUS_API_CATALOG: dict[str, dict[str, str]] = {
    "DeleteBucketPublicAccessBlock": {
        "severity": "CRITICAL",
        "category": "S3_PUBLIC_EXPOSURE",
        "mitre": "T1530 - Data from Cloud Storage",
        "recommended_action": "Verify authorization; auto-remediation playbook should re-enable Block Public Access.",
    },
    "PutBucketPublicAccessBlock": {
        "severity": "HIGH",
        "category": "S3_PUBLIC_EXPOSURE",
        "mitre": "T1530 - Data from Cloud Storage",
        "recommended_action": "Confirm all four Block Public Access flags remain enabled.",
    },
    "PutBucketAcl": {
        "severity": "HIGH",
        "category": "S3_PUBLIC_EXPOSURE",
        "mitre": "T1530 - Data from Cloud Storage",
        "recommended_action": "Inspect bucket ACL for AllUsers/AuthenticatedUsers grants.",
    },
    "PutBucketPolicy": {
        "severity": "HIGH",
        "category": "S3_POLICY_CHANGE",
        "mitre": "T1530 - Data from Cloud Storage",
        "recommended_action": "Review bucket policy for wildcard principals or cross-account access.",
    },
    "AuthorizeSecurityGroupIngress": {
        "severity": "HIGH",
        "category": "NETWORK_EXPOSURE",
        "mitre": "T1562.007 - Impair Defenses: Disable or Modify Cloud Firewall",
        "recommended_action": "Verify CIDR ranges and ports; revoke 0.0.0.0/0 or ::/0 on admin ports.",
    },
    "StopLogging": {
        "severity": "CRITICAL",
        "category": "DEFENSE_EVASION",
        "mitre": "T1562.008 - Impair Defenses: Disable Cloud Logs",
        "recommended_action": "Immediately re-enable CloudTrail logging and investigate actor credentials.",
    },
    "DeleteTrail": {
        "severity": "CRITICAL",
        "category": "DEFENSE_EVASION",
        "mitre": "T1562.008 - Impair Defenses: Disable Cloud Logs",
        "recommended_action": "Recreate trail immediately and revoke compromised IAM credentials.",
    },
    "CreateAccessKey": {
        "severity": "MEDIUM",
        "category": "IAM_PERSISTENCE",
        "mitre": "T1098.001 - Account Manipulation: Additional Cloud Credentials",
        "recommended_action": "Confirm whether the new access key was requested through approved IAM workflows.",
    },
    "AttachUserPolicy": {
        "severity": "HIGH",
        "category": "PRIVILEGE_ESCALATION",
        "mitre": "T1098 - Account Manipulation",
        "recommended_action": "Verify attached policy scope; check for AdministratorAccess escalation.",
    },
}


def _extract_target_resource(detail: dict[str, Any]) -> str:
    """Identify the primary AWS resource targeted by the API call."""
    params = detail.get("requestParameters") or {}
    if "bucketName" in params:
        return f"s3://{params['bucketName']}"
    if "groupId" in params:
        return f"sg:{params['groupId']}"
    if "name" in params:
        return str(params["name"])
    if "userName" in params:
        return f"iam:user/{params['userName']}"

    resources = detail.get("resources") or []
    if resources and isinstance(resources[0], dict):
        return str(resources[0].get("ARN") or resources[0].get("type") or "unknown")
    return "unknown"


def build_alert_payload(event: dict[str, Any]) -> dict[str, Any]:
    """Build a structured security alert payload from a CloudTrail EventBridge event."""
    detail = extract_cloudtrail_detail(event)
    event_name = str(detail.get("eventName", "UnknownAPICall"))
    event_source = str(detail.get("eventSource", "unknown"))
    actor = extract_actor_context(detail)
    target = _extract_target_resource(detail)

    catalog_entry = SUSPICIOUS_API_CATALOG.get(
        event_name,
        {
            "severity": "MEDIUM",
            "category": "SUSPICIOUS_API_ACTIVITY",
            "mitre": "Unmapped",
            "recommended_action": "Review CloudTrail event details and validate with resource owner.",
        },
    )

    error_code = detail.get("errorCode")
    api_status = f"FAILED ({error_code})" if error_code else "SUCCEEDED"

    return {
        "alert_type": "SUSPICIOUS_API_CALL",
        "severity": catalog_entry["severity"],
        "category": catalog_entry["category"],
        "mitre_attack": catalog_entry["mitre"],
        "nist_phase": "Detection & Analysis",
        "event_name": event_name,
        "event_source": event_source,
        "api_status": api_status,
        "target_resource": target,
        "actor": actor,
        "recommended_action": catalog_entry["recommended_action"],
        "request_parameters": detail.get("requestParameters") or {},
    }


def lambda_handler(
    event: dict[str, Any],
    context: Any = None,
    sns_client: Any | None = None,
) -> dict[str, Any]:
    """AWS Lambda entry point for suspicious API call alerting."""
    payload = build_alert_payload(event)
    subject = (
        f"[{payload['severity']}] {payload['event_name']} on {payload['target_resource']}"
    )
    logger.info("Suspicious API detected: %s", subject)
    publish_sns_alert(subject=subject, payload=payload, sns_client=sns_client)
    return {
        "statusCode": 200,
        "alert": payload,
    }
