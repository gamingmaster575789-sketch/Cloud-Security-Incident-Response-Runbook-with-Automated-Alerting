"""Automated Playbook 1: Remediate S3 bucket public exposure."""

from __future__ import annotations

import json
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

PUBLIC_ACL_URIS = {
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}

STRICT_PUBLIC_ACCESS_BLOCK = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


def _extract_bucket_name(detail: dict[str, Any]) -> str:
    """Extract the target S3 bucket name from a CloudTrail event detail."""
    params = detail.get("requestParameters") or {}
    if params.get("bucketName"):
        return str(params["bucketName"])

    for resource in detail.get("resources") or []:
        if isinstance(resource, dict) and resource.get("type") == "AWS::S3::Bucket":
            arn = str(resource.get("ARN", ""))
            if arn.startswith("arn:aws:s3:::"):
                return arn.split("arn:aws:s3:::", 1)[1]

    raise ValueError("Unable to determine S3 bucketName from event.")


def _has_public_acl(s3_client: Any, bucket_name: str) -> bool:
    """Return True if the bucket ACL grants access to AllUsers or AuthenticatedUsers."""
    acl = s3_client.get_bucket_acl(Bucket=bucket_name)
    for grant in acl.get("Grants", []):
        grantee = grant.get("Grantee") or {}
        if grantee.get("URI") in PUBLIC_ACL_URIS:
            return True
    return False


def _detect_public_policy_statements(s3_client: Any, bucket_name: str) -> list[str]:
    """Inspect bucket policy for Allow statements with wildcard Principal."""
    try:
        resp = s3_client.get_bucket_policy(Bucket=bucket_name)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "NoSuchBucketPolicy":
            return []
        raise

    policy_doc = json.loads(resp.get("Policy", "{}"))
    findings: list[str] = []
    for idx, stmt in enumerate(policy_doc.get("Statement", [])):
        if stmt.get("Effect") != "Allow":
            continue
        principal = stmt.get("Principal")
        is_wildcard = principal == "*" or (
            isinstance(principal, dict) and principal.get("AWS") == "*"
        )
        if is_wildcard:
            sid = stmt.get("Sid") or f"Statement-{idx}"
            findings.append(str(sid))
    return findings


def remediate_bucket(s3_client: Any, bucket_name: str) -> dict[str, Any]:
    """Enforce S3 Block Public Access and reset public ACLs if present."""
    actions_taken: list[str] = []

    s3_client.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration=STRICT_PUBLIC_ACCESS_BLOCK,
    )
    actions_taken.append("Enabled all 4 S3 Block Public Access settings")

    if _has_public_acl(s3_client, bucket_name):
        s3_client.put_bucket_acl(Bucket=bucket_name, ACL="private")
        actions_taken.append("Reset public bucket ACL to 'private'")

    wildcard_sids = _detect_public_policy_statements(s3_client, bucket_name)
    if wildcard_sids:
        actions_taken.append(
            f"Detected wildcard policy statements (blocked by PublicAccessBlock): {', '.join(wildcard_sids)}"
        )

    return {
        "bucket_name": bucket_name,
        "actions_taken": actions_taken,
        "wildcard_policy_sids": wildcard_sids,
    }


def lambda_handler(
    event: dict[str, Any],
    context: Any = None,
    s3_client: Any | None = None,
    sns_client: Any | None = None,
) -> dict[str, Any]:
    """AWS Lambda entry point for S3 public exposure auto-remediation."""
    detail = extract_cloudtrail_detail(event)
    actor = extract_actor_context(detail)
    bucket_name = _extract_bucket_name(detail)

    exempt_buckets = parse_csv_env("EXEMPT_BUCKETS")
    if bucket_name in exempt_buckets:
        logger.info("Bucket '%s' is in EXEMPT_BUCKETS; skipping remediation.", bucket_name)
        report = {
            "playbook": "S3_PUBLIC_EXPOSURE_REMEDIATION",
            "status": "SKIPPED_EXEMPT",
            "bucket_name": bucket_name,
            "actor": actor,
        }
        publish_sns_alert(
            subject=f"[INFO] Exempt S3 bucket modified: {bucket_name}",
            payload=report,
            sns_client=sns_client,
        )
        return {"statusCode": 200, "report": report}

    s3 = s3_client or get_boto3_client("s3")
    try:
        result = remediate_bucket(s3, bucket_name)
        report = {
            "playbook": "S3_PUBLIC_EXPOSURE_REMEDIATION",
            "status": "REMEDIATED",
            "nist_phase": "Containment",
            "event_name": detail.get("eventName", "unknown"),
            "actor": actor,
            **result,
        }
        publish_sns_alert(
            subject=f"[REMEDIATED] S3 Public Exposure blocked on {bucket_name}",
            payload=report,
            sns_client=sns_client,
        )
        return {"statusCode": 200, "report": report}
    except ClientError as exc:
        error_msg = str(exc)
        logger.error("Failed to remediate S3 bucket '%s': %s", bucket_name, error_msg)
        report = {
            "playbook": "S3_PUBLIC_EXPOSURE_REMEDIATION",
            "status": "REMEDIATION_FAILED",
            "nist_phase": "Containment (Manual Intervention Required)",
            "bucket_name": bucket_name,
            "actor": actor,
            "error": error_msg,
            "manual_action": (
                f"Run: aws s3api put-public-access-block --bucket {bucket_name} "
                "--public-access-block-configuration BlockPublicAcls=true,"
                "IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"
            ),
        }
        publish_sns_alert(
            subject=f"[CRITICAL] Auto-Remediation FAILED for S3 {bucket_name}",
            payload=report,
            sns_client=sns_client,
        )
        return {"statusCode": 500, "report": report}
