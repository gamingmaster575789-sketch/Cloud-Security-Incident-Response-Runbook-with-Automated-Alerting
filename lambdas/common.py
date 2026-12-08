"""Shared utilities for Cloud Security Incident Response Lambda functions."""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone
from typing import Any

import boto3
from botocore.exceptions import ClientError

LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()

logger = logging.getLogger("cloud_ir")
if not logger.handlers:
    handler = logging.StreamHandler()
    formatter = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(name)s - %(message)s"
    )
    handler.setFormatter(formatter)
    logger.addHandler(handler)
logger.setLevel(LOG_LEVEL)


def get_boto3_client(service_name: str) -> Any:
    """Create a boto3 client for the given AWS service."""
    return boto3.client(service_name)


def parse_csv_env(env_var: str, default: str = "") -> set[str]:
    """Parse a comma-separated environment variable into a stripped set of strings."""
    raw = os.environ.get(env_var, default)
    return {item.strip() for item in raw.split(",") if item.strip()}


def extract_cloudtrail_detail(event: dict[str, Any]) -> dict[str, Any]:
    """Extract the CloudTrail event detail from an EventBridge or direct event."""
    if not isinstance(event, dict):
        raise ValueError("Event payload must be a JSON object.")
    detail = event.get("detail")
    if isinstance(detail, dict):
        return detail
    return event


def extract_actor_context(detail: dict[str, Any]) -> dict[str, str]:
    """Extract actor identity and network metadata from a CloudTrail detail block."""
    user_identity = detail.get("userIdentity") or {}
    session_ctx = (user_identity.get("sessionContext") or {}).get("sessionIssuer") or {}

    principal_arn = (
        user_identity.get("arn")
        or session_ctx.get("arn")
        or user_identity.get("principalId")
        or "unknown"
    )
    return {
        "actor_type": str(user_identity.get("type", "unknown")),
        "principal_arn": str(principal_arn),
        "account_id": str(
            detail.get("recipientAccountId")
            or user_identity.get("accountId")
            or "unknown"
        ),
        "source_ip": str(detail.get("sourceIPAddress", "unknown")),
        "user_agent": str(detail.get("userAgent", "unknown")),
        "region": str(detail.get("awsRegion", os.environ.get("AWS_REGION", "unknown"))),
        "event_time": str(
            detail.get("eventTime")
            or datetime.now(timezone.utc).isoformat()
        ),
        "event_id": str(detail.get("eventID", "unknown")),
    }


def publish_sns_alert(
    subject: str,
    payload: dict[str, Any],
    topic_arn: str | None = None,
    sns_client: Any | None = None,
) -> dict[str, Any]:
    """Publish a structured security alert to the configured SNS topic.

    SNS Subject is truncated to 100 characters to comply with AWS SNS limits.
    """
    target_topic = topic_arn or os.environ.get("SNS_TOPIC_ARN", "")
    if not target_topic:
        raise ValueError("SNS_TOPIC_ARN is not configured.")

    client = sns_client or get_boto3_client("sns")
    safe_subject = subject[:100]
    message = json.dumps(payload, indent=2, default=str)

    try:
        response = client.publish(
            TopicArn=target_topic,
            Subject=safe_subject,
            Message=message,
        )
        logger.info(
            "Published SNS alert '%s' (MessageId=%s)",
            safe_subject,
            response.get("MessageId"),
        )
        return response
    except ClientError as exc:
        logger.error("Failed to publish SNS alert to %s: %s", target_topic, exc)
        raise
