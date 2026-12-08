"""Unit tests for Cloud Security Incident Response Lambda functions."""

from __future__ import annotations

import json
import os
import sys
import types
import unittest
from pathlib import Path
from unittest.mock import MagicMock

# Provide lightweight boto3 / botocore stubs when running in an offline test environment.
if "botocore.exceptions" not in sys.modules:
    botocore_mod = types.ModuleType("botocore")
    botocore_exc = types.ModuleType("botocore.exceptions")

    class ClientError(Exception):
        def __init__(self, error_response: dict, operation_name: str) -> None:
            self.response = error_response
            self.operation_name = operation_name
            msg = error_response.get("Error", {}).get("Message", operation_name)
            super().__init__(msg)

    botocore_exc.ClientError = ClientError
    sys.modules["botocore"] = botocore_mod
    sys.modules["botocore.exceptions"] = botocore_exc

if "boto3" not in sys.modules:
    boto3_mod = types.ModuleType("boto3")
    boto3_mod.client = MagicMock()
    sys.modules["boto3"] = boto3_mod

LAMBDAS_DIR = Path(__file__).resolve().parent.parent / "lambdas"
if str(LAMBDAS_DIR) not in sys.path:
    sys.path.insert(0, str(LAMBDAS_DIR))

from botocore.exceptions import ClientError  # noqa: E402
import alert_suspicious_api  # noqa: E402
import remediate_open_security_group  # noqa: E402
import remediate_s3_public_exposure  # noqa: E402


def _make_cloudtrail_event(
    event_name: str,
    event_source: str,
    request_params: dict,
    error_code: str | None = None,
) -> dict:
    detail: dict = {
        "eventVersion": "1.08",
        "eventID": "evt-12345",
        "eventTime": "2026-12-08T12:00:00Z",
        "eventName": event_name,
        "eventSource": event_source,
        "awsRegion": "us-east-1",
        "sourceIPAddress": "198.51.100.42",
        "userAgent": "aws-cli/2.15.0",
        "recipientAccountId": "111122223333",
        "userIdentity": {
            "type": "IAMUser",
            "arn": "arn:aws:iam::111122223333:user/compromised-dev",
            "accountId": "111122223333",
        },
        "requestParameters": request_params,
    }
    if error_code:
        detail["errorCode"] = error_code
    return {
        "version": "0",
        "source": f"aws.{event_source.split('.')[0]}",
        "detail-type": "AWS API Call via CloudTrail",
        "detail": detail,
    }


class TestAlertSuspiciousApi(unittest.TestCase):
    def setUp(self) -> None:
        os.environ["SNS_TOPIC_ARN"] = "arn:aws:sns:us-east-1:111122223333:sec-alerts"
        self.sns = MagicMock()
        self.sns.publish.return_value = {"MessageId": "msg-001"}

    def test_critical_s3_event_publishes_sns_alert(self) -> None:
        event = _make_cloudtrail_event(
            "DeleteBucketPublicAccessBlock",
            "s3.amazonaws.com",
            {"bucketName": "corp-sensitive-data"},
        )
        resp = alert_suspicious_api.lambda_handler(event, sns_client=self.sns)

        self.assertEqual(resp["statusCode"], 200)
        self.assertEqual(resp["alert"]["severity"], "CRITICAL")
        self.assertEqual(resp["alert"]["target_resource"], "s3://corp-sensitive-data")
        self.assertEqual(resp["alert"]["api_status"], "SUCCEEDED")
        self.sns.publish.assert_called_once()
        call_kwargs = self.sns.publish.call_args.kwargs
        self.assertIn("[CRITICAL] DeleteBucketPublicAccessBlock", call_kwargs["Subject"])
        self.assertLessEqual(len(call_kwargs["Subject"]), 100)

    def test_failed_api_call_records_error_code(self) -> None:
        event = _make_cloudtrail_event(
            "StopLogging",
            "cloudtrail.amazonaws.com",
            {"name": "org-trail"},
            error_code="AccessDenied",
        )
        resp = alert_suspicious_api.lambda_handler(event, sns_client=self.sns)
        self.assertEqual(resp["alert"]["api_status"], "FAILED (AccessDenied)")
        self.assertEqual(resp["alert"]["severity"], "CRITICAL")


class TestRemediateS3PublicExposure(unittest.TestCase):
    def setUp(self) -> None:
        os.environ["SNS_TOPIC_ARN"] = "arn:aws:sns:us-east-1:111122223333:sec-alerts"
        os.environ.pop("EXEMPT_BUCKETS", None)
        self.s3 = MagicMock()
        self.sns = MagicMock()
        self.sns.publish.return_value = {"MessageId": "msg-002"}

    def test_remediates_public_acl_and_wildcard_policy(self) -> None:
        self.s3.get_bucket_acl.return_value = {
            "Grants": [
                {
                    "Grantee": {
                        "Type": "Group",
                        "URI": "http://acs.amazonaws.com/groups/global/AllUsers",
                    },
                    "Permission": "READ",
                }
            ]
        }
        self.s3.get_bucket_policy.return_value = {
            "Policy": json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Sid": "PublicRead",
                            "Effect": "Allow",
                            "Principal": "*",
                            "Action": "s3:GetObject",
                            "Resource": "arn:aws:s3:::corp-sensitive-data/*",
                        }
                    ],
                }
            )
        }

        event = _make_cloudtrail_event(
            "PutBucketAcl",
            "s3.amazonaws.com",
            {"bucketName": "corp-sensitive-data"},
        )
        resp = remediate_s3_public_exposure.lambda_handler(
            event, s3_client=self.s3, sns_client=self.sns
        )

        self.assertEqual(resp["statusCode"], 200)
        self.assertEqual(resp["report"]["status"], "REMEDIATED")
        self.assertEqual(resp["report"]["wildcard_policy_sids"], ["PublicRead"])
        self.s3.put_public_access_block.assert_called_once()
        self.s3.put_bucket_acl.assert_called_once_with(
            Bucket="corp-sensitive-data", ACL="private"
        )
        self.sns.publish.assert_called_once()

    def test_skips_exempt_bucket(self) -> None:
        os.environ["EXEMPT_BUCKETS"] = "public-assets-bucket, other-bucket"
        event = _make_cloudtrail_event(
            "PutBucketPolicy",
            "s3.amazonaws.com",
            {"bucketName": "public-assets-bucket"},
        )
        resp = remediate_s3_public_exposure.lambda_handler(
            event, s3_client=self.s3, sns_client=self.sns
        )

        self.assertEqual(resp["statusCode"], 200)
        self.assertEqual(resp["report"]["status"], "SKIPPED_EXEMPT")
        self.s3.put_public_access_block.assert_not_called()

    def test_handles_access_denied_gracefully(self) -> None:
        self.s3.put_public_access_block.side_effect = ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "Blocked by SCP"}},
            "PutPublicAccessBlock",
        )
        event = _make_cloudtrail_event(
            "DeleteBucketPublicAccessBlock",
            "s3.amazonaws.com",
            {"bucketName": "corp-sensitive-data"},
        )
        resp = remediate_s3_public_exposure.lambda_handler(
            event, s3_client=self.s3, sns_client=self.sns
        )

        self.assertEqual(resp["statusCode"], 500)
        self.assertEqual(resp["report"]["status"], "REMEDIATION_FAILED")
        self.assertIn("put-public-access-block", resp["report"]["manual_action"])


class TestRemediateOpenSecurityGroup(unittest.TestCase):
    def setUp(self) -> None:
        os.environ["SNS_TOPIC_ARN"] = "arn:aws:sns:us-east-1:111122223333:sec-alerts"
        os.environ.pop("EXEMPT_SECURITY_GROUPS", None)
        os.environ.pop("ALLOWED_PUBLIC_PORTS", None)
        self.ec2 = MagicMock()
        self.sns = MagicMock()
        self.sns.publish.return_value = {"MessageId": "msg-003"}

    def test_revokes_only_open_cidrs_and_preserves_allowed_ports(self) -> None:
        os.environ["ALLOWED_PUBLIC_PORTS"] = "443"
        self.ec2.describe_security_groups.return_value = {
            "SecurityGroups": [
                {
                    "GroupId": "sg-0123456789abcdef0",
                    "IpPermissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 22,
                            "ToPort": 22,
                            "IpRanges": [
                                {"CidrIp": "0.0.0.0/0"},
                                {"CidrIp": "10.0.0.0/8"},
                            ],
                            "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
                        },
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 443,
                            "ToPort": 443,
                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        },
                    ],
                }
            ]
        }

        event = _make_cloudtrail_event(
            "AuthorizeSecurityGroupIngress",
            "ec2.amazonaws.com",
            {"groupId": "sg-0123456789abcdef0"},
        )
        resp = remediate_open_security_group.lambda_handler(
            event, ec2_client=self.ec2, sns_client=self.sns
        )

        self.assertEqual(resp["statusCode"], 200)
        self.assertEqual(resp["report"]["status"], "REMEDIATED")
        revoked = resp["report"]["revoked_rules"]
        self.assertEqual(len(revoked), 1)
        self.assertEqual(revoked[0]["FromPort"], 22)
        self.assertEqual(revoked[0]["IpRanges"], [{"CidrIp": "0.0.0.0/0"}])
        self.assertEqual(revoked[0]["Ipv6Ranges"], [{"CidrIpv6": "::/0"}])
        self.ec2.revoke_security_group_ingress.assert_called_once_with(
            GroupId="sg-0123456789abcdef0",
            IpPermissions=revoked,
        )

    def test_no_action_when_only_private_cidrs_present(self) -> None:
        self.ec2.describe_security_groups.return_value = {
            "SecurityGroups": [
                {
                    "GroupId": "sg-private123",
                    "IpPermissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 22,
                            "ToPort": 22,
                            "IpRanges": [{"CidrIp": "10.20.0.0/16"}],
                        }
                    ],
                }
            ]
        }
        event = _make_cloudtrail_event(
            "AuthorizeSecurityGroupIngress",
            "ec2.amazonaws.com",
            {"groupId": "sg-private123"},
        )
        resp = remediate_open_security_group.lambda_handler(
            event, ec2_client=self.ec2, sns_client=self.sns
        )

        self.assertEqual(resp["statusCode"], 200)
        self.assertEqual(resp["report"]["status"], "NO_ACTION_NEEDED")
        self.ec2.revoke_security_group_ingress.assert_not_called()
        self.sns.publish.assert_not_called()


if __name__ == "__main__":
    unittest.main()
