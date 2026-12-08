# Cloud Security Incident Response Runbook & Automated Alerting

A NIST SP 800-61 Rev. 2 aligned Cloud Security Incident Response package for AWS, combining an operational runbook, a CloudFormation monitoring & simulation stack, and automated AWS Lambda alerting and remediation playbooks.

## Repository Structure

- [runbook/S3_Data_Leak_IR_Runbook.md](file:///c:/Users/HP/Downloads/Edquest/CC/runbook/S3_Data_Leak_IR_Runbook.md) — End-to-end Incident Response Runbook (Preparation, Detection, Analysis, Containment, Eradication, Recovery, Post-Incident Activity, and Manual Intervention Guidelines).
- [cloudformation/security-monitoring-stack.yaml](file:///c:/Users/HP/Downloads/Edquest/CC/cloudformation/security-monitoring-stack.yaml) — CloudFormation template provisioning simulated vulnerable resources (`SimulatedSensitiveBucket`, `SimulatedVulnerableSecurityGroup`), CloudTrail, SNS alerting, EventBridge rules, least-privilege IAM roles, and Lambda functions.
- [lambdas/common.py](file:///c:/Users/HP/Downloads/Edquest/CC/lambdas/common.py) — Shared CloudTrail parsing, actor context extraction, logging, and SNS publishing utilities.
- [lambdas/alert_suspicious_api.py](file:///c:/Users/HP/Downloads/Edquest/CC/lambdas/alert_suspicious_api.py) — Suspicious API call detection & SNS alerting Lambda.
- [lambdas/remediate_s3_public_exposure.py](file:///c:/Users/HP/Downloads/Edquest/CC/lambdas/remediate_s3_public_exposure.py) — **Playbook 1:** Auto-remediates public S3 exposure (re-enables Block Public Access, resets public ACLs, flags wildcard policies).
- [lambdas/remediate_open_security_group.py](file:///c:/Users/HP/Downloads/Edquest/CC/lambdas/remediate_open_security_group.py) — **Playbook 2:** Auto-remediates overly permissive Security Group ingress rules (`0.0.0.0/0` and `::/0`).
- [tests/test_lambdas.py](file:///c:/Users/HP/Downloads/Edquest/CC/tests/test_lambdas.py) — Unit tests for all Lambda handlers and edge cases.

## Running Unit Tests

```bash
python -m unittest discover -s tests -v
```

## Deploying to AWS (Simulated Environment)

1. **Package and upload the Lambda code** to an existing S3 deployment bucket:
   ```bash
   cd lambdas
   zip -r ../lambdas.zip .
   cd ..
   aws s3 cp lambdas.zip s3://<YOUR_DEPLOYMENT_BUCKET>/lambdas.zip
   ```

2. **Deploy the CloudFormation stack**:
   ```bash
   aws cloudformation deploy \
     --template-file cloudformation/security-monitoring-stack.yaml \
     --stack-name cloud-ir-monitoring \
     --capabilities CAPABILITY_NAMED_IAM \
     --parameter-overrides \
       EnvironmentName=sim-ir \
       AlertEmail=secops@example.com \
       LambdaCodeBucket=<YOUR_DEPLOYMENT_BUCKET> \
       LambdaCodeKey=lambdas.zip \
       VpcId=<YOUR_VPC_ID>
   ```

3. **Confirm the SNS Email Subscription** from your inbox.

## Simulating Incidents

- **Simulate S3 Public Exposure:**
  ```bash
  aws s3api put-bucket-acl --bucket <SimulatedSensitiveBucketName> --acl public-read
  ```
  *Expected outcome:* EventBridge triggers both `alert_suspicious_api` (SNS `[HIGH] PutBucketAcl`) and `remediate_s3_public_exposure` (re-enables Block Public Access, resets ACL to `private`, sends `[REMEDIATED]` SNS notification).

- **Simulate Open Security Group Exposure:**
  ```bash
  aws ec2 authorize-security-group-ingress \
    --group-id <SimulatedVulnerableSecurityGroupId> \
    --protocol tcp --port 22 --cidr 0.0.0.0/0
  ```
  *Expected outcome:* EventBridge triggers `alert_suspicious_api` and `remediate_open_security_group` (revokes `0.0.0.0/0` on port 22, preserves internal `10.0.0.0/8` rules, sends `[REMEDIATED]` SNS notification).
