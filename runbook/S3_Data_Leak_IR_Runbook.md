# Cloud Security Incident Response Runbook: S3 Bucket Data Leak & Perimeter Exposure

**Document ID:** `IR-RUNBOOK-AWS-001`  
**Framework Alignment:** NIST SP 800-61 Rev. 2 (Computer Security Incident Handling Guide)  
**Target Environment:** AWS (Simulated & Production CloudFormation Stack)  
**Primary Incident Scenario:** Unauthorized S3 Bucket Public Exposure & Potential Data Exfiltration (with supporting Network Perimeter / Security Group Exposure Playbook)

---

## 1. Incident Classification & SLA Matrix

| Severity | Criteria | Initial Triage SLA | Containment SLA | Escalation |
| :--- | :--- | :--- | :--- | :--- |
| **CRITICAL (P1)** | Sensitive S3 bucket exposed publicly (`DeleteBucketPublicAccessBlock`, public ACL/Policy) with confirmed or suspected external `GetObject` access, or CloudTrail disabled (`StopLogging`). | ≤ 15 minutes | Automated (< 5 sec) / Manual ≤ 15 min | Security Lead, CISO, Legal/Compliance |
| **HIGH (P2)** | S3 bucket policy/ACL modified to public without confirmed exfiltration, or Security Group opened (`0.0.0.0/0` / `::/0`) on admin/DB ports (`22`, `3389`, `3306`, `5432`). | ≤ 30 minutes | Automated (< 5 sec) / Manual ≤ 30 min | Cloud Security On-Call, Platform Owner |
| **MEDIUM (P3)** | Suspicious IAM activity (`CreateAccessKey`, failed `StopLogging`) or non-sensitive resource misconfiguration. | ≤ 2 hours | ≤ 4 hours | Cloud Security On-Call |

---

## 2. Automated Detection & Response Architecture

```mermaid
flowchart LR
    A["AWS API Call<br/>(S3 / EC2 / CloudTrail / IAM)"] --> B["AWS CloudTrail"]
    B --> C["Amazon EventBridge Rules"]
    C --> D["alert_suspicious_api.py<br/>(Detection & Enrichment)"]
    C --> E["remediate_s3_public_exposure.py<br/>(Playbook 1: Containment)"]
    C --> F["remediate_open_security_group.py<br/>(Playbook 2: Containment)"]
    D --> G["Amazon SNS Topic<br/>(Security Alerts)"]
    E --> G
    F --> G
    G --> H["SOC / On-Call Engineer<br/>(Analysis & Manual Fallback)"]
```

---

## 3. NIST Incident Response Lifecycle

### Phase 1: Preparation

Before an incident occurs, verify the following baseline controls are deployed via [security-monitoring-stack.yaml](file:///c:/Users/HP/Downloads/Edquest/CC/cloudformation/security-monitoring-stack.yaml):

1. **Audit Logging:** Multi-region CloudTrail (`SecurityAuditTrail`) is active with log file validation enabled. For production buckets containing PII/PHI, enable **S3 Data Events** (`s3:GetObject`, `s3:ListBucket`) and **S3 Server Access Logging**.
2. **Alerting Channel:** Confirm the `SecurityAlertsTopic` SNS subscription (`AlertEmail`) is confirmed by the SOC/on-call distribution list.
3. **Automated Playbooks:**
   - [alert_suspicious_api.py](file:///c:/Users/HP/Downloads/Edquest/CC/lambdas/alert_suspicious_api.py) — alerts on high-risk API calls.
   - [remediate_s3_public_exposure.py](file:///c:/Users/HP/Downloads/Edquest/CC/lambdas/remediate_s3_public_exposure.py) — enforces S3 Block Public Access and resets public ACLs.
   - [remediate_open_security_group.py](file:///c:/Users/HP/Downloads/Edquest/CC/lambdas/remediate_open_security_group.py) — revokes `0.0.0.0/0` and `::/0` ingress rules.
4. **Exemption Lists:** Maintain `EXEMPT_BUCKETS` (e.g., CloudTrail log bucket or approved static web buckets) and `ALLOWED_PUBLIC_PORTS` (e.g., `80,443` for public ALBs) in Lambda environment variables.

---

### Phase 2: Detection

#### Automated Triggers
EventBridge monitors CloudTrail management events in near real time and triggers `alert_suspicious_api.py` on:
- **S3 Exposure:** `DeleteBucketPublicAccessBlock`, `PutBucketPublicAccessBlock`, `PutBucketAcl`, `PutBucketPolicy`
- **Network Exposure:** `AuthorizeSecurityGroupIngress`, `ModifySecurityGroupRules`
- **Defense Evasion / Persistence:** `StopLogging`, `DeleteTrail`, `CreateAccessKey`, `AttachUserPolicy`

#### Key Indicators of Compromise (IoCs)
- SNS alert with `[CRITICAL]` or `[HIGH]` severity from `SecurityAlertsTopic`.
- `sourceIPAddress` originating outside corporate VPN/NAT ranges or from Tor/anonymizer ASNs.
- `userAgent` indicating automated scripting (`Boto3`, `python-requests`, `aws-cli`) from an interactive human user account, or unusual session times.
- Multiple rapid `PutBucketAcl` / `PutBucketPolicy` calls followed by `ListObjectsV2` or `GetObject` spikes.

---

### Phase 3: Analysis

Once an alert is received, the on-call engineer performs triage within the SLA window:

1. **Validate the Alert & Actor Context:**
   - Review the SNS JSON payload (`actor.principal_arn`, `actor.source_ip`, `actor.user_agent`, `target_resource`, `api_status`).
   - Confirm with the principal owner (via Slack/PagerDuty) whether the change was part of an approved change ticket.
2. **Verify Automated Containment Status:**
   - Check for a follow-up `[REMEDIATED]` SNS notification from `remediate_s3_public_exposure.py` or `remediate_open_security_group.py`.
   - If `[CRITICAL] Auto-Remediation FAILED` is received, immediately jump to [Section 4: Manual Intervention Guidelines](#4-manual-intervention-guidelines).
3. **Determine Scope of Exposure & Data Access:**
   - **Window of Exposure:** Calculate `T_remediated - T_exposed` from CloudTrail timestamps.
   - **Data Access Check:** Query CloudTrail Data Events / S3 Server Access Logs (via Amazon Athena or CloudTrail Lake) for `GetObject`, `ListObjects`, or `ListObjectsV2` during the exposure window:
     ```sql
     SELECT eventTime, sourceIPAddress, userIdentity.arn, eventName,
            json_extract_scalar(requestParameters, '$.bucketName') AS bucket,
            json_extract_scalar(requestParameters, '$.key') AS object_key
     FROM cloudtrail_logs
     WHERE eventSource = 's3.amazonaws.com'
       AND eventName IN ('GetObject', 'ListObjects', 'ListObjectsV2')
       AND eventTime BETWEEN '2026-12-08T11:50:00Z' AND '2026-12-08T12:10:00Z'
     ORDER BY eventTime ASC;
     ```
   - **Data Classification:** Identify what objects reside in the bucket (PII, credentials, customer data, internal docs) to determine regulatory/breach notification obligations.

---

### Phase 4: Containment

#### Automated Containment (Seconds)
- **Playbook 1 (`remediate_s3_public_exposure.py`):**
  1. Calls `s3:PutBucketPublicAccessBlock` setting all four flags (`BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, `RestrictPublicBuckets`) to `True`.
  2. Checks `s3:GetBucketAcl`; if `AllUsers` or `AuthenticatedUsers` grants exist, resets ACL to `private`.
  3. Scans the bucket policy for `Allow` statements with `Principal: "*"` and reports any `Sid`s in the SNS alert.
- **Playbook 2 (`remediate_open_security_group.py`):**
  1. Calls `ec2:DescribeSecurityGroups` on the modified group.
  2. Strips only `0.0.0.0/0` and `::/0` CIDR ranges from non-exempt ports via `ec2:RevokeSecurityGroupIngress`, preserving legitimate internal CIDR rules.

#### Short-Term Manual Containment (If Compromise Is Suspected)
If the actor's credentials are compromised, **Block Public Access alone is insufficient** because the attacker can still access the bucket *authenticated* as that IAM principal:
1. Attach an explicit `Deny` inline policy to the compromised IAM user/role.
2. Revoke active STS sessions (`aws iam put-user-policy` with `aws:TokenIssueTime` condition).
3. Apply an emergency quarantine bucket policy denying all principals except the IR break-glass role.

---

### Phase 5: Eradication

Remove all attacker footholds and root causes:

1. **Clean Bucket Policy & Replication:**
   - Remove any wildcard or unauthorized cross-account statements flagged in `wildcard_policy_sids`.
   - Verify no unauthorized S3 Replication rules (`aws s3api get-bucket-replication`) or Event Notifications (`aws s3api get-bucket-notification-configuration`) were added to exfiltrate future writes.
2. **Credential & IAM Cleanup:**
   - Disable and delete compromised IAM access keys (`aws iam update-access-key --status Inactive`).
   - Rotate any secrets/API keys stored in the exposed bucket (assume anything readable during the exposure window was exfiltrated).
   - Audit CloudTrail for persistence actions by the same actor (`CreateUser`, `CreateAccessKey`, `AttachUserPolicy`, `CreateRole`, `PutRolePolicy`).
3. **KMS Key Policy Audit:**
   - If objects were SSE-KMS encrypted, verify the KMS key policy was not modified to grant external account access (`kms:PutKeyPolicy`).

---

### Phase 6: Recovery

Safely restore normal operations and validate security posture:

1. **Restore Known-Good Configuration:**
   - Re-apply the authoritative CloudFormation/Terraform configuration (drift detection & stack update) to restore intended bucket policies, encryption, and security group rules.
2. **Object Integrity Verification:**
   - If the attacker deleted or overwrote objects, use S3 Versioning (`aws s3api list-object-versions`) to remove delete markers and restore prior object versions.
3. **Re-enable Application Access:**
   - Remove temporary quarantine Deny policies once credentials are rotated and validated.
   - Monitor CloudWatch Logs, CloudTrail, and SNS alerts for 24–48 hours for any recurrence.

---

### Phase 7: Post-Incident Activity

1. **Timeline & Root Cause Analysis (RCA):** Document exact timestamps (exposure, detection, containment, eradication, recovery) and how the actor gained initial access.
2. **Preventive Guardrails:**
   - Enable **Account-Level S3 Block Public Access** (`aws s3control put-public-access-block`) if no public buckets are needed in the account.
   - Deploy AWS Organizations **Service Control Policies (SCPs)** preventing `cloudtrail:StopLogging`, `cloudtrail:DeleteTrail`, and `s3:DeleteBucketPublicAccessBlock`.
3. **Runbook & Playbook Updates:** Update `SUSPICIOUS_API_CATALOG` or EventBridge rules with any new TTPs observed during the incident.

---

## 4. Manual Intervention Guidelines (Automation Fallback)

Use these step-by-step procedures whenever automated Lambda remediation fails (`REMEDIATION_FAILED`) or is insufficient for the threat scenario.

### Scenario A: S3 Auto-Remediation Lambda Fails (`AccessDenied` / Throttling / SCP Block)

**Symptom:** SNS alert `[CRITICAL] Auto-Remediation FAILED for S3 <bucket-name>`.

1. **Authenticate** to the target AWS account using an IR break-glass / SecurityAdmin role.
2. **Enforce Block Public Access** immediately:
   ```bash
   aws s3api put-public-access-block \
     --bucket <BUCKET_NAME> \
     --public-access-block-configuration \
     "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"
   ```
3. **Reset Bucket ACL** to private:
   ```bash
   aws s3api put-bucket-acl --bucket <BUCKET_NAME> --acl private
   ```
4. **Inspect & Clean Bucket Policy:**
   ```bash
   aws s3api get-bucket-policy --bucket <BUCKET_NAME> --output text
   # If malicious or wildcard statements exist and no legitimate policy is required:
   aws s3api delete-bucket-policy --bucket <BUCKET_NAME>
   ```
5. **Investigate Lambda Failure:** Check `/aws/lambda/<env>-remediate-s3-exposure` in CloudWatch Logs to fix the IAM/SCP issue.

---

### Scenario B: Active Data Exfiltration via Compromised IAM Credentials or Presigned URLs

**Symptom:** `GetObject` calls continue from external IPs *after* S3 Block Public Access is enabled.

1. **Identify the Principal** from CloudTrail (`userIdentity.arn` and `userIdentity.accessKeyId`).
2. **Disable the Access Key** (for IAM users):
   ```bash
   aws iam update-access-key \
     --user-name <USERNAME> \
     --access-key-id <ACCESS_KEY_ID> \
     --status Inactive
   ```
3. **Revoke Active Temporary Sessions** (for IAM roles/federated users, or to invalidate presigned URLs generated by that role):
   Attach an inline deny-all-prior-sessions policy (`AWSRevokeOlderSessions`):
   ```bash
   aws iam put-role-policy \
     --role-name <ROLE_NAME> \
     --policy-name EmergencyRevokeOlderSessions \
     --policy-document '{
       "Version": "2012-10-17",
       "Statement": [{
         "Effect": "Deny",
         "Action": "*",
         "Resource": "*",
         "Condition": {
           "DateLessThan": {"aws:TokenIssueTime": "'"$(date -u +%Y-%m-%dT%H:%M:%SZ)"'"}
         }
       }]
     }'
   ```
4. **Apply Emergency Quarantine Bucket Policy** (blocks all access except the IR role):
   ```bash
   aws s3api put-bucket-policy --bucket <BUCKET_NAME> --policy '{
     "Version": "2012-10-17",
     "Statement": [{
       "Sid": "EmergencyIRQuarantine",
       "Effect": "Deny",
       "Principal": "*",
       "Action": "s3:*",
       "Resource": [
         "arn:aws:s3:::<BUCKET_NAME>",
         "arn:aws:s3:::<BUCKET_NAME>/*"
       ],
       "Condition": {
         "StringNotLike": {
           "aws:PrincipalArn": "arn:aws:iam::<ACCOUNT_ID>:role/<IR_ADMIN_ROLE>"
         }
       }
     }]
   }'
   ```

---

### Scenario C: Security Group Remediation Fails or Host Behind Exposed SG Is Compromised

**Symptom:** SNS alert `[CRITICAL] Auto-Remediation FAILED for SG <sg-id>` OR GuardDuty/VPC Flow Logs show successful inbound SSH/RDP connections from an attacker IP.

1. **Manually Revoke Open Ingress Rules:**
   ```bash
   aws ec2 describe-security-groups --group-ids <SG_ID>
   aws ec2 revoke-security-group-ingress --group-id <SG_ID> \
     --protocol tcp --port 22 --cidr 0.0.0.0/0
   ```
2. **Isolate Compromised EC2 Instance (Do NOT Terminate Immediately — Preserve Forensics):**
   - Create an empty **Forensic Quarantine Security Group** (no ingress, no egress) and attach it to the instance:
     ```bash
     aws ec2 modify-instance-attribute \
       --instance-id <INSTANCE_ID> \
       --groups <QUARANTINE_SG_ID>
     ```
   - Snapshot EBS volumes for forensic analysis before any remediation or termination:
     ```bash
     aws ec2 create-snapshot --volume-id <VOLUME_ID> \
       --description "IR-Forensic-Snapshot-$(date -u +%Y%m%d)"
     ```

---

### Scenario D: CloudTrail Tampering (`StopLogging` / `DeleteTrail`)

**Symptom:** SNS alert `[CRITICAL] StopLogging` or `DeleteTrail`.

1. **Immediately Re-enable Logging:**
   ```bash
   aws cloudtrail start-logging --name <TRAIL_NAME>
   ```
2. **If Deleted, Recreate Trail** from CloudFormation (`aws cloudformation deploy`) and verify `CloudTrailLogsBucket` still has log file validation enabled.
3. **Contain the Actor:** Treat any `StopLogging` / `DeleteTrail` event by a non-break-glass principal as a **P1 active compromise** and execute **Scenario B** immediately.
