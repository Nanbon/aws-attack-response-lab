# Prowler scan: before the fixes

Prowler checks an AWS account against security best practices. This is the scan I ran while the planted mistakes were still in the lab. The scan after the fixes is in `after.md` and uses the same layout.

## Scan details

| Item | Value |
|---|---|
| Date | 2026-12-22, 22:05 UTC |
| Tool | Prowler 5.54.0 |
| Region | us-east-1 |
| Lab mode | vulnerable |
| What was running | Foundation and lab |

Commands:

- Four services: `prowler aws --profile lab-admin --region us-east-1 --services iam s3 ec2 cloudtrail`
- CIS checklist: `prowler aws --profile lab-admin --region us-east-1 --compliance cis_7.0_aws`

The full reports contain my account ID, so they are not in this repo.

## Summary

| Scan | Failed | Passed |
|---|---|---|
| Four services | 67 | 128 |
| CIS AWS Foundations 7.0 | 43 | 41 |

## Planted mistakes

| Mistake | Prowler check | Severity | Result | Used in |
|---|---|---|---|---|
| `lab-dev-ci` can rewrite its own policy | `iam_policy_allows_privilege_escalation` | High | FAIL | Scenario A, step A3 |
| The lab server allows IMDSv1 | `ec2_instance_imdsv2_enabled` | High | FAIL | Scenario B, step B1 |

## Four services: failed results by severity

| Service | Critical | High | Medium | Low | Total |
|---|---|---|---|---|---|
| IAM | 2 | 8 | 8 | 4 | 22 |
| S3 | 0 | 1 | 12 | 12 | 25 |
| EC2 | 0 | 7 | 6 | 1 | 14 |
| CloudTrail | 0 | 0 | 3 | 3 | 6 |
| Total | 2 | 16 | 29 | 20 | 67 |

## CIS AWS Foundations 7.0: failed results by section

| Section | Level 1 | Level 2 | Total |
|---|---|---|---|
| 2 Identity and Access Management | 6 | 2 | 8 |
| 3 Storage | 1 | 5 | 6 |
| 4 Logging | 1 | 3 | 4 |
| 5 Monitoring | 9 | 7 | 16 |
| 6 Networking | 8 | 0 | 8 |
| 7 Machine Learning | 0 | 1 | 1 |
| Total | 25 | 18 | 43 |

## Four services: all failed checks

One row per check. "Count" is how many resources failed it. The 47 checks below add up to the 67 failed results.

| Service | Severity | Check | Count | Where |
|---|---|---|---|---|
| IAM | Critical | `iam_aws_attached_policy_no_administrative_privileges` | 1 | `AdministratorAccess` |
| IAM | Critical | `iam_root_hardware_mfa_enabled` | 1 | Root user |
| IAM | High | `iam_inline_policy_allows_privilege_escalation` | 1 | `lab-responder-role` |
| IAM | High | `iam_policy_allows_privilege_escalation` | 1 | `lab-dev-ci-policy` |
| IAM | High | `iam_role_administratoraccess_policy` | 1 | Admin login role |
| IAM | High | `iam_role_cross_service_confused_deputy_prevention` | 2 | `lab-app-role`, `lab-responder-role` |
| IAM | High | `iam_root_credentials_management_enabled` | 1 | Account |
| IAM | High | `iam_user_hardware_mfa_enabled` | 1 | `lab-dev-ci` |
| IAM | High | `iam_user_with_temporary_credentials` | 1 | `lab-dev-ci` |
| IAM | Medium | `iam_password_policy_expires_passwords_within_90_days_or_less` | 1 | Account |
| IAM | Medium | `iam_password_policy_minimum_length_14` | 1 | Account |
| IAM | Medium | `iam_password_policy_number` | 1 | Account |
| IAM | Medium | `iam_password_policy_reuse_24` | 1 | Account |
| IAM | Medium | `iam_password_policy_symbol` | 1 | Account |
| IAM | Medium | `iam_password_policy_uppercase` | 1 | Account |
| IAM | Medium | `iam_role_access_not_stale_to_bedrock` | 2 | Admin login role, `AWSServiceRoleForSupport` |
| IAM | Low | `iam_password_policy_lowercase` | 1 | Account |
| IAM | Low | `iam_policy_attached_only_to_group_or_roles` | 1 | `lab-dev-ci` |
| IAM | Low | `iam_securityaudit_role_created` | 1 | Account |
| IAM | Low | `iam_support_role_created` | 1 | Account |
| S3 | High | `s3_account_level_public_access_blocks` | 1 | Account |
| S3 | Medium | `s3_bucket_kms_encryption` | 3 | All 3 lab buckets |
| S3 | Medium | `s3_bucket_no_mfa_delete` | 3 | All 3 lab buckets |
| S3 | Medium | `s3_bucket_object_versioning` | 2 | Athena results bucket, data bucket |
| S3 | Medium | `s3_bucket_secure_transport_policy` | 1 | Data bucket |
| S3 | Medium | `s3_bucket_server_access_logging_enabled` | 3 | All 3 lab buckets |
| S3 | Low | `s3_bucket_cross_region_replication` | 3 | All 3 lab buckets |
| S3 | Low | `s3_bucket_event_notifications_enabled` | 3 | All 3 lab buckets |
| S3 | Low | `s3_bucket_lifecycle_enabled` | 3 | All 3 lab buckets |
| S3 | Low | `s3_bucket_object_lock` | 3 | All 3 lab buckets |
| EC2 | High | `ec2_ebs_default_encryption` | 1 | Account |
| EC2 | High | `ec2_ebs_volume_snapshots_exists` | 1 | Lab server disk |
| EC2 | High | `ec2_instance_account_imdsv2_enabled` | 1 | Account |
| EC2 | High | `ec2_instance_imdsv2_enabled` | 1 | Lab server |
| EC2 | High | `ec2_instance_internet_facing_with_instance_profile` | 1 | Lab server |
| EC2 | High | `ec2_networkacl_allow_ingress_any_port` | 2 | 2 network ACLs |
| EC2 | Medium | `ec2_ebs_volume_protected_by_backup_plan` | 1 | Lab server disk |
| EC2 | Medium | `ec2_instance_public_ip` | 1 | Lab server |
| EC2 | Medium | `ec2_networkacl_allow_ingress_tcp_port_22` | 2 | 2 network ACLs |
| EC2 | Medium | `ec2_networkacl_allow_ingress_tcp_port_3389` | 2 | 2 network ACLs |
| EC2 | Low | `ec2_instance_detailed_monitoring_enabled` | 1 | Lab server |
| CloudTrail | Medium | `cloudtrail_bucket_requires_mfa_delete` | 1 | `lab-trail` |
| CloudTrail | Medium | `cloudtrail_kms_encryption_enabled` | 1 | `lab-trail` |
| CloudTrail | Medium | `cloudtrail_logs_s3_bucket_access_logging_enabled` | 1 | `lab-trail` |
| CloudTrail | Low | `cloudtrail_cloudwatch_logging_enabled` | 1 | `lab-trail` |
| CloudTrail | Low | `cloudtrail_insights_exist` | 1 | `lab-trail` |
| CloudTrail | Low | `cloudtrail_multi_region_enabled_logging_management_events` | 1 | Account |

"Account" means a setting for the whole AWS account, not one resource.

## Screenshots

- `screenshots/phase10-prowler-before.png`: results table for the four services
