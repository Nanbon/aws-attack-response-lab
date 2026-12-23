# Exception register

This is the list of scanner findings I chose not to fix, and why. Companies call this a risk exception. Everything here belongs to a lab with fake data, so some of these answers would be different in a real company.

- Owner: me
- Last review: 2026-12-23 (UTC)
- Review again: before I use any of this code outside the lab

## Summary

| Tool | Found | Fixed | Left open, listed here |
|---|---|---|---|
| Checkov 3.4.14 | 39 | 9 | 30 |
| Prowler 5.54.0, four services | 67 | 18 | 48 |
| Prowler 5.54.0, CIS 7.0 | 43 | 6 | 37 |

The Prowler four services numbers do not add up to 67 because 1 result changed without a fix. See `docs/prowler/after.md`.

Each Checkov row has a matching `checkov:skip` comment in the Terraform code. "Count" is how many skips the row covers.

## Checkov: planted mistakes

These are the mistakes I built on purpose for the attacks.

| Check | Where | Why it is there | Risk | How it goes away | Count |
|---|---|---|---|---|---|
| CKV_AWS_79 | `aws_instance.lab_app` | The server allows IMDSv1. Scenario B steals the role keys through it | High. Anyone who can make the server send a web request can take its keys | `lab_mode = fixed` sets IMDSv2 to required | 1 |
| CKV_AWS_273 | `aws_iam_user.lab_dev_ci` | The lab uses an IAM user with a long-lived key. That is the key that leaks in Scenario A | High. A leaked key works until someone turns it off | The user is deleted at the end of every session. Real pipelines should use short-lived roles | 1 |
| CKV_AWS_40 | `aws_iam_user_policy_attachment.lab_dev_ci` | The policy sits right on the user, so the attack can start there | Medium. Permissions on single users are easy to lose track of | Same as above, the user is deleted every session | 1 |

## Checkov: accepted risks

| Check | Where | Why I left it | Risk | I would fix it when | Count |
|---|---|---|---|---|---|
| CKV_AWS_18 | 3 S3 buckets | Access logs need one more bucket. CloudTrail already records reads and writes in the data bucket, and only CloudTrail and my admin login use the other two | Low. I would not see who reads the logs or the query results | The buckets hold real data or more people get access | 3 |
| CKV_AWS_144 | 3 S3 buckets | One region is enough for a lab | Low. If the region is down, I wait | The logs must survive a region outage | 3 |
| CKV_AWS_145 | 3 S3 buckets | Already encrypted by S3 (AES256). My own key adds cost and one more thing to manage | Low. I cannot control or cut off the key myself | Real data goes in, or a rule asks for my own key | 3 |
| CKV2_AWS_62 | 3 S3 buckets | Nothing needs to react to new files | Low | Something has to run when a file arrives | 3 |
| CKV_AWS_35 | `aws_cloudtrail.main` | The log files are already encrypted by S3. See CKV_AWS_145 | Low. Same as CKV_AWS_145 | Same as CKV_AWS_145 | 1 |
| CKV_AWS_252 | `aws_cloudtrail.main` | EventBridge already sends my alerts. This would only announce new log files | Low | Another tool needs to know when a log file arrives | 1 |
| CKV2_AWS_10 | `aws_cloudtrail.main` | Alerts run through EventBridge and I search the logs with Athena | Low. No live search in CloudWatch | I need live log search or metric alarms | 1 |
| CKV_AWS_26 | `aws_sns_topic.alerts` | The alerts leave as plain email anyway, so a key adds little | Low. Alerts hold names and IP addresses, no secrets | Alerts go to a tool instead of email | 1 |
| CKV_AWS_77 | `aws_athena_database.investigation` | The workgroup already encrypts the query results | Low | Results are written outside this workgroup | 1 |
| CKV_AWS_158 | `aws_cloudwatch_log_group.responder` | AWS already encrypts this log group | Low. Same as CKV_AWS_145 | A rule asks for my own key | 1 |
| CKV_AWS_50 | `aws_lambda_function.responder` | One small function, and its log shows every decision | Low | It grows into more than one function | 1 |
| CKV_AWS_115 | `aws_lambda_function.responder` | It runs only a few times per session | Low. Other functions could use up the account limit, but there are none | More functions run in this account | 1 |
| CKV_AWS_117 | `aws_lambda_function.responder` | It only calls AWS APIs and needs nothing inside a VPC | Low | It has to reach something private | 1 |
| CKV_AWS_173 | `aws_lambda_function.responder` | The variables hold names only, no secrets | Low | It needs a secret. Then the secret goes in Secrets Manager | 1 |
| CKV_AWS_272 | `aws_lambda_function.responder` | I am the only one who deploys it, straight from this repo | Medium. Someone with my admin login could swap the code | More than one person can deploy | 1 |
| CKV2_AWS_3 | `aws_guardduty_detector.main` | This lab is one account, and GuardDuty is on in the region I use | Medium. Other regions are not watched by GuardDuty, only by CloudTrail | I use a second region or a second account | 1 |
| CKV_AWS_126 | `aws_instance.lab_app` | Basic monitoring is enough for a server that lives for one session | Low | The server stays up | 1 |
| CKV2_AWS_11 | `aws_vpc.lab` | GuardDuty already reads VPC flow logs by itself, and the VPC lives for one session | Low. I cannot search the network traffic myself | I need network evidence in an investigation | 1 |
| CKV_AWS_130 | `aws_subnet.lab_public` | The server needs a public IP to reach Session Manager. No inbound port is open | Low | I add a NAT gateway or VPC endpoints | 1 |

## Prowler: what is still open in the four services scan

| Check | Severity | Why I left it | I would fix it when |
|---|---|---|---|
| `iam_root_hardware_mfa_enabled` | Critical | The root user already has MFA and no access keys, just not a hardware key. I do not use it day to day | I run an account with real data |
| `iam_aws_attached_policy_no_administrative_privileges`, `iam_role_administratoraccess_policy` | Critical, High | This is my own admin login. It uses MFA and short sessions, and I need it to build the lab | More people work in the account. Then each gets a smaller role |
| `iam_inline_policy_allows_privilege_escalation` | High | This is the responder. Prowler looks at the action names, not at the limits I set. The role can only attach `AWSDenyAll`, and only to `lab-` users. It can also write a policy on `lab-app-role`, which it needs to cut off stolen sessions | The responder covers more than the lab |
| `iam_role_cross_service_confused_deputy_prevention` | High | A service can only get these two roles if someone in my account hands them over | I add a source account condition and test the responder again |
| `iam_root_credentials_management_enabled` | High | This is for companies that manage root users of many accounts in one place | I have more than one account |
| `iam_user_hardware_mfa_enabled`, `iam_user_with_temporary_credentials`, `iam_policy_attached_only_to_group_or_roles` | High, High, Low | The planted robot user again. See the first table | It is deleted every session |
| `iam_role_access_not_stale_to_bedrock` | Medium | AWS made this role and I cannot change it | Not planned |
| `iam_securityaudit_role_created`, `iam_support_role_created` | Low | These roles are for auditors and support staff. I work alone here | Someone else has to review the account |
| `ec2_networkacl_allow_ingress_any_port`, `..._tcp_port_22`, `..._tcp_port_3389` | High, Medium, Medium | These are default network ACLs that let everything in. The security group is the real lock, and the lab one has no inbound rule at all | A server needs an open port |
| `ec2_instance_internet_facing_with_instance_profile`, `ec2_instance_public_ip` | High, Medium | The server needs a public IP to reach Session Manager. See CKV_AWS_130 | Same as CKV_AWS_130 |
| `ec2_ebs_volume_snapshots_exists`, `ec2_ebs_volume_protected_by_backup_plan` | High, Medium | The server holds nothing worth saving. Terraform builds it again | The server keeps real data |
| `s3_bucket_no_mfa_delete`, `cloudtrail_bucket_requires_mfa_delete` | Medium | Only the root user can turn this on, and my root user stays locked | The logs become legal evidence |
| `s3_bucket_object_lock` | Low | CloudTrail log file validation already shows if a log file was changed | The logs become legal evidence |
| `cloudtrail_insights_exist` | Low | GuardDuty already looks for unusual behavior | The account has steady, normal traffic to compare with |
| `cloudtrail_multi_region_enabled_logging_management_events` | Low | False alarm. This Prowler version only accepts an event selector named `Management events selector`. Mine is named `Management events`, and the trail does record them | A newer Prowler version reads it right |
| KMS, access logging, replication, event notifications, detailed monitoring, CloudWatch checks | Medium, Low | Same as the Checkov rows above | Same as the Checkov rows above |

## Prowler: what is still open only in the CIS 7.0 scan

| Service | Failed | Why I left it | I would fix it when |
|---|---|---|---|
| CloudWatch | 15 | CIS wants a CloudWatch alarm for each kind of risky action. I use EventBridge rules and GuardDuty instead, but they do not cover all 15 | I send the trail to CloudWatch |
| AWS Config, Security Hub, Macie, Access Analyzer | 1 each | Extra services for bigger accounts. I left them out to keep the lab small | The account holds real data |
| Bedrock | 1 | I do not use Bedrock | I start using it |
| VPC | 1 | Flow logs. See CKV2_AWS_11 | Same as CKV2_AWS_11 |

## One design choice no scanner flagged

| Choice | Why I left it | Risk | I would fix it when |
|---|---|---|---|
| The lab runs in the management account of my AWS organization | It is the only account I use for this project | Medium. AWS says to keep workloads out of the management account, because organization-wide limits (SCPs) do not apply to it | I add a second account. Then the lab moves there |
