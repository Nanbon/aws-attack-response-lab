# Control mapping

This file links what I found and fixed in the lab to two rule lists that companies use: CIS AWS Foundations and NIST 800-53.

- CIS IDs come from Prowler 5.54.0 (`cis_7.0_aws`).
- NIST controls are from NIST SP 800-53 Rev. 5. I picked the closest one for each row.
- This is a small lab, not an audit. A row means my fix supports that control, not that the lab meets all of it.

## Mistakes the attacks used

| Finding | Risk in plain words | Fix | CIS | NIST | Evidence |
|---|---|---|---|---|---|
| `lab-dev-ci` could change its own policy | A leaked key can make itself full admin | `lab_mode = fixed` takes that permission away | Not in CIS 7.0 | AC-6 Least Privilege | `docs/prowler/before.md`, `docs/prowler/after.md` |
| The lab server allowed IMDSv1 | Anyone who can make the server send a web request can steal its keys | `lab_mode = fixed` requires IMDSv2 | 6.7 | CM-6 Configuration Settings | `docs/results.md`, `screenshots/phase9-fixed-mode-401.png` |
| `lab-dev-ci` had a long-lived access key | A leaked key works until someone turns it off | Not fixed, the attack needs it. The responder locks the key, and the user is deleted every session | Not in CIS 7.0 | IA-5 Authenticator Management | `docs/exception-register.md`, `docs/results.md` |

## Data and server settings

| Finding | Risk in plain words | Fix | CIS | NIST | Evidence |
|---|---|---|---|---|---|
| Nothing stopped a new bucket from being public | One wrong setting can show the files to the whole internet | Public access is blocked for the whole account | 3.1.4 | AC-3 Access Enforcement | `terraform/foundation/account.tf`, `docs/prowler/final.md` |
| The data bucket accepted requests without encryption | Someone on the network could read the files on the way | The bucket policy refuses anything that is not HTTPS | 3.1.1 | SC-8 Transmission Confidentiality and Integrity | `terraform/lab/s3.tf`, `docs/prowler/final.md` |
| New disks were not encrypted by default | A copied disk could be read by whoever has it | New disks are always encrypted | 6.1.1 | SC-28 Protection of Information at Rest | `terraform/foundation/account.tf`, `docs/prowler/final.md` |
| New servers could still start with IMDSv1 | Someone forgets the setting and Scenario B works again | IMDSv2 is the default for new servers | Not in CIS 7.0 | CM-6 Configuration Settings | `terraform/foundation/account.tf`, `docs/prowler/final.md` |
| The lab server could connect out on every port | Stolen data has more ways to leave | Only port 443 is open to the outside | Not in CIS 7.0 | SC-7 Boundary Protection | `terraform/lab/network.tf` |
| I need a way into the lab server | An open SSH port is a door anyone can try | No inbound port is open. I use Session Manager | 6.3, 6.4 | SC-7 Boundary Protection | `terraform/lab/network.tf`, `screenshots/phase4-session-manager-shell.png` |

## Logins

| Finding | Risk in plain words | Fix | CIS | NIST | Evidence |
|---|---|---|---|---|---|
| The root user can do everything | Whoever gets in as root owns the whole account | MFA is on, there are no root access keys, and I do not use it day to day | 2.4, 2.5 | IA-2(1) Multi-factor Authentication to Privileged Accounts | `screenshots/phase0-root-mfa.png` |
| My daily login has admin rights | A stolen password alone would be enough to get in | I sign in as nb-admin through IAM Identity Center with MFA | No exact match | IA-2(1) Multi-factor Authentication to Privileged Accounts | `screenshots/phase0-nb-admin-mfa.png` |
| There were no password rules for IAM users | A short or reused password is easy to guess | At least 14 characters, and the last 24 passwords cannot be used again | 2.8, 2.9 | IA-5(1) Password-based Authentication | `terraform/foundation/account.tf`, `docs/prowler/final.md` |

## Logging, alerts and response

| Finding | Risk in plain words | Fix | CIS | NIST | Evidence |
|---|---|---|---|---|---|
| I need to know who did what | Without logs nobody can rebuild an attack | lab-trail records API calls in every region, and who reads or writes files in the data bucket | 4.1, 4.8, 4.9 | AU-12 Audit Record Generation | `terraform/foundation/logging.tf`, `screenshots/phase3-cloudtrail-lab-trail.png` |
| Someone could change the logs | Changed logs can hide an attack | Log file validation shows if a log file was changed. The log bucket is private and keeps old versions | 4.2 | AU-9 Protection of Audit Information | `terraform/foundation/logging.tf` |
| The attacker could stop the trail (A7) | In run 1 nothing was recorded for 37 min 38 s | An email goes out on StopLogging. The responder can turn logging back on, but I only tested that part with fake events | 5.5, partly | SI-4(5) System-generated Alerts | `screenshots/phase5-a7-alert-email.png`, `lambda/responder/test_dry_run.py` |
| Permission changes could go unnoticed (A3, A6) | An attacker can make itself admin and nobody knows | An email goes out for risky IAM calls | 5.4, partly | SI-4(5) System-generated Alerts | `screenshots/phase5-a3-alert-email.png` |
| Stolen server keys can be used from outside AWS | It looks like normal use of a real role | GuardDuty raised a High finding after 8 min 46 s | Not in CIS 7.0 | SI-4 System Monitoring | `docs/results.md`, `screenshots/phase9-guardduty-exfil-finding.png` |
| An email does not stop anyone | All 7 steps worked in run 1 | The responder locked the key 2 to 3 s after A3 in runs 2 to 4 | Not in CIS 7.0 | IR-4(1) Automated Incident Handling Processes | `docs/results.md`, `screenshots/phase8-run2-key-locked.png` |
| Someone has to find out what happened | Without looking at the logs, you never know what was taken | I searched the logs with Athena and rebuilt the attack step by step | Not in CIS 7.0 | AU-6 Audit Record Review, Analysis, and Reporting | `investigation/queries.sql`, `docs/incident-report.md` |
| No written steps for a leaked key | People lose time and forget things under stress | A runbook with the exact commands, and an incident report | Not in CIS 7.0 | IR-4 Incident Handling | `docs/runbook-leaked-access-key.md`, `docs/incident-report.md` |
| New mistakes can get into the code | A secret or an unsafe setting goes live without anyone seeing it | Gitleaks and Checkov run on every push | Not in CIS 7.0 | SA-11 Developer Testing and Evaluation | `.github/workflows/checks.yml`, `screenshots/phase10-pipeline-green.png` |

"Partly" means Prowler still fails 5.4 and 5.5. It looks for CloudWatch alarms, and I use EventBridge rules instead.

What I left open, and why, is in `docs/exception-register.md`.
