# Incident report: leaked access key (Scenario A, run 1)

Status: draft. Timeline done in Phase 6. The rest gets written in Phase 11.

## What happened

On 2026-12-15 I attacked my own lab with a leaked access key for the IAM user lab-dev-ci. The responder was off. In about 51 minutes the key was used to make itself admin, copy the fake customer file, create a backdoor admin user with its own key, and stop CloudTrail logging. All 7 attack steps worked.

## Timeline (UTC, from CloudTrail logs)

Rebuilt with the Athena queries in investigation/queries.sql. All attacker calls came from one source IP and none returned an error.

| Time (UTC) | Who | Event | Step | Query |
|---|---|---|---|---|
| 19:46:56 | lab-dev-ci | GetCallerIdentity | A1 use the key | Q1 |
| 19:49:21 to 19:50:14 | lab-dev-ci | ListAttachedUserPolicies, GetPolicy, GetPolicyVersion | A2 discovery | Q1 |
| 19:55:45 | lab-dev-ci | CreatePolicyVersion on lab-dev-ci-policy (admin) | A3 privilege escalation | Q1, Q2 |
| 19:56:41 | lab-dev-ci | GetPolicy | checks admin worked | Q1 |
| 20:12:19 | lab-dev-ci | ListBuckets | A4 find buckets | Q1 |
| 20:12:53 | lab-dev-ci | ListObjects | A4 list files | Q1 |
| 20:16:53 | lab-dev-ci | GetObject exports/fake_customers.csv | A5 data theft | Q1, Q3 |
| 20:23:33 | lab-dev-ci | CreateUser lab-backdoor-admin | A6 backdoor | Q2, Q5 |
| 20:24:05 | lab-dev-ci | AttachUserPolicy AdministratorAccess to lab-backdoor-admin | A6 backdoor | Q2 |
| 20:24:30 | lab-dev-ci | CreateAccessKey for lab-backdoor-admin | A6 backdoor | Q2, Q5 |
| 20:37:46 | lab-dev-ci | StopLogging on lab-trail | A7 defense evasion | Q4 |
| 20:39:13 | (various) | last event recorded before the gap | | Q6 |
| 21:04:39, 21:04:50 | nb-admin | UpdateAccessKey (keys set Inactive) | contain | Event history |
| 21:14:53 | nb-admin | StartLogging | restore logging | Event history |
| 21:16:51 | (various) | first event recorded after the gap | | Q6 |
| 21:22:09 to 21:23:02 | nb-admin | DeleteAccessKey, DetachUserPolicy, DeleteUser, SetDefaultPolicyVersion, DeletePolicyVersion | eradicate | Q6 |

## What the logs showed

- The data bucket was read once by the attacker (Q3). The other reads that day were my own Terraform runs.
- The backdoor user was created but never used to make IAM changes (Q2).
- Only one new user and one new key were made during the attack, both the backdoor (Q5).

## Gaps

- The trail recorded nothing from 20:39:13 to 21:16:51 (37 min 38 s) because of StopLogging.
- My own containment (21:04) and StartLogging (21:14:53) are not in the trail's logs. I found them in CloudTrail Event history instead, which kept recording when the trail was stopped.
- My attack notes are 9 to 33 seconds earlier than the logs for A1, A2, A4 and A5. Most likely I wrote the clock time just before running each command. A3, A6 and A7 match the logs to the second.
- Reads (A1, A2, A4, A5) raised no alert. They only show up in the trail's logs.