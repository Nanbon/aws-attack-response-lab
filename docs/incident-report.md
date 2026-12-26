# Incident report: leaked access key (Scenario A, run 1)

Status: finished. Timeline written in Phase 6, the rest in Phase 11.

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
| 20:37:46 | lab-dev-ci | StopLogging on lab-trail | A7 defense impairment | Q4 |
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

The sections below follow DAIR (Dynamic Approach to Incident Response), the model I learned in my SANS SEC504 class.

## Prepare

What I had in place before the attack:

- CloudTrail (lab-trail) was recording API calls in every region, and also who read the files in the lab data bucket.
- GuardDuty was on.
- Two alert rules sent me an email. One was for risky API calls, like creating a user or stopping CloudTrail. The other was for GuardDuty findings with severity 4 or higher.
- My admin login (nb-admin) was separate from lab-dev-ci and used MFA.

What was missing:

- lab-dev-ci was allowed to change its own policy. I left that mistake in on purpose.
- Nothing could stop an attack by itself. I had not built the responder yet.
- Athena was not set up yet, so I could not search the logs with queries until the next day.

## Detect

The email alerts caught 3 of the 7 steps:

| Step | Alert email | Event (UTC) | Email arrived (UTC) |
|---|---|---|---|
| A3 privilege escalation | CreatePolicyVersion | 19:55:45 | 19:55 |
| A6 backdoor | CreateUser | 20:23:33 | 20:23 |
| A6 backdoor | AttachUserPolicy | 20:24:05 | 20:24 |
| A6 backdoor | CreateAccessKey | 20:24:30 | 20:24 |
| A7 defense impairment | StopLogging | 20:37:46 | 20:37 |

Gmail only shows the minute, so I can say each email came in the same minute as the event, but not how many seconds it took.

GuardDuty caught only A7. It created one finding, Stealth:IAMUser/CloudTrailLoggingDisabled, 26 min 42 s after I stopped CloudTrail. The severity was Low, so it did not send me an email. I found it by looking in the console.

What was missed:

- A1, A2, A4 and A5 raised no alert, because my rule watches for changes, not reads.
- A5 was the data theft. In a real company, the most damaging step would have gone by without an alert.
- GuardDuty had no finding for A3, A5 or A6 when I last checked, about 23:10 UTC that day.

## Verify and triage

I was the attacker and the defender in this lab, so I already knew the alarm was real. When the A3 email came, I opened it, read it quickly to see who made the call, took a screenshot, and went on with the attack.

Even that quick look showed something was wrong:

- The three emails from building the lab said the caller was nb-admin. That was me.
- The A3 email said the caller was lab-dev-ci and the action was CreatePolicyVersion. A robot user like that has no reason to change permissions.

In a real company this would be urgent. That one call gave the leaked key full admin, so I would lock the key right away and not wait for a second alert.

## Scope

I worked this out the next day with the Athena queries, after the attack was already stopped. The logs show 14 calls by lab-dev-ci, all in us-east-1.

What the attacker touched:

- Data: one file, exports/fake_customers.csv, with 200 records (17,920 bytes). All of them are fake.
- Access: lab-dev-ci-policy got a new version that allows everything on everything.
- Accounts: one new user, lab-backdoor-admin, with admin rights and its own access key.
- Logging: lab-trail was stopped.

What the attacker saw but did not open:

- The name of the log bucket. ListBuckets shows every bucket in the account, not only the data bucket.

What I cannot prove:

- While the trail was stopped, nobody was recording who read the files. Event history does not keep file reads. In my lab I know nothing else was taken, because I was the attacker. In a real company I would have to say I don't know.

If the data was real, this would be a leak of 200 customer records.

## Contain

The responder was off, so I stopped the attack by hand. As nb-admin I set both keys to Inactive, the lab-dev-ci key and the backdoor key, at 21:04:39 and 21:04:50 UTC. Then I tried the leaked key again and AWS refused it with InvalidClientTokenId.

I set the keys to Inactive and did not delete them, because that stops the attacker at once, can be undone, and keeps the evidence.

That was 68 min 54 s after the attacker became admin (A3). I was going slowly, one step at a time, so this is not a real response time. But by then all 7 steps had already worked.

Later I ran the same attack three more times with the responder on:

| Run | Responder | From A3 to key locked | Steps that worked |
|---|---|---|---|
| 1 | off | 68 min 54 s, by hand | 7 of 7 |
| 2 | on | 3 s | 3 of 7 |
| 3 | on | 3 s | 3 of 7 |
| 4 | on | 2 s | 3 of 7 |

In runs 2 to 4 the attacker still became admin, but the key was locked before any file was copied. No backdoor user was made and logging never stopped. The details are in docs/results.md.

## Eradicate

With both keys locked, I removed what the attacker left behind, as nb-admin, from 21:22:09 to 21:23:02 UTC:

1. Deleted the access key of lab-backdoor-admin.
2. Detached AdministratorAccess from lab-backdoor-admin.
3. Deleted the user lab-backdoor-admin.
4. Set lab-dev-ci-policy back to version 1, the original.
5. Deleted version 2, the one that gave full admin.

I also deleted the copied file from my Mac.

Then I checked. AWS answered NoSuchEntity for lab-backdoor-admin, version 1 was the only version left in the policy, and the lab-dev-ci key was still Inactive. The leaked key itself was deleted later that day, when I destroyed the lab.

One thing was not fixed yet: version 1 still allowed lab-dev-ci to change its own policy. That is the root cause, and I left it there on purpose for the next runs.

## Recover

I turned CloudTrail back on at 21:14:53 UTC, before removing the backdoor, so the cleanup itself would be recorded. The first event after the gap shows up at 21:16:51. After the cleanup I checked that lab-trail was still logging.

Then I destroyed the lab, all 21 resources, and checked that lab-dev-ci was gone too.

The root cause was fixed on 2026-12-22 (UTC). I switched the lab to fixed mode in Terraform (lab_mode = fixed), which takes away the permission that let lab-dev-ci change its own policy. The Prowler check for this mistake (iam_policy_allows_privilege_escalation) failed before the change and passed after it.

I did not run the attack again in fixed mode. I only checked the policy and the Prowler result.

## Debrief

What I learned:

1. An email does not stop anything. It only alerts, and that leaves the attacker a lot of room to do more damage until someone takes action. Each of the 5 emails came in the same minute as the event, and all 7 steps still worked. Automating the defense is where I would spend time and money first.
2. Watching only for changes is not enough. Just reading can hurt a company more than anything else. The data theft here was one read, and it raised no alert.
3. Depending on one system is not enough. GuardDuty caught 1 of the 7 steps and my email rule caught 3. A company needs more than one layer, and someone has to keep them up to date.
4. I can lose sight of what is going on. When the trail stopped, I had to go to Event history to find what was missing, and even that does not show who read the files. I would use every source I can get, also from outside AWS.
5. Least privilege is worth it. One extra permission let a robot user become full admin. Without it, the leaked key could not have done that.

What I would do differently:

- Build the environment secure first, before anything else runs in it.
- Have the automatic response ready from the start, not after the first attack.
- Add an alert for reading sensitive files, not only for changes.

## ATT&CK mapping

IDs checked against MITRE ATT&CK version 20.2 on 2026-12-24 (UTC).

| Step | What I did as the attacker | Technique | Tactic |
|---|---|---|---|
| A1 | Used the leaked key | T1078.004 Valid Accounts: Cloud Accounts | Initial Access |
| A2 | Looked at its own permissions | T1069.003 Permission Groups Discovery: Cloud Groups | Discovery |
| A3 | Rewrote its own policy to full admin | T1098.003 Account Manipulation: Additional Cloud Roles | Privilege Escalation |
| A4 | Listed buckets and files | T1619 Cloud Storage Object Discovery | Discovery |
| A5 | Copied the fake customer file | T1530 Data from Cloud Storage | Collection |
| A6 | Created a backdoor user | T1136.003 Create Account: Cloud Account | Persistence |
| A6 | Created a key for the backdoor user | T1098.001 Account Manipulation: Additional Cloud Credentials | Persistence |
| A7 | Stopped CloudTrail logging | T1685.002 Disable or Modify Tools: Disable or Modify Cloud Log | Defense Impairment |
