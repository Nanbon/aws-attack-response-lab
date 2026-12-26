# Runbook: leaked access key

Use this when an alert email says a lab- user did something it should not do.

Lock first, investigate after. A key set to Inactive can be turned back on, but copied data does not come back.

Every command uses `--profile lab-admin` (the defender). Replace USER-NAME, KEY-ID and ACCOUNT-ID with the real values at run time. Never commit the real values. Run `date -u` before each step and write the time down.

## 1. Read the alert

Look at two things in the email: Action (what was done) and Who (who did it).

- Who has AWSReservedSSO in it: that is the admin login. If it was me, for example a Terraform run, stop here. If it was not me, the admin login itself is stolen, and this runbook is not enough.
- Who is a lab- user: treat it as real. Do not wait for a second alert. Go to step 2.

## 2. Check if the responder already locked the key

Look for the "Lab responder acted" email. Then check in AWS:

```
aws iam list-access-keys --user-name USER-NAME --profile lab-admin
aws iam list-attached-user-policies --user-name USER-NAME --profile lab-admin
```

It is locked when every key says `Inactive` and `AWSDenyAll` is in the policy list. If both are true, go to step 4. If not, do step 3 now.

## 3. Lock the key by hand

Only if the responder did not do it.

Turn off every key the user has. Run this once for each key ID from step 2:

```
aws iam update-access-key --user-name USER-NAME --access-key-id KEY-ID --status Inactive --profile lab-admin
```

Then deny everything for that user. A temporary pass made with the key keeps working after the key is off, and this stops it too:

```
aws iam attach-user-policy --user-name USER-NAME --policy-arn arn:aws:iam::aws:policy/AWSDenyAll --profile lab-admin
```

Run the two commands from step 2 again. Go on only when every key says `Inactive` and `AWSDenyAll` is in the list.

Do not delete the user or the key yet. They are evidence.

## 4. Check that CloudTrail is still recording

```
aws cloudtrail get-trail-status --name lab-trail --profile lab-admin
```

If `IsLogging` is `true`, go to step 5. If it is `false`, turn it back on:

```
aws cloudtrail start-logging --name lab-trail --profile lab-admin
```

Run the first command again and check that `IsLogging` is now `true`. Write down `StopLoggingTime` and `StartLoggingTime`. Between those two times the logs have a gap, and nobody can say for sure which files were read.

## 5. Find out what the key did

Start with Event history. It is fast and it works even if the trail was stopped:

```
TZ=UTC aws cloudtrail lookup-events --lookup-attributes AttributeKey=Username,AttributeValue=USER-NAME --max-items 50 --query "Events[].[EventTime,EventName]" --output text --region us-east-1 --profile lab-admin
```

Look for these names:

- CreatePolicyVersion, AttachUserPolicy or PutUserPolicy: it gave more power to itself or to someone else.
- CreateUser or CreateAccessKey: it made a new way in. Go back to step 3 and lock that user too.
- StopLogging: it tried to hide.

Event history does not show who read the files. For that, use the Athena queries in investigation/queries.sql. Change the date and the user name first.

- Q1: everything the key did
- Q3: which files were read
- Q5: new users and keys

Write down what was touched, and also what cannot be proven.

## 6. Remove what the attacker left

Only start when step 5 is written down. After this, some of the evidence is gone from the account.

NEW-USER is the user the attacker made, and NEW-KEY-ID is its key. AWS will not delete a user that still has a key or a policy, so remove those first:

```
aws iam delete-access-key --user-name NEW-USER --access-key-id NEW-KEY-ID --profile lab-admin
aws iam detach-user-policy --user-name NEW-USER --policy-arn arn:aws:iam::aws:policy/AdministratorAccess --profile lab-admin
aws iam detach-user-policy --user-name NEW-USER --policy-arn arn:aws:iam::aws:policy/AWSDenyAll --profile lab-admin
aws iam delete-user --user-name NEW-USER --profile lab-admin
```

If delete-user fails with DeleteConflict, the attacker added something else. Check list-user-policies, list-groups-for-user, get-login-profile and list-mfa-devices for that user.

If the attacker changed a policy, list its versions:

```
aws iam list-policy-versions --policy-arn arn:aws:iam::ACCOUNT-ID:policy/POLICY-NAME --profile lab-admin
```

Set the last good version back as the default, then delete the bad one. AWS will not delete the default version.

```
aws iam set-default-policy-version --policy-arn arn:aws:iam::ACCOUNT-ID:policy/POLICY-NAME --version-id GOOD-VERSION --profile lab-admin
aws iam delete-policy-version --policy-arn arn:aws:iam::ACCOUNT-ID:policy/POLICY-NAME --version-id BAD-VERSION --profile lab-admin
```

Last, delete the leaked key for good:

```
aws iam delete-access-key --user-name USER-NAME --access-key-id KEY-ID --profile lab-admin
```

## 7. Check, fix the cause, write it down

Check that everything is clean:

```
aws cloudtrail get-trail-status --name lab-trail --query IsLogging --profile lab-admin
aws iam get-user --user-name NEW-USER --profile lab-admin
aws iam list-policy-versions --policy-arn arn:aws:iam::ACCOUNT-ID:policy/POLICY-NAME --query "Versions[].[VersionId,IsDefaultVersion]" --output text --profile lab-admin
aws iam list-access-keys --user-name USER-NAME --profile lab-admin
```

Expected, in order: `true`; NoSuchEntity error; only good versions, with the right one marked `True`; the leaked key is not in the list.

Then fix what let the attacker in. In this lab it was one permission, iam:CreatePolicyVersion on its own policy. The fix is in Terraform. Run it from terraform/lab:

```
terraform apply -var lab_mode=fixed
```

Terraform will also make a new key for lab-dev-ci, because the old one was deleted. AWSDenyAll blocks that key too. Keep AWSDenyAll on the user until the cause is fixed and at least 36 hours have passed. That is the longest a temporary pass can last. If the user still needs access after that, a role with short-lived credentials is safer than a new key.

Last, write the incident report while it is fresh: what happened, when, what was touched, what stopped it, and what to change. Use docs/incident-report.md as the example.
