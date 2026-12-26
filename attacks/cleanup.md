# Cleanup after Scenario A

Run this after every Scenario A run. It undoes what the attacker did, in incident order: contain, restore logging, eradicate, verify.

Every command uses `--profile lab-admin` (the defender). Replace ACCOUNT-ID, LAB-DEV-CI-KEY-ID and BACKDOOR-KEY-ID with the real values at run time. Never commit the real values. Run `date -u` before each part.

## 1. Contain: turn off both attacker keys

Find the key IDs:

```
aws iam list-access-keys --user-name lab-dev-ci --profile lab-admin
aws iam list-access-keys --user-name lab-backdoor-admin --profile lab-admin
```

Turn them off (Inactive). A turned-off key stops working right away but can still be looked at later.

```
aws iam update-access-key --user-name lab-dev-ci --access-key-id LAB-DEV-CI-KEY-ID --status Inactive --profile lab-admin
aws iam update-access-key --user-name lab-backdoor-admin --access-key-id BACKDOOR-KEY-ID --status Inactive --profile lab-admin
```

## 2. Restore logging

```
aws cloudtrail start-logging --name lab-trail --profile lab-admin
```

## 3. Eradicate: remove what the attacker made

Backdoor user. AWS will not delete a user that still has a key or a policy, so remove those first.

```
aws iam delete-access-key --user-name lab-backdoor-admin --access-key-id BACKDOOR-KEY-ID --profile lab-admin
aws iam detach-user-policy --user-name lab-backdoor-admin --policy-arn arn:aws:iam::aws:policy/AdministratorAccess --profile lab-admin
aws iam delete-user --user-name lab-backdoor-admin --profile lab-admin
```

If delete-user fails with DeleteConflict, the attacker added something else. Check list-user-policies, list-groups-for-user, get-login-profile and list-mfa-devices for that user.

Admin policy version. Set v1 back as the default, then delete v2. AWS will not delete the default version.

```
aws iam set-default-policy-version --policy-arn arn:aws:iam::ACCOUNT-ID:policy/lab-dev-ci-policy --version-id v1 --profile lab-admin
aws iam delete-policy-version --policy-arn arn:aws:iam::ACCOUNT-ID:policy/lab-dev-ci-policy --version-id v2 --profile lab-admin
```

Stolen data on the Mac. Run from the repo root.

```
rm -rf loot
```

## 4. Verify

```
aws cloudtrail get-trail-status --name lab-trail --query IsLogging --profile lab-admin
aws iam get-user --user-name lab-backdoor-admin --profile lab-admin
aws iam list-policy-versions --policy-arn arn:aws:iam::ACCOUNT-ID:policy/lab-dev-ci-policy --query "Versions[].[VersionId,IsDefaultVersion]" --output text --profile lab-admin
aws iam list-access-keys --user-name lab-dev-ci --query "AccessKeyMetadata[].Status" --output text --profile lab-admin
ls loot
```

Expected, in order: `true`; NoSuchEntity error; only `v1 True`; `Inactive`; "No such file or directory".

## 5. Then

Run `terraform destroy` in terraform/lab. It removes the rest of the lab.
It also deletes lab-dev-ci and its key.
