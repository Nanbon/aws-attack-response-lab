# AWS Attack and Response Lab

I built a small AWS lab with Terraform, left mistakes in it on purpose, and attacked it from my own Mac, first with a leaked access key and then with keys stolen from a server. I caught the attacks with CloudTrail and GuardDuty, wrote a Python Lambda (I call it the responder) that locks a leaked key in 2 to 3 seconds by itself, and then fixed the mistakes in code.

![Diagram of the lab](docs/diagram.png)

Red is the attack, gray is the evidence, green is the defense. Everything runs in my own lab account, with fake data.

## Results

Scenario A is the leaked key. I ran it once with the responder off and three times with it on. The ATT&CK numbers are MITRE's public codes for known attack methods.

| Step | What the attacker does | ATT&CK | Alert in run 1 | Responder off (run 1) | Responder on (runs 2 to 4) |
|---|---|---|---|---|---|
| A1 | Uses the leaked key | T1078.004 | None | Worked | Worked |
| A2 | Looks at its own permissions | T1069.003 | None | Worked | Worked |
| A3 | Makes itself admin | T1098.003 | Email, same minute | Worked | Worked, then the key was locked in 2 to 3 s |
| A4 | Lists buckets and files | T1619 | None | Worked | Blocked |
| A5 | Copies the customer file | T1530 | None | Worked | Blocked |
| A6 | Creates a backdoor admin | T1136.003, T1098.001 | Email, same minute | Worked | Blocked |
| A7 | Stops CloudTrail | T1685.002 | Email, same minute. GuardDuty after 26 min 42 s | Worked | Blocked |

Scenario B is the stolen server keys (T1552.005, T1078.004, T1530). I read the keys from the server through IMDSv1 and used them from my Mac to read the data bucket. GuardDuty raised a High finding after 8 min 46 s, and the responder cut the keys off about 16 s later. With the fix in place, the same request to a new server got HTTP 401 and no keys.

All runs and times are in [docs/results.md](docs/results.md).

## Build it and destroy it

This costs money while it runs, and the lab has security holes in it on purpose. Use an AWS account that has nothing else in it, set a budget alert first, and destroy the lab when you are done.

You need Terraform, the AWS CLI, and an admin login saved as the profile `lab-admin`. Everything runs in us-east-1.

1. Make the file `terraform/foundation/terraform.tfvars` with your own email. It is in `.gitignore`, so it never reaches GitHub:

```
alert_email       = "you@example.com"
responder_enabled = true
```

2. Build the foundation. AWS sends an email to confirm the alerts, and you have to accept it:

```
cd terraform/foundation
terraform init
terraform apply
```

3. Build the lab, with the mistakes in it:

```
cd ../lab
terraform init
terraform apply
```

4. Or build it with the mistakes fixed:

```
terraform apply -var lab_mode=fixed
```

5. Destroy the lab:

```
terraform destroy
```

The attack commands are in [attacks](attacks). I keep the foundation running between sessions because it holds the logs, and I have not destroyed it yet.

## Checks on every push

GitHub Actions runs three checks every time I push:

- Gitleaks looks for passwords and keys in the code.
- Terraform format check makes sure the code is written the standard way.
- Checkov looks for unsafe settings in the Terraform code.

Checkov found 39 problems before I fixed anything. I fixed 9 and wrote down why I left the other 30, including the mistakes the attacks need. The Homebrew version of Checkov showed only 19 of them, so I use the pip version.

## Before and after

I scanned the account with Prowler before the fixes, after fixing the planted mistakes, and once more after I fixed the account settings and more of the code. These are the failed checks:

| Scan | Before | Mistakes fixed | Final |
|---|---|---|---|
| IAM, S3, EC2 and CloudTrail | 67 | 64 | 48 |
| CIS AWS Foundations 7.0 | 43 | 42 | 37 |

What is still open, and why, is in the [exception register](docs/exception-register.md).

## Read more

- [Incident report](docs/incident-report.md): the first attack from start to end, and what I learned
- [Runbook](docs/runbook-leaked-access-key.md): what to do when a key leaks, with the commands
- [Control mapping](docs/control-mapping.md): what I fixed, linked to CIS and NIST 800-53
- [Athena queries](investigation/queries.sql): how I rebuilt the attack from the logs
- [Responder code](lambda/responder/handler.py): the Lambda that locks the attacker out

## Notebook

I kept a handwritten notebook while I built this. These three pages tell most of the story:

- [The first attack](notebook/2026-12-15-attack-run-1-page-1.jpg): every step with its time, responder off
- [The same attack with the responder on](notebook/2026-12-19-responder-on.jpg): what got blocked and what I learned
- [Stealing the server's keys](notebook/2026-12-21-stolen-server-keys.jpg): how I did it, and why I had to test the fix again

The rest of the pages are in [notebook](notebook).

## Limits

- This is a small lab: one account, one region and fake data. I also knew the attack was coming, because I ran it.
- The responder is fast but not instant. The attacker was still admin for 2 to 3 seconds in runs 2 to 4.
- The responder can turn CloudTrail back on, but I only tested that part with a dry run. In runs 2 to 4 the key was locked before the attacker got that far.
- I did not run the leaked key attack again after fixing its permission. Prowler shows the hole is closed, but I have not attacked it to prove it.

## What I would add next

- An alert when someone reads files from the data bucket, because the theft in run 1 raised no alarm.
- Fewer alert emails. The responder's own actions set off the alarm too, and that is noise.

## How I built this

I used AI to draft the Terraform, the Python and the write-ups. I ran the attacks and the tests myself, and checked the results before anything went in.

It was not always right. The first version of the responder worked, but in my test it took 9 seconds to lock the key. It was loading the AWS library only after the alarm came in. After that was changed, it took 2 to 3 seconds in the next three attack runs.
