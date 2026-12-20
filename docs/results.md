# Results: Scenario A, responder off and on

All times are UTC. Every number here comes from my own runs in my own lab account in December 2026. CloudTrail records whole seconds, so M2 is only exact to the second.

## What I measured

- M1, time to alert: the attack call's time to the SNS email. Gmail only shows the minute, so I can only say "same minute".
- M2, time to contain: the A3 call's eventTime to the responder's UpdateAccessKey eventTime. Both come from CloudTrail Event history.
- M3, attack steps blocked, out of 7.
- M4, AccessDenied errors the attacker got after containment.

## One row per run

| Run | Date | Responder | Steps that worked | M1 (A3 alert) | M2 (A3 to key disabled) | M3 (steps blocked) | M4 (AccessDenied after containment) |
|-----|------|-----------|-------------------|---------------|-------------------------|--------------------|-------------------------------------|
| 1 | 2026-12-15 | off | 7 of 7 | same minute | none (no responder, I contained it by hand later) | 0 of 7 | not applicable |
| 2 | 2026-12-19 | on | A1 to A3 | same minute | 3 s (21:22:54 to 21:22:57) | 4 of 7 (A4 to A7) | 0 |
| 3 | 2026-12-20 | on | A1 to A3 | same minute | 3 s (01:00:47 to 01:00:50) | 4 of 7 (A4 to A7) | 0 |
| 4 | 2026-12-20 | on | A1 to A3 | same minute | 2 s (01:20:38 to 01:20:40) | 4 of 7 (A4 to A7) | 0 |

With the responder on, the key was disabled 2 to 3 seconds after the privilege escalation call, in all 3 runs.

## What the blocked calls said

None of them said AccessDenied. The key was already Inactive, so AWS rejected the key itself before it looked at any permissions. AWSDenyAll was attached too, as a second lock. The same 7 blocked calls happened in every run:

| Step | Service | Error | Calls |
|------|---------|-------|-------|
| A4 | S3 | InvalidAccessKeyId | 2 |
| A5 | S3 | InvalidAccessKeyId | 1 |
| A6 | IAM | InvalidClientTokenId | 3 |
| A7 | CloudTrail | UnrecognizedClientException | 1 |

## What run 1 lost that runs 2 to 4 did not

- Data: in run 1 the attacker copied fake_customers.csv (200 fake records). In runs 2 to 4, zero files came down.
- Backdoor: in run 1 the attacker made lab-backdoor-admin with AdministratorAccess and a key. In runs 2 to 4 that user was never created.
- Logging: in run 1 the trail was off for 37 min 7 s. In runs 2 to 4 it stayed on the whole time.

## Things I noticed

- A3 itself still goes through. The new admin policy version (v2) is created every time, because the responder acts after the call. The disabled key and AWSDenyAll make it useless, and terraform destroy removes it.
- In my Phase 7 test, call to contain took 9 s. After that test I moved the boto3 import and client setup to Lambda start-up. Runs 2 to 4 took 2 to 3 s. I think the fix explains most of that drop, but I did not test it on its own.
- The responder's own AttachUserPolicy also matches my risky-call rule, so every run sends one extra RISKY API CALL email (Who = lab-responder). It is noise. I will decide later whether to filter it.
- The blocked calls (A4 to A7) sent no emails.
- When I built the lab as my admin login, the responder skipped those calls every time and sent no "Lab responder acted" email.
- terraform destroy worked every time, even with AWSDenyAll still attached to lab-dev-ci (Terraform does not manage that attachment). 21 destroyed each time.
- Not checked: GuardDuty findings for runs 2 to 4.

## Screenshots

- phase8-run2-responder-email.png
- phase8-run2-key-locked.png
- phase8-run2-m2-cloudtrail.png
