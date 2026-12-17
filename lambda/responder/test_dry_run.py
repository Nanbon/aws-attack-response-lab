"""Dry-run test for the responder. No AWS calls, nothing changes.

Feeds fake EventBridge events to handler.py with DRY_RUN=true and checks
that each decision (act or skip) is the one I expect.

Run from the repo folder:  python3 lambda/responder/test_dry_run.py
"""

import os
import sys

os.environ["DRY_RUN"] = "true"
sys.dont_write_bytecode = True  # no __pycache__ folder in the repo

import handler  # noqa: E402

SSO_ARN = "arn:aws:sts::ACCOUNT-ID:assumed-role/AWSReservedSSO_AdministratorAccess_example/nb-admin"


def iam_user(name):
    return {"type": "IAMUser", "userName": name, "arn": "arn:aws:iam::ACCOUNT-ID:user/" + name}


def api_call(source, event_name, identity, params=None, error=None):
    detail = {"eventName": event_name, "userIdentity": identity, "requestParameters": params or {}}
    if error:
        detail["errorCode"] = error
    return {"source": source, "detail-type": "AWS API Call via CloudTrail", "detail": detail}


def finding(finding_type, role):
    return {
        "source": "aws.guardduty",
        "detail-type": "GuardDuty Finding",
        "detail": {
            "type": finding_type,
            "resource": {
                "accessKeyDetails": {"userName": role},
                "instanceDetails": {"instanceId": "i-0example"},
            },
        },
    }


EXFIL = "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS"

# (test name, event, expected list of (action, target, result))
CASES = [
    (
        "A3 policy rewrite by lab-dev-ci",
        api_call("aws.iam", "CreatePolicyVersion", iam_user("lab-dev-ci")),
        [("contain_user", "lab-dev-ci", "dry run")],
    ),
    (
        "A6 backdoor user made by lab-dev-ci",
        api_call("aws.iam", "CreateUser", iam_user("lab-dev-ci"), {"userName": "lab-backdoor-admin"}),
        [("contain_user", "lab-dev-ci", "dry run"), ("contain_user", "lab-backdoor-admin", "dry run")],
    ),
    (
        "A7 StopLogging on lab-trail",
        api_call(
            "aws.cloudtrail",
            "StopLogging",
            iam_user("lab-dev-ci"),
            {"name": "arn:aws:cloudtrail:us-east-1:ACCOUNT-ID:trail/lab-trail"},
        ),
        [("start_logging", "lab-trail", "dry run")],
    ),
    (
        "Terraform run by my SSO admin login",
        api_call("aws.iam", "CreateUser", {"type": "AssumedRole", "arn": SSO_ARN}, {"userName": "lab-dev-ci"}),
        [("check_caller", SSO_ARN, "skipped")],
    ),
    (
        "Responder's own AttachUserPolicy call",
        api_call(
            "aws.iam",
            "AttachUserPolicy",
            {"type": "AssumedRole", "arn": "arn:aws:sts::ACCOUNT-ID:assumed-role/lab-responder-role/lab-responder"},
        ),
        [("check_caller", "arn:aws:sts::ACCOUNT-ID:assumed-role/lab-responder-role/lab-responder", "skipped")],
    ),
    (
        "User without lab- prefix",
        api_call("aws.iam", "CreateUser", iam_user("someone-else"), {"userName": "someone-new"}),
        [("contain_user", "someone-else", "skipped"), ("contain_user", "someone-new", "skipped")],
    ),
    (
        "Failed call (AccessDenied) by lab-test-user",
        api_call("aws.iam", "CreateUser", iam_user("lab-test-user"), {"userName": "lab-test-new"}, "AccessDenied"),
        [("contain_user", "lab-test-user", "dry run"), ("contain_new_user", "lab-test-new", "skipped")],
    ),
    (
        "StopLogging on a trail that is not mine",
        api_call("aws.cloudtrail", "StopLogging", iam_user("lab-dev-ci"), {"name": "other-trail"}),
        [("start_logging", "other-trail", "skipped")],
    ),
    (
        "GuardDuty stolen EC2 keys on lab-app-role",
        finding(EXFIL, "lab-app-role"),
        [("revoke_sessions", "lab-app-role", "dry run"), ("require_imdsv2", "i-0example", "dry run")],
    ),
    (
        "GuardDuty sample finding (fake role name)",
        finding(EXFIL, "GeneratedFindingUserName"),
        [("revoke_sessions", "GeneratedFindingUserName", "skipped")],
    ),
    (
        "GuardDuty finding type not handled",
        finding("Stealth:IAMUser/CloudTrailLoggingDisabled", "lab-dev-ci"),
        [("check_finding", "Stealth:IAMUser/CloudTrailLoggingDisabled", "skipped")],
    ),
]


def main():
    passed = 0
    for name, event, expected in CASES:
        print("\n--- " + name)
        result = handler.handler(event, None)
        got = [(a["action"], a["target"], a["result"]) for a in result["actions"]]
        if got == expected:
            passed += 1
            print("PASS")
        else:
            print("FAIL")
            print("  expected:", expected)
            print("  got:     ", got)
    print(f"\n{passed} of {len(CASES)} tests passed")
    sys.exit(0 if passed == len(CASES) else 1)


if __name__ == "__main__":
    main()
    