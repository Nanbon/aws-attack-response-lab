"""Responder Lambda for the AWS attack and response lab.

EventBridge sends this function two kinds of events:
  1. Risky API calls recorded by CloudTrail (rule lab-risky-api-calls).
  2. GuardDuty findings (rule lab-guardduty-findings).

What it does:
  - A risky IAM call made by an IAM user whose name starts with lab-:
      set every access key of that user to Inactive and attach AWSDenyAll.
      If the call made a new user or key (CreateUser, CreateAccessKey),
      do the same to that other user.
  - StopLogging or UpdateTrail on my trail: call StartLogging.
  - GuardDuty InstanceCredentialExfiltration on lab-app-role: deny all
    sessions issued before now, and make the instance require IMDSv2.

Safety rules:
  - Only touch names that start with lab-.
  - Never touch anything with AWSReservedSSO in its name (my admin login).
  - Log every decision, including every skip, with the UTC time.
"""

import json
import os
from datetime import datetime, timezone

try:
    import boto3
except ImportError:
    boto3 = None  # my Mac has no boto3; the dry-run test does not need it

PREFIX = "lab-"
PROTECTED = "AWSReservedSSO"
DENY_ALL_ARN = "arn:aws:iam::aws:policy/AWSDenyAll"
REVOKE_POLICY_NAME = "lab-revoke-old-sessions"

TRAIL_NAME = os.environ.get("TRAIL_NAME", "lab-trail")
APP_ROLE_NAME = os.environ.get("APP_ROLE_NAME", "lab-app-role")
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "")
# DRY_RUN=true: decide and log, but change nothing in AWS.
DRY_RUN = os.environ.get("DRY_RUN", "false").lower() == "true"

USER_EVENTS = {
    "CreatePolicyVersion",
    "SetDefaultPolicyVersion",
    "CreateUser",
    "CreateAccessKey",
    "AttachUserPolicy",
    "PutUserPolicy",
}
NEW_USER_EVENTS = {"CreateUser", "CreateAccessKey"}
TRAIL_EVENTS = {"StopLogging", "UpdateTrail"}
EXFIL_FINDING = "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration"

_clients = {}


def client(name):
    """Create each AWS client once and reuse it."""
    if name not in _clients:
        _clients[name] = boto3.client(name)
    return _clients[name]


# Load the AWS clients now, while Lambda starts up, not during an attack.
if boto3 is not None and not DRY_RUN:
    client("iam")
    client("sns")


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def log(actions, action, target, result, detail=""):
    """Print one line per decision (goes to CloudWatch Logs) and keep it for the email."""
    record = {
        "time_utc": utc_now(),
        "action": action,
        "target": target,
        "result": result,
        "detail": detail,
        "dry_run": DRY_RUN,
    }
    print(json.dumps(record))
    actions.append(record)


def error_code(err):
    return getattr(err, "response", {}).get("Error", {}).get("Code", type(err).__name__)


def safe_target(name):
    """Return (True, "") if the responder may touch this name, else (False, reason)."""
    if not name:
        return False, "no name in the event"
    if PROTECTED in name:
        return False, "name contains AWSReservedSSO (my admin login)"
    if not name.startswith(PREFIX):
        return False, "name does not start with lab-"
    return True, ""


def contain_user(actions, user_name):
    ok, reason = safe_target(user_name)
    if not ok:
        log(actions, "contain_user", user_name, "skipped", reason)
        return
    if DRY_RUN:
        log(actions, "contain_user", user_name, "dry run", "would disable keys and attach AWSDenyAll")
        return

    iam = client("iam")
    try:
        keys = iam.list_access_keys(UserName=user_name)["AccessKeyMetadata"]
    except Exception as err:
        log(actions, "list_keys", user_name, "failed", error_code(err))
        keys = []

    for key in keys:
        key_end = "key ending " + key["AccessKeyId"][-4:]
        if key["Status"] != "Active":
            log(actions, "disable_key", user_name, "skipped", key_end + " already Inactive")
            continue
        try:
            iam.update_access_key(UserName=user_name, AccessKeyId=key["AccessKeyId"], Status="Inactive")
            log(actions, "disable_key", user_name, "done", key_end)
        except Exception as err:
            log(actions, "disable_key", user_name, "failed", key_end + ": " + error_code(err))

    try:
        iam.attach_user_policy(UserName=user_name, PolicyArn=DENY_ALL_ARN)
        log(actions, "attach_AWSDenyAll", user_name, "done")
    except Exception as err:
        log(actions, "attach_AWSDenyAll", user_name, "failed", error_code(err))


def handle_trail_event(actions, detail):
    name = (detail.get("requestParameters") or {}).get("name", "")
    trail = name.split("/")[-1]  # the event can hold the name or the full ARN
    if trail != TRAIL_NAME:
        log(actions, "start_logging", trail, "skipped", "not my trail")
        return
    ok, reason = safe_target(trail)
    if not ok:
        log(actions, "start_logging", trail, "skipped", reason)
        return
    if DRY_RUN:
        log(actions, "start_logging", trail, "dry run", "would call StartLogging")
        return
    try:
        client("cloudtrail").start_logging(Name=TRAIL_NAME)
        log(actions, "start_logging", trail, "done")
    except Exception as err:
        log(actions, "start_logging", trail, "failed", error_code(err))


def handle_api_call(actions, detail):
    event_name = detail.get("eventName", "")
    identity = detail.get("userIdentity") or {}
    caller_arn = identity.get("arn", "")

    if event_name in TRAIL_EVENTS:
        handle_trail_event(actions, detail)
        return
    if event_name not in USER_EVENTS:
        log(actions, "check_event", event_name, "skipped", "not an event this responder handles")
        return
    if PROTECTED in caller_arn:
        log(actions, "check_caller", caller_arn, "skipped", "call made by my AWSReservedSSO admin login")
        return
    if identity.get("type") != "IAMUser":
        # This also stops the responder from reacting to its own AttachUserPolicy calls.
        log(actions, "check_caller", caller_arn, "skipped", "caller is not an IAM user")
        return

    caller = identity.get("userName", "")
    contain_user(actions, caller)

    if event_name in NEW_USER_EVENTS:
        other_user = (detail.get("requestParameters") or {}).get("userName", "")
        if detail.get("errorCode"):
            log(actions, "contain_new_user", other_user, "skipped", "call failed, nothing was created")
        elif other_user and other_user != caller:
            contain_user(actions, other_user)


def handle_guardduty(actions, detail):
    finding_type = detail.get("type", "")
    if not finding_type.startswith(EXFIL_FINDING):
        log(actions, "check_finding", finding_type, "skipped", "finding type not handled")
        return

    resource = detail.get("resource") or {}
    role = (resource.get("accessKeyDetails") or {}).get("userName", "")
    instance_id = (resource.get("instanceDetails") or {}).get("instanceId", "")

    ok, reason = safe_target(role)
    if not ok or role != APP_ROLE_NAME:
        log(actions, "revoke_sessions", role, "skipped", reason or "not lab-app-role")
        return

    if DRY_RUN:
        log(actions, "revoke_sessions", role, "dry run", "would deny sessions issued before now")
        log(actions, "require_imdsv2", instance_id, "dry run", "would set HttpTokens=required")
        return

    cutoff = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    deny_old_sessions = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Deny",
                "Action": "*",
                "Resource": "*",
                "Condition": {"DateLessThan": {"aws:TokenIssueTime": cutoff}},
            }
        ],
    }
    try:
        client("iam").put_role_policy(
            RoleName=role,
            PolicyName=REVOKE_POLICY_NAME,
            PolicyDocument=json.dumps(deny_old_sessions),
        )
        log(actions, "revoke_sessions", role, "done", "denied sessions issued before " + cutoff)
    except Exception as err:
        log(actions, "revoke_sessions", role, "failed", error_code(err))

    if not instance_id:
        log(actions, "require_imdsv2", "", "skipped", "no instance ID in the finding")
        return
    try:
        client("ec2").modify_instance_metadata_options(
            InstanceId=instance_id, HttpTokens="required", HttpEndpoint="enabled"
        )
        log(actions, "require_imdsv2", instance_id, "done")
    except Exception as err:
        log(actions, "require_imdsv2", instance_id, "failed", error_code(err))


def send_summary(actions, trigger):
    """Email a summary, but only when the responder did (or tried to do) something."""
    worked = [a for a in actions if a["result"] in ("done", "failed")]
    if not worked or DRY_RUN or not SNS_TOPIC_ARN:
        return
    lines = ["LAB RESPONDER ACTED", "Trigger: " + trigger, ""]
    for a in actions:
        lines.append(f"{a['time_utc']}  {a['action']}  {a['target']}  {a['result']}  {a['detail']}".rstrip())
    try:
        client("sns").publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject="Lab responder acted: " + trigger[:60],
            Message="\n".join(lines),
        )
    except Exception as err:
        print(json.dumps({"time_utc": utc_now(), "action": "send_summary", "result": "failed", "detail": error_code(err)}))


def handler(event, context):
    actions = []
    source = event.get("source", "")
    detail = event.get("detail") or {}

    if source in ("aws.iam", "aws.cloudtrail"):
        trigger = detail.get("eventName", "") + " by " + (detail.get("userIdentity") or {}).get("arn", "")
        handle_api_call(actions, detail)
    elif source == "aws.guardduty":
        trigger = "GuardDuty " + detail.get("type", "")
        handle_guardduty(actions, detail)
    else:
        trigger = "unknown source " + source
        log(actions, "check_source", source, "skipped", "not CloudTrail or GuardDuty")

    send_summary(actions, trigger)
    return {"trigger": trigger, "actions": actions}
