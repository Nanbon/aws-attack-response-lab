# The mailing list for security alerts
resource "aws_sns_topic" "alerts" {
  #checkov:skip=CKV_AWS_26:These alerts go out as plain email anyway, so a key adds little here
  name = "lab-security-alerts"
}

# Only EventBridge from this account may post to the mailing list
resource "aws_sns_topic_policy" "alerts" {
  arn = aws_sns_topic.alerts.arn

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AllowEventBridgePublish"
        Effect    = "Allow"
        Principal = { Service = "events.amazonaws.com" }
        Action    = "sns:Publish"
        Resource  = aws_sns_topic.alerts.arn
        Condition = {
          StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.current.account_id }
        }
      }
    ]
  })
}

# Your email joins the mailing list
resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# Rule 1: risky IAM and CloudTrail actions
resource "aws_cloudwatch_event_rule" "risky_api_calls" {
  name        = "lab-risky-api-calls"
  description = "Alert on IAM privilege changes and attempts to stop logging"

  event_pattern = jsonencode({
    source        = ["aws.iam", "aws.cloudtrail"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventName = [
        "CreatePolicyVersion",
        "SetDefaultPolicyVersion",
        "CreateUser",
        "CreateAccessKey",
        "AttachUserPolicy",
        "PutUserPolicy",
        "StopLogging",
        "DeleteTrail",
        "UpdateTrail"
      ]
    }
  })
}

resource "aws_cloudwatch_event_target" "risky_api_calls_to_sns" {
  rule      = aws_cloudwatch_event_rule.risky_api_calls.name
  target_id = "send-to-sns"
  arn       = aws_sns_topic.alerts.arn

  # Turn the raw event into a short, readable email
  input_transformer {
    input_paths = {
      action    = "$.detail.eventName"
      who       = "$.detail.userIdentity.arn"
      source_ip = "$.detail.sourceIPAddress"
      time      = "$.detail.eventTime"
      region    = "$.detail.awsRegion"
      error     = "$.detail.errorCode"
    }
    input_template = <<-EOT
      "RISKY API CALL DETECTED"
      "Action: <action>"
      "Who: <who>"
      "From IP: <source_ip>"
      "Time (UTC): <time>"
      "Region: <region>"
      "Error (empty means it worked): <error>"
    EOT
  }
}

# Rule 2: GuardDuty findings with severity 4 or higher
resource "aws_cloudwatch_event_rule" "guardduty_findings" {
  name        = "lab-guardduty-findings"
  description = "Alert on GuardDuty findings of medium severity or higher"

  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    detail = {
      severity = [{ numeric = [">=", 4] }]
    }
  })
}

resource "aws_cloudwatch_event_target" "guardduty_findings_to_sns" {
  rule      = aws_cloudwatch_event_rule.guardduty_findings.name
  target_id = "send-to-sns"
  arn       = aws_sns_topic.alerts.arn

  # Turn the raw finding into a short, readable email
  input_transformer {
    input_paths = {
      title    = "$.detail.title"
      type     = "$.detail.type"
      severity = "$.detail.severity"
      time     = "$.detail.updatedAt"
      region   = "$.detail.region"
      id       = "$.detail.id"
    }
    input_template = <<-EOT
      "GUARDDUTY FINDING"
      "Title: <title>"
      "Type: <type>"
      "Severity (1 to 10): <severity>"
      "Time (UTC): <time>"
      "Region: <region>"
      "Open it: https://console.aws.amazon.com/guardduty/home?region=<region>#/findings?search=id%3D<id>"
    EOT
  }
}