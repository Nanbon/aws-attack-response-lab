# ---------------------------------------------------------------
# Responder Lambda: contains the attack by itself.
# The function always exists. EventBridge only sends it events
# when responder_enabled = true (see the targets at the bottom).
# ---------------------------------------------------------------

# Zip handler.py so Lambda can run it (*.zip is in .gitignore)
data "archive_file" "responder" {
  type        = "zip"
  source_file = "${path.module}/../../lambda/responder/handler.py"
  output_path = "${path.module}/build/responder.zip"
}

# Where the function writes its decisions, kept 1 year
resource "aws_cloudwatch_log_group" "responder" {
  #checkov:skip=CKV_AWS_158:AWS already encrypts this log group. My own key is a later upgrade
  name              = "/aws/lambda/lab-responder"
  retention_in_days = 365
}

# Only the Lambda service may use this role
data "aws_iam_policy_document" "responder_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "responder" {
  name               = "lab-responder-role"
  assume_role_policy = data.aws_iam_policy_document.responder_assume.json
}

# Only the permissions the responder needs, limited to lab- names
data "aws_iam_policy_document" "responder" {
  statement {
    sid       = "WriteOwnLogs"
    effect    = "Allow"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.responder.arn}:*"]
  }

  statement {
    sid       = "DisableKeysOfLabUsers"
    effect    = "Allow"
    actions   = ["iam:ListAccessKeys", "iam:UpdateAccessKey"]
    resources = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:user/lab-*"]
  }

  # Can attach one policy only: AWSDenyAll. Nothing else.
  statement {
    sid       = "AttachDenyAllToLabUsers"
    effect    = "Allow"
    actions   = ["iam:AttachUserPolicy"]
    resources = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:user/lab-*"]

    condition {
      test     = "ArnEquals"
      variable = "iam:PolicyARN"
      values   = ["arn:aws:iam::aws:policy/AWSDenyAll"]
    }
  }

  statement {
    sid       = "RevokeLabAppRoleSessions"
    effect    = "Allow"
    actions   = ["iam:PutRolePolicy"]
    resources = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/lab-app-role"]
  }

  statement {
    sid       = "RestartMyTrail"
    effect    = "Allow"
    actions   = ["cloudtrail:StartLogging"]
    resources = [aws_cloudtrail.main.arn]
  }

  # Only instances that carry the lab's Project tag
  statement {
    sid       = "RequireImdsv2OnLabInstances"
    effect    = "Allow"
    actions   = ["ec2:ModifyInstanceMetadataOptions"]
    resources = ["arn:aws:ec2:us-east-1:${data.aws_caller_identity.current.account_id}:instance/*"]

    condition {
      test     = "StringEquals"
      variable = "aws:ResourceTag/Project"
      values   = ["aws-attack-response-lab"]
    }
  }

  statement {
    sid       = "SendSummaryEmail"
    effect    = "Allow"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }
}

resource "aws_iam_role_policy" "responder" {
  name   = "lab-responder-policy"
  role   = aws_iam_role.responder.id
  policy = data.aws_iam_policy_document.responder.json
}

resource "aws_lambda_function" "responder" {
  #checkov:skip=CKV_AWS_50:One small function. Its own log shows every decision
  #checkov:skip=CKV_AWS_115:It runs only a few times per session, so no limit is needed
  #checkov:skip=CKV_AWS_117:It only calls AWS APIs and needs nothing inside a VPC
  #checkov:skip=CKV_AWS_173:The variables hold names only, no secrets
  #checkov:skip=CKV_AWS_272:I am the only one who deploys it, straight from this repo
  function_name    = "lab-responder"
  role             = aws_iam_role.responder.arn
  runtime          = "python3.14"
  handler          = "handler.handler"
  filename         = data.archive_file.responder.output_path
  source_code_hash = data.archive_file.responder.output_base64sha256
  timeout          = 30
  memory_size      = 128

  # If the function fails after its retries, email me the event it missed
  dead_letter_config {
    target_arn = aws_sns_topic.alerts.arn
  }

  environment {
    variables = {
      TRAIL_NAME    = aws_cloudtrail.main.name
      APP_ROLE_NAME = "lab-app-role"
      SNS_TOPIC_ARN = aws_sns_topic.alerts.arn
      DRY_RUN       = "false"
    }
  }

  depends_on = [
    aws_cloudwatch_log_group.responder,
    aws_iam_role_policy.responder,
  ]
}

# ---------------------------------------------------------------
# The on/off switch: these only exist when responder_enabled = true
# ---------------------------------------------------------------

resource "aws_cloudwatch_event_target" "risky_api_calls_to_responder" {
  count     = var.responder_enabled ? 1 : 0
  rule      = aws_cloudwatch_event_rule.risky_api_calls.name
  target_id = "send-to-responder"
  arn       = aws_lambda_function.responder.arn
}

resource "aws_cloudwatch_event_target" "guardduty_findings_to_responder" {
  count     = var.responder_enabled ? 1 : 0
  rule      = aws_cloudwatch_event_rule.guardduty_findings.name
  target_id = "send-to-responder"
  arn       = aws_lambda_function.responder.arn
}

# Let each EventBridge rule (and only that rule) start the function
resource "aws_lambda_permission" "risky_api_calls" {
  count         = var.responder_enabled ? 1 : 0
  statement_id  = "AllowRiskyApiCallsRule"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.responder.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.risky_api_calls.arn
}

resource "aws_lambda_permission" "guardduty_findings" {
  count         = var.responder_enabled ? 1 : 0
  statement_id  = "AllowGuardDutyFindingsRule"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.responder.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.guardduty_findings.arn
}
