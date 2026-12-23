data "aws_caller_identity" "current" {}

locals {
  # Built by hand because a policy cannot point to its own ARN inside itself.
  lab_dev_ci_policy_arn = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:policy/lab-dev-ci-policy"
}

resource "aws_iam_user" "lab_dev_ci" {
  #checkov:skip=CKV_AWS_273:Intentional lab misconfiguration, see docs/exception-register.md. The leaked key attack needs an IAM user
  name = "lab-dev-ci"

  # Lets terraform destroy remove the user even if the attacker added things to it.
  force_destroy = true
}

# INTENTIONAL MISCONFIGURATION for the lab: long-lived access key for a CI user.
# This is the key that "leaks" in Scenario A.
resource "aws_iam_access_key" "lab_dev_ci" {
  user = aws_iam_user.lab_dev_ci.name
}

data "aws_iam_policy_document" "lab_dev_ci" {
  statement {
    sid    = "ReadOwnUser"
    effect = "Allow"
    actions = [
      "iam:GetUser",
      "iam:ListAttachedUserPolicies",
      "iam:ListUserPolicies",
      "iam:ListAccessKeys",
      "iam:ListGroupsForUser",
    ]
    resources = [aws_iam_user.lab_dev_ci.arn]
  }

  statement {
    sid    = "ReadOwnPolicy"
    effect = "Allow"
    actions = [
      "iam:GetPolicy",
      "iam:GetPolicyVersion",
      "iam:ListPolicyVersions",
    ]
    resources = [local.lab_dev_ci_policy_arn]
  }

  statement {
    sid       = "ListBuckets"
    effect    = "Allow"
    actions   = ["s3:ListAllMyBuckets"]
    resources = ["*"]
  }

  # INTENTIONAL MISCONFIGURATION for the lab: the user can rewrite its own policy
  # (iam:CreatePolicyVersion), so it can make itself admin. Removed in fixed mode.
  dynamic "statement" {
    for_each = var.lab_mode == "vulnerable" ? [1] : []
    content {
      sid       = "SelfEditPolicy"
      effect    = "Allow"
      actions   = ["iam:CreatePolicyVersion"]
      resources = [local.lab_dev_ci_policy_arn]
    }
  }
}

resource "aws_iam_policy" "lab_dev_ci" {
  name        = "lab-dev-ci-policy"
  description = "Policy for lab-dev-ci. Vulnerable mode lets it edit itself."
  policy      = data.aws_iam_policy_document.lab_dev_ci.json
}

resource "aws_iam_user_policy_attachment" "lab_dev_ci" {
  #checkov:skip=CKV_AWS_40:Intentional lab misconfiguration, see docs/exception-register.md. The attack starts from this user's own policy
  user       = aws_iam_user.lab_dev_ci.name
  policy_arn = aws_iam_policy.lab_dev_ci.arn
}