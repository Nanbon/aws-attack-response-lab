# Account-wide safety settings. They cover the whole AWS account,
# not only the lab resources.

# No bucket in this account can be made public
resource "aws_s3_account_public_access_block" "account" {
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Every new disk in us-east-1 is encrypted
resource "aws_ebs_encryption_by_default" "account" {
  enabled = true
}

# New servers in us-east-1 must use IMDSv2 unless their own code says otherwise
resource "aws_ec2_instance_metadata_defaults" "account" {
  http_tokens = "required"
}

# Password rules for IAM users
resource "aws_iam_account_password_policy" "account" {
  minimum_password_length        = 14
  require_lowercase_characters   = true
  require_uppercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  allow_users_to_change_password = true
  password_reuse_prevention      = 24
  max_password_age               = 90
}
