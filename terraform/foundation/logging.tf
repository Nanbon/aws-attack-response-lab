# The bucket that stores CloudTrail log files
resource "aws_s3_bucket" "logs" {
  #checkov:skip=CKV_AWS_18:Needs one more bucket. Only CloudTrail and my admin login use this one
  #checkov:skip=CKV_AWS_144:These are lab logs. A copy in a second region is not worth it
  #checkov:skip=CKV_AWS_145:Already encrypted by S3 (AES256). My own key is a later upgrade
  #checkov:skip=CKV2_AWS_62:Nothing needs to react to new log files. Alerts come from EventBridge
  bucket_prefix = "lab-cloudtrail-logs-"
}

# Keep old copies if a log file is changed or deleted
resource "aws_s3_bucket_versioning" "logs" {
  bucket = aws_s3_bucket.logs.id

  versioning_configuration {
    status = "Enabled"
  }
}

# Nobody on the internet can see this bucket
resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Files are encrypted when stored
resource "aws_s3_bucket_server_side_encryption_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# Looks up your account number so it never has to be typed in a file
data "aws_caller_identity" "current" {}

locals {
  trail_name = "lab-trail"
  trail_arn  = "arn:aws:cloudtrail:us-east-1:${data.aws_caller_identity.current.account_id}:trail/lab-trail"
}

# The sign on the mailbox: only CloudTrail may write here, and only over encrypted connections
resource "aws_s3_bucket_policy" "logs" {
  bucket = aws_s3_bucket.logs.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "CloudTrailCheckBucket"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.logs.arn
        Condition = { StringEquals = { "aws:SourceArn" = local.trail_arn } }
      },
      {
        Sid       = "CloudTrailWriteLogs"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.logs.arn}/AWSLogs/${data.aws_caller_identity.current.account_id}/*"
        Condition = {
          StringEquals = {
            "s3:x-amz-acl"  = "bucket-owner-full-control"
            "aws:SourceArn" = local.trail_arn
          }
        }
      },
      {
        Sid       = "DenyUnencryptedConnections"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.logs.arn, "${aws_s3_bucket.logs.arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      }
    ]
  })
}

# The security camera: records actions in every region
resource "aws_cloudtrail" "main" {
  #checkov:skip=CKV_AWS_35:Already encrypted by S3 (AES256). My own key is a later upgrade
  #checkov:skip=CKV_AWS_252:EventBridge already sends my alerts. This would only announce new log files
  #checkov:skip=CKV2_AWS_10:Alerts run through EventBridge and searches through Athena
  name                          = local.trail_name
  s3_bucket_name                = aws_s3_bucket.logs.id
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true

  # Record all normal account actions (create, delete, change)
  advanced_event_selector {
    name = "Management events"
    field_selector {
      field  = "eventCategory"
      equals = ["Management"]
    }
  }

  # Also record file reads and writes, but only in buckets named lab-data-...
  advanced_event_selector {
    name = "S3 data events for lab-data buckets"
    field_selector {
      field  = "eventCategory"
      equals = ["Data"]
    }
    field_selector {
      field  = "resources.type"
      equals = ["AWS::S3::Object"]
    }
    field_selector {
      field       = "resources.ARN"
      starts_with = ["arn:aws:s3:::lab-data-"]
    }
  }

  depends_on = [aws_s3_bucket_policy.logs]
}


# Delete log files after 1 year, and old copies after 30 days
resource "aws_s3_bucket_lifecycle_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id

  rule {
    id     = "expire-old-logs"
    status = "Enabled"

    filter {}

    expiration {
      days = 365
    }

    noncurrent_version_expiration {
      noncurrent_days = 30
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  depends_on = [aws_s3_bucket_versioning.logs]
}
