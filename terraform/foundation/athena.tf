# Bucket that stores Athena query results
resource "aws_s3_bucket" "athena_results" {
  #checkov:skip=CKV_AWS_18:Needs one more bucket. Only my admin login uses this one
  #checkov:skip=CKV_AWS_144:Results can be made again by running the query
  #checkov:skip=CKV_AWS_145:Already encrypted by S3 (AES256). My own key is a later upgrade
  #checkov:skip=CKV2_AWS_62:Nothing needs to react to new query results
  bucket_prefix = "lab-athena-results-"
}

# Nobody on the internet can see this bucket
resource "aws_s3_bucket_public_access_block" "athena_results" {
  bucket                  = aws_s3_bucket.athena_results.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Files are encrypted when stored
resource "aws_s3_bucket_server_side_encryption_configuration" "athena_results" {
  bucket = aws_s3_bucket.athena_results.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# Only encrypted connections may use this bucket
resource "aws_s3_bucket_policy" "athena_results" {
  bucket = aws_s3_bucket.athena_results.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyUnencryptedConnections"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.athena_results.arn, "${aws_s3_bucket.athena_results.arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      }
    ]
  })
}

# Workgroup: the settings every investigation query uses
resource "aws_athena_workgroup" "investigation" {
  name          = "lab-investigation"
  force_destroy = true

  configuration {
    enforce_workgroup_configuration    = true
    publish_cloudwatch_metrics_enabled = true

    # Stop any single query that would read more than 1 GB
    bytes_scanned_cutoff_per_query = 1073741824

    result_configuration {
      output_location = "s3://${aws_s3_bucket.athena_results.bucket}/results/"

      encryption_configuration {
        encryption_option = "SSE_S3"
      }
    }
  }
}

# Database: the shelf where the CloudTrail table will live (step 2)
resource "aws_athena_database" "investigation" {
  #checkov:skip=CKV_AWS_77:Query results are already encrypted by the workgroup (SSE_S3)
  name      = "lab_investigation"
  workgroup = aws_athena_workgroup.investigation.id
}

output "athena_workgroup" {
  description = "Athena workgroup for the investigation queries"
  value       = aws_athena_workgroup.investigation.name
}

output "athena_results_bucket" {
  description = "S3 bucket that stores Athena query results"
  value       = aws_s3_bucket.athena_results.id
}


# Keep old copies if a result file is changed or deleted
resource "aws_s3_bucket_versioning" "athena_results" {
  bucket = aws_s3_bucket.athena_results.id

  versioning_configuration {
    status = "Enabled"
  }
}

# Delete query results and old copies after 30 days
resource "aws_s3_bucket_lifecycle_configuration" "athena_results" {
  bucket = aws_s3_bucket.athena_results.id

  rule {
    id     = "expire-old-results"
    status = "Enabled"

    filter {}

    expiration {
      days = 30
    }

    noncurrent_version_expiration {
      noncurrent_days = 30
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  depends_on = [aws_s3_bucket_versioning.athena_results]
}
