# Bucket that stores Athena query results
resource "aws_s3_bucket" "athena_results" {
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