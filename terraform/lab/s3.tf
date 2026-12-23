resource "random_id" "data_bucket_suffix" {
  byte_length = 4
}

resource "aws_s3_bucket" "lab_data" {
  #checkov:skip=CKV_AWS_18:CloudTrail already records every read and write in this bucket
  #checkov:skip=CKV_AWS_144:Fake data, made again on every build
  #checkov:skip=CKV_AWS_145:Already encrypted by S3 (AES256). My own key is a later upgrade
  #checkov:skip=CKV2_AWS_62:Nothing needs to react to new files. CloudTrail records them
  # Must start with lab-data- so the CloudTrail data events in the foundation see it.
  bucket = "lab-data-${random_id.data_bucket_suffix.hex}"

  # Lets terraform destroy delete the bucket even when it still has files.
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "lab_data" {
  bucket = aws_s3_bucket.lab_data.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "lab_data" {
  bucket = aws_s3_bucket.lab_data.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# The fake customer file made by fake-data/make_fake_data.py.
resource "aws_s3_object" "fake_customers" {
  bucket = aws_s3_bucket.lab_data.id
  key    = "exports/fake_customers.csv"
  source = "${path.module}/../../fake-data/fake_customers.csv"
  etag   = filemd5("${path.module}/../../fake-data/fake_customers.csv")
}


# Keep old copies if a file is changed or deleted
resource "aws_s3_bucket_versioning" "lab_data" {
  bucket = aws_s3_bucket.lab_data.id

  versioning_configuration {
    status = "Enabled"
  }
}

# Delete files and old copies after 30 days
resource "aws_s3_bucket_lifecycle_configuration" "lab_data" {
  bucket = aws_s3_bucket.lab_data.id

  rule {
    id     = "expire-old-files"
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

  depends_on = [aws_s3_bucket_versioning.lab_data]
}

# Only encrypted connections may use this bucket
resource "aws_s3_bucket_policy" "lab_data" {
  bucket = aws_s3_bucket.lab_data.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyUnencryptedConnections"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.lab_data.arn, "${aws_s3_bucket.lab_data.arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      }
    ]
  })
}