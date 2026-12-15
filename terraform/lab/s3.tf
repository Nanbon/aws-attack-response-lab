resource "random_id" "data_bucket_suffix" {
  byte_length = 4
}

resource "aws_s3_bucket" "lab_data" {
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