output "data_bucket_name" {
  description = "The lab-data- bucket with the fake CSV."
  value       = aws_s3_bucket.lab_data.bucket
}

output "instance_id" {
  description = "The lab server. Use with: aws ssm start-session --target <id>"
  value       = aws_instance.lab_app.id
}

output "lab_mode" {
  description = "vulnerable or fixed."
  value       = var.lab_mode
}

output "lab_dev_ci_access_key_id" {
  description = "Access key ID of lab-dev-ci. Used as the leaked key in Phase 5."
  value       = aws_iam_access_key.lab_dev_ci.id
  sensitive   = true
}

output "lab_dev_ci_secret_access_key" {
  description = "Secret key of lab-dev-ci. Never put this in a file in the repo."
  value       = aws_iam_access_key.lab_dev_ci.secret
  sensitive   = true
}