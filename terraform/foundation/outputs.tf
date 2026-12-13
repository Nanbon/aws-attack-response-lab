output "trail_name" {
  description = "Name of the CloudTrail trail"
  value       = aws_cloudtrail.main.name
}

output "log_bucket_name" {
  description = "S3 bucket that stores CloudTrail logs"
  value       = aws_s3_bucket.logs.id
}

output "sns_topic_arn" {
  description = "SNS topic that sends the alert emails"
  value       = aws_sns_topic.alerts.arn
}