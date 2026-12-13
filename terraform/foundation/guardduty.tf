# Turn on GuardDuty, the threat detector
resource "aws_guardduty_detector" "main" {
  enable = true

  # Send updates on findings every 15 minutes instead of every 6 hours
  finding_publishing_frequency = "FIFTEEN_MINUTES"
}

# Also watch S3 file reads and writes for signs of data theft
resource "aws_guardduty_detector_feature" "s3" {
  detector_id = aws_guardduty_detector.main.id
  name        = "S3_DATA_EVENTS"
  status      = "ENABLED"
}