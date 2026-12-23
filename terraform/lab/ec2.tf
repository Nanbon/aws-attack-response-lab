# Latest Amazon Linux 2023 image, from AWS's official public parameter.
data "aws_ssm_parameter" "al2023_ami" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

data "aws_iam_policy_document" "ec2_assume_role" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "lab_app" {
  name               = "lab-app-role"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume_role.json
}

# Lets Session Manager reach the server. No SSH needed.
resource "aws_iam_role_policy_attachment" "lab_app_ssm" {
  role       = aws_iam_role.lab_app.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

data "aws_iam_policy_document" "lab_app_s3_read" {
  statement {
    sid       = "ListDataBucket"
    effect    = "Allow"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.lab_data.arn]
  }

  statement {
    sid       = "ReadDataObjects"
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.lab_data.arn}/*"]
  }
}

resource "aws_iam_role_policy" "lab_app_s3_read" {
  name   = "lab-app-s3-read"
  role   = aws_iam_role.lab_app.id
  policy = data.aws_iam_policy_document.lab_app_s3_read.json
}

resource "aws_iam_instance_profile" "lab_app" {
  name = "lab-app-profile"
  role = aws_iam_role.lab_app.name
}

resource "aws_instance" "lab_app" {
  #checkov:skip=CKV_AWS_79:Intentional lab misconfiguration, see docs/exception-register.md. Fixed mode closes it
  #checkov:skip=CKV_AWS_126:Basic monitoring is enough. The server lives for one session
  ami                    = data.aws_ssm_parameter.al2023_ami.value
  instance_type          = "t3.micro"
  subnet_id              = aws_subnet.lab_public.id
  vpc_security_group_ids = [aws_security_group.lab_app.id]
  iam_instance_profile   = aws_iam_instance_profile.lab_app.name

  metadata_options {
    http_endpoint = "enabled"

    # INTENTIONAL MISCONFIGURATION for the lab: IMDSv1 allowed (http_tokens = "optional"),
    # so the role's keys can be pulled from the server without a token. Fixed mode: "required".
    http_tokens = var.lab_mode == "vulnerable" ? "optional" : "required"

    http_put_response_hop_limit = 1
  }

  ebs_optimized = true

  root_block_device {
    volume_type = "gp3"
    encrypted   = true
  }

  tags = {
    Name = "lab-app-server"
  }
}