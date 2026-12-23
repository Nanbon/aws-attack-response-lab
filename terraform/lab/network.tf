resource "aws_vpc" "lab" {
  #checkov:skip=CKV2_AWS_11:GuardDuty already reads VPC flow logs by itself. The VPC lives for one session
  cidr_block           = "10.20.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name = "lab-vpc"
  }
}

# Empty the VPC's built-in security group so nothing can use it.
resource "aws_default_security_group" "lab" {
  vpc_id = aws_vpc.lab.id

  tags = {
    Name = "lab-default-sg-locked"
  }
}

resource "aws_internet_gateway" "lab" {
  vpc_id = aws_vpc.lab.id

  tags = {
    Name = "lab-igw"
  }
}

# Lab design choice: public subnet with public IPs so the server can reach
# Session Manager without a NAT gateway or VPC endpoints. Inbound stays blocked.
resource "aws_subnet" "lab_public" {
  #checkov:skip=CKV_AWS_130:The server needs a public IP to reach Session Manager. Inbound stays blocked
  vpc_id                  = aws_vpc.lab.id
  cidr_block              = "10.20.1.0/24"
  availability_zone       = "us-east-1a"
  map_public_ip_on_launch = true

  tags = {
    Name = "lab-public-subnet"
  }
}

resource "aws_route_table" "lab_public" {
  vpc_id = aws_vpc.lab.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.lab.id
  }

  tags = {
    Name = "lab-public-rt"
  }
}

resource "aws_route_table_association" "lab_public" {
  subnet_id      = aws_subnet.lab_public.id
  route_table_id = aws_route_table.lab_public.id
}

# No inbound rules at all. No SSH. Access is by Session Manager only.
resource "aws_security_group" "lab_app" {
  name        = "lab-app-sg"
  description = "Lab server. No inbound. Outbound only, for Session Manager and AWS APIs."
  vpc_id      = aws_vpc.lab.id

  egress {
    description = "Outbound HTTPS only, for Session Manager and AWS APIs"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "lab-app-sg"
  }
}