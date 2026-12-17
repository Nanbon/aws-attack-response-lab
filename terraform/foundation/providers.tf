terraform {
  required_version = ">= 1.14.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.8"
    }
  }
}

provider "aws" {
  region  = "us-east-1"
  profile = "lab-admin"

  default_tags {
    tags = {
      Project = "aws-attack-response-lab"
    }
  }
}