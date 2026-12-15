terraform {
  required_version = ">= 1.14"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.75"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

provider "aws" {
  region = "us-east-1"

  # Always use the lab account profile, never the Mac's default profile.
  profile = "lab-admin"

  default_tags {
    tags = {
      Project = "aws-attack-response-lab"
      Layer   = "lab"
    }
  }
}