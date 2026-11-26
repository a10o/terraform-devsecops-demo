# =============================================================================
# main.tf - INTENTIONALLY INSECURE INFRASTRUCTURE
# For lab use / testing scanning tools only
# (Checkov, tfsec, Trivy, Prowler, etc.). DO NOT use in production.
# Destroy the resources when finished: terraform destroy
# =============================================================================

terraform {
  required_version = ">= 1.3.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.5"
    }
  }
}

variable "aws_region" {
  description = "AWS Region"
  type        = string
  default     = "us-east-1"
}

provider "aws" {
  region = var.aws_region
}

# -----------------------------------------------------------------------------
# Data: default VPC and Amazon Linux 2023 AMI
# -----------------------------------------------------------------------------
data "aws_vpc" "default" {
  default = true
}

data "aws_ami" "amazon_linux" {
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["al2023-ami-2023*-x86_64"]
  }

  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }
}

# -----------------------------------------------------------------------------
# Security Group: HTTPS (443) and SSH (22) open to the entire world
# -----------------------------------------------------------------------------
resource "aws_security_group" "insecure_sg" {
  name        = "insecure-lab-sg"
  description = "Insecure lab security group: HTTPS and SSH open to 0.0.0.0/0"
  vpc_id      = data.aws_vpc.default.id

  ingress {
    description = "HTTPS from anywhere"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "All outbound traffic"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "insecure-lab-sg"
  }
}

# -----------------------------------------------------------------------------
# EC2: IMDSv1 enabled, no termination/stop protection,
#      unencrypted root volume
# -----------------------------------------------------------------------------
resource "aws_instance" "insecure_ec2" {
  ami           = data.aws_ami.amazon_linux.id
  instance_type = "t3.micro"

  # Security Group associated with the instance
  vpc_security_group_ids = [aws_security_group.insecure_sg.id]

  # IMDSv1 allowed (token is NOT required)
  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "optional"
  }

  # No protection against accidental termination or stop
  disable_api_termination = false
  disable_api_stop        = false

  # Unencrypted root volume
  root_block_device {
    volume_size = 8
    volume_type = "gp3"
    encrypted   = false
  }

  tags = {
    Name = "insecure-lab-ec2"
  }
}

# Additional unencrypted EBS volume
resource "aws_ebs_volume" "insecure_volume" {
  availability_zone = aws_instance.insecure_ec2.availability_zone
  size              = 8
  type              = "gp3"
  encrypted         = false

  tags = {
    Name = "insecure-lab-ebs"
  }
}

resource "aws_volume_attachment" "insecure_attachment" {
  device_name = "/dev/sdf"
  volume_id   = aws_ebs_volume.insecure_volume.id
  instance_id = aws_instance.insecure_ec2.id
}

# -----------------------------------------------------------------------------
# S3: public access not blocked, no encryption in transit,
#     versioning disabled, and no logging
# -----------------------------------------------------------------------------
resource "random_id" "bucket_suffix" {
  byte_length = 4
}

resource "aws_s3_bucket" "insecure_bucket" {
  bucket = "insecure-lab-bucket-${random_id.bucket_suffix.hex}"

  tags = {
    Name = "insecure-lab-bucket"
  }
}

# Public access NOT blocked
resource "aws_s3_bucket_public_access_block" "insecure_bucket" {
  bucket = aws_s3_bucket.insecure_bucket.id

  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

# Policy that allows public read access to objects.
# No aws:SecureTransport condition -> HTTP (unencrypted in transit) is allowed
resource "aws_s3_bucket_policy" "insecure_bucket" {
  bucket = aws_s3_bucket.insecure_bucket.id

  # Required so the policy is not rejected by the public access block
  depends_on = [aws_s3_bucket_public_access_block.insecure_bucket]

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "PublicReadGetObject"
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "${aws_s3_bucket.insecure_bucket.arn}/*"
      }
    ]
  })
}

# Versioning disabled
resource "aws_s3_bucket_versioning" "insecure_bucket" {
  bucket = aws_s3_bucket.insecure_bucket.id

  versioning_configuration {
    status = "Disabled"
  }
}

# Notes:
# - Logging: aws_s3_bucket_logging is not defined, so logging stays disabled.
# - Encryption at rest: aws_s3_bucket_server_side_encryption_configuration is
#   not defined. (Since January 2023, AWS applies SSE-S3 by default to all new
#   buckets and it cannot be turned off; scanning tools will still flag the
#   absence of an explicit configuration, or of KMS.)

# -----------------------------------------------------------------------------
# Outputs
# -----------------------------------------------------------------------------
output "ec2_public_ip" {
  value = aws_instance.insecure_ec2.public_ip
}

output "security_group_id" {
  value = aws_security_group.insecure_sg.id
}

output "bucket_name" {
  value = aws_s3_bucket.insecure_bucket.id
}