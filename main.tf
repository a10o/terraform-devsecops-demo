# =============================================================================
# main.tf - HARDENED INFRASTRUCTURE (security findings remediated)
# Findings addressed: AWS-0107, AWS-0104, AWS-0028, AWS-0131, AWS-0026,
# AWS-0027, AWS-0086, AWS-0087, AWS-0091, AWS-0093, AWS-0132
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
  description = "AWS region"
  type        = string
  default     = "us-east-1"
}

variable "allowed_ingress_cidrs" {
  description = "Authorized IP ranges for SSH and HTTPS (replace with your corporate IP/VPN range)"
  type        = list(string)
  default     = ["10.0.0.0/8"]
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
# KMS: customer-managed key (CMK) used for EBS and S3 encryption
# -----------------------------------------------------------------------------
resource "aws_kms_key" "main" {
  description             = "CMK for EBS and S3 encryption"
  enable_key_rotation     = true
  deletion_window_in_days = 7

  tags = {
    Name = "lab-main-kms-key"
  }
}

# -----------------------------------------------------------------------------
# Security Group: ingress restricted to specific IP ranges (AWS-0107) and
# egress limited to HTTPS toward the VPC range only (AWS-0104)
# -----------------------------------------------------------------------------
resource "aws_security_group" "insecure_sg" {
  name        = "insecure-lab-sg"
  description = "Lab SG: HTTPS and SSH only from authorized ranges"
  vpc_id      = data.aws_vpc.default.id

  ingress {
    description = "HTTPS from authorized ranges"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = var.allowed_ingress_cidrs
  }

  ingress {
    description = "SSH from authorized ranges"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = var.allowed_ingress_cidrs
  }

  # Egress only over HTTPS (443) toward the VPC CIDR (e.g., VPC endpoints).
  # Add more specific rules here for any other required destinations.
  egress {
    description = "Outbound HTTPS to the VPC only"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [data.aws_vpc.default.cidr_block]
  }

  tags = {
    Name = "insecure-lab-sg"
  }
}

# -----------------------------------------------------------------------------
# EC2: IMDSv2 required (AWS-0028), encrypted root volume (AWS-0131)
# -----------------------------------------------------------------------------
resource "aws_instance" "insecure_ec2" {
  ami           = data.aws_ami.amazon_linux.id
  instance_type = "t3.micro"

  # Security Group associated with the instance
  vpc_security_group_ids = [aws_security_group.insecure_sg.id]

  # IMDSv2 required (mitigates SSRF attacks)
  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required"
  }

  # No protection against accidental termination or stop
  disable_api_termination = false
  disable_api_stop        = false

  # Encrypted root volume
  root_block_device {
    volume_size = 8
    volume_type = "gp3"
    encrypted   = true
  }

  tags = {
    Name = "insecure-lab-ec2"
  }
}

# Additional EBS volume encrypted with the customer-managed KMS key
# (AWS-0026 and AWS-0027)
resource "aws_ebs_volume" "insecure_volume" {
  availability_zone = aws_instance.insecure_ec2.availability_zone
  size              = 8
  type              = "gp3"
  encrypted         = true
  kms_key_id        = aws_kms_key.main.arn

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
# S3: public access blocked (AWS-0086/0087/0091/0093) and KMS encryption
# (AWS-0132). Versioning remains disabled and no logging is configured.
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

# Public access blocked
resource "aws_s3_bucket_public_access_block" "insecure_bucket" {
  bucket = aws_s3_bucket.insecure_bucket.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Encryption at rest with the customer-managed KMS key
resource "aws_s3_bucket_server_side_encryption_configuration" "insecure_bucket" {
  bucket = aws_s3_bucket.insecure_bucket.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.main.arn
    }
    bucket_key_enabled = true
  }
}

# Versioning disabled
resource "aws_s3_bucket_versioning" "insecure_bucket" {
  bucket = aws_s3_bucket.insecure_bucket.id

  versioning_configuration {
    status = "Disabled"
  }
}

# Note: the public-read bucket policy was removed because it conflicts with
# block_public_policy = true (AWS would reject it).
# Logging: aws_s3_bucket_logging is not defined, so logging stays disabled.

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