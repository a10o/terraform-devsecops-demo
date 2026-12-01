###############################################################################
# WARNING: INTENTIONALLY INSECURE INFRASTRUCTURE
# This configuration is meant ONLY for labs, security training, and testing
# IaC scanners (tfsec, Checkov, Trivy, etc.). Never deploy it to production
# or to an account that holds real data.
###############################################################################

terraform {
  required_version = ">= 1.3.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "us-east-1"
}

# -----------------------------------------------------------------------------
# Data sources
# -----------------------------------------------------------------------------

# Used to build a globally unique bucket name
data "aws_caller_identity" "current" {}

# Default VPC where the instance and security group will live
data "aws_vpc" "default" {
  default = true
}

# Latest Amazon Linux 2023 AMI
data "aws_ami" "amazon_linux" {
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["al2023-ami-*-x86_64"]
  }
}

# -----------------------------------------------------------------------------
# Security Group
# INSECURE: HTTPS (443) and SSH (22) open to the entire internet
# -----------------------------------------------------------------------------
resource "aws_security_group" "insecure_sg" {
  name        = "insecure-lab-sg"
  description = "Intentionally insecure security group for lab use"
  vpc_id      = data.aws_vpc.default.id

  # INSECURE: HTTPS open to the world
  ingress {
    description = "HTTPS from anywhere"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # INSECURE: SSH open to the world
  # trivy:ignore:AVD-AWS-0107
  # checkov:skip=CKV_AWS_24:Excepcion temporal para bastion de pruebas en laboratorio
  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "Allow all outbound traffic"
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
# EC2 Instance
# -----------------------------------------------------------------------------
resource "aws_instance" "insecure_ec2" {
  ami                    = data.aws_ami.amazon_linux.id
  instance_type          = "t3.micro"
  vpc_security_group_ids = [aws_security_group.insecure_sg.id] # Associated with the SG above

  # INSECURE: No protection against accidental termination or stop
  disable_api_termination = false
  disable_api_stop        = false

  # INSECURE: IMDSv1 allowed (session tokens are optional)
  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "optional"
  }

  # INSECURE: Unencrypted root EBS volume
  root_block_device {
    volume_size = 8
    volume_type = "gp3"
    encrypted   = false
  }

  tags = {
    Name = "insecure-lab-ec2"
  }
}

# INSECURE: Additional unencrypted EBS volume
resource "aws_ebs_volume" "insecure_data" {
  availability_zone = aws_instance.insecure_ec2.availability_zone
  size              = 10
  type              = "gp3"
  encrypted         = false

  tags = {
    Name = "insecure-lab-data-volume"
  }
}

resource "aws_volume_attachment" "insecure_data_attachment" {
  device_name = "/dev/sdf"
  volume_id   = aws_ebs_volume.insecure_data.id
  instance_id = aws_instance.insecure_ec2.id
}

# -----------------------------------------------------------------------------
# S3 Bucket
# -----------------------------------------------------------------------------
resource "aws_s3_bucket" "insecure_bucket" {
  bucket = "insecure-lab-bucket-${data.aws_caller_identity.current.account_id}"

  tags = {
    Name = "insecure-lab-bucket"
  }
}

# INSECURE: Public access is NOT blocked
resource "aws_s3_bucket_public_access_block" "insecure_bucket" {
  bucket = aws_s3_bucket.insecure_bucket.id

  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

# INSECURE: Versioning disabled
resource "aws_s3_bucket_versioning" "insecure_bucket" {
  bucket = aws_s3_bucket.insecure_bucket.id

  versioning_configuration {
    status = "Disabled"
  }
}

# INSECURE: No aws_s3_bucket_server_side_encryption_configuration resource
#           (no explicit encryption at rest).
# INSECURE: No aws_s3_bucket_logging resource (access logging disabled).
# INSECURE: No bucket policy enforcing aws:SecureTransport
#           (plain HTTP requests are not denied, so no encryption in transit).
