data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

locals {
  account = data.aws_caller_identity.current.account_id
  region  = data.aws_region.current.region
  root    = "arn:aws:iam::${local.account}:root"
}

resource "aws_kms_key" "patients" {
  description = "Dossiers patients"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = local.root }
      Action    = "kms:*"
      Resource  = "*"
    }]
  })
}

resource "aws_kms_alias" "patients" {
  name          = "alias/patients"
  target_key_id = aws_kms_key.patients.key_id
}

resource "aws_s3_bucket" "patients" {
  bucket        = "demo-patients-records"
  force_destroy = true
  tags          = { classification = "restricted" }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "patients" {
  bucket = aws_s3_bucket.patients.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.patients.arn
    }
  }
}

resource "aws_s3_bucket" "logs" {
  bucket        = "demo-audit-logs"
  force_destroy = true
  tags          = { classification = "internal" }
}

resource "aws_s3_bucket_public_access_block" "private" {
  for_each = {
    patients = aws_s3_bucket.patients.id
    logs     = aws_s3_bucket.logs.id
  }
  bucket                  = each.value
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

# Public par choix : ce sont les images du site. Aucun chemin d'attaque n'y mène.
resource "aws_s3_bucket" "assets" {
  bucket        = "demo-site-assets"
  force_destroy = true
  tags          = { classification = "public" }
}

resource "aws_s3_bucket_policy" "assets" {
  bucket = aws_s3_bucket.assets.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "arn:aws:s3:::demo-site-assets/*"
    }]
  })
}

resource "aws_secretsmanager_secret" "db_master" {
  name                    = "prod/db-master"
  recovery_window_in_days = 0
  tags                    = { classification = "restricted" }
}

resource "aws_secretsmanager_secret" "bi" {
  name                    = "bi/lecture-seule"
  recovery_window_in_days = 0
  tags                    = { classification = "internal" }
}

resource "aws_cloudtrail" "main" {
  name                  = "demo-trail"
  s3_bucket_name        = aws_s3_bucket.logs.id
  is_multi_region_trail = true
}
