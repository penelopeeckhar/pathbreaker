# Fournisseur AWS dirigé vers le jumeau local. Aucun compte ni secret réel.
variable "endpoint" {
  description = "URL du jumeau (python -m pathbreaker twin)"
  type        = string
  default     = "http://127.0.0.1:5000"
}

provider "aws" {
  region                      = "eu-west-3"
  access_key                  = "test"
  secret_key                  = "test"
  s3_use_path_style           = true
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requesting_account_id  = true

  endpoints {
    cloudtrail     = var.endpoint
    ec2            = var.endpoint
    iam            = var.endpoint
    kms            = var.endpoint
    lambda         = var.endpoint
    s3             = var.endpoint
    secretsmanager = var.endpoint
    sts            = var.endpoint
  }
}
