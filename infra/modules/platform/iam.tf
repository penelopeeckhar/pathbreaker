locals {
  read_patients = [
    { Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::demo-patients-records/*" },
    { Effect = "Allow", Action = "kms:Decrypt", Resource = aws_kms_key.patients.arn },
  ]

  service_trust = {
    for service in ["ec2", "lambda"] : service => jsonencode({
      Version = "2012-10-17"
      Statement = [{
        Effect    = "Allow"
        Principal = { Service = "${service}.amazonaws.com" }
        Action    = "sts:AssumeRole"
      }]
    })
  }
}

# --- Serveur web ---------------------------------------------------------------
resource "aws_iam_role" "web_front" {
  name               = "web-front"
  assume_role_policy = local.service_trust["ec2"]
}

resource "aws_iam_role_policy" "web_front" {
  name = "web-front"
  role = aws_iam_role.web_front.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::demo-site-assets/*" }],
      [for enabled in [var.web_can_assume_support] : {
        Effect   = "Allow"
        Action   = "sts:AssumeRole"
        Resource = "arn:aws:iam::${local.account}:role/support-*"
      } if enabled],
    )
  })
}

# --- Intranet : mal réglé, mais injoignable depuis Internet ----------------------
resource "aws_iam_role" "intranet" {
  name               = "intranet"
  assume_role_policy = local.service_trust["ec2"]
}

resource "aws_iam_role_policy" "intranet" {
  name = "intranet"
  role = aws_iam_role.intranet.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "s3:*", Resource = "arn:aws:s3:::demo-site-assets/*" }]
  })
}

# --- Support --------------------------------------------------------------------
resource "aws_iam_role" "support_ops" {
  name = "support-ops"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = local.root }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "support_ops" {
  name = "support-ops"
  role = aws_iam_role.support_ops.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(local.read_patients, [
      { Effect = "Allow", Action = "ssm:StartSession", Resource = "*" },
    ])
  })
}

# --- Fonctions --------------------------------------------------------------------
resource "aws_iam_role" "image_resize" {
  name               = "image-resize"
  assume_role_policy = local.service_trust["lambda"]
}

resource "aws_iam_role_policy" "image_resize" {
  name = "image-resize"
  role = aws_iam_role.image_resize.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [{
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject"]
        Resource = "arn:aws:s3:::demo-site-assets/*"
      }],
      [for enabled in [var.image_resize_can_deploy] : {
        Effect   = "Allow"
        Action   = ["lambda:CreateFunction", "lambda:InvokeFunction", "iam:PassRole"]
        Resource = "*"
      } if enabled],
    )
  })
}

resource "aws_iam_role" "batch_export" {
  name               = "batch-export"
  assume_role_policy = local.service_trust["lambda"]
}

resource "aws_iam_role_policy" "batch_export" {
  name   = "batch-export"
  role   = aws_iam_role.batch_export.id
  policy = jsonencode({ Version = "2012-10-17", Statement = local.read_patients })
}

# --- CI GitHub, sans secret stocké (OIDC) -------------------------------------------
resource "aws_iam_openid_connect_provider" "github" {
  url             = "https://token.actions.githubusercontent.com"
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = ["ffffffffffffffffffffffffffffffffffffffff"]
}

resource "aws_iam_role" "ci_deploy" {
  name       = "ci-deploy"
  depends_on = [aws_iam_openid_connect_provider.github]
  # L'ARN du fournisseur est écrit ici en clair : la politique est ainsi connue
  # dès le plan, et OPA peut la contrôler avant tout déploiement.
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = {
        Federated = "arn:aws:iam::${local.account}:oidc-provider/token.actions.githubusercontent.com"
      }
      Action = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = { "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com" }
        StringLike   = { "token.actions.githubusercontent.com:sub" = var.github_subjects }
      }
    }]
  })
}

resource "aws_iam_policy" "ci_deploy" {
  name = "ci-deploy"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:PutObject", "s3:DeleteObject"]
        Resource = "arn:aws:s3:::demo-site-assets/*"
      },
      {
        Effect   = "Allow"
        Action   = ["iam:CreatePolicyVersion", "iam:GetPolicy"]
        Resource = "arn:aws:iam::${local.account}:policy/ci-deploy"
      },
    ]
  })
}

resource "aws_iam_role_policy_attachment" "ci_deploy" {
  role       = aws_iam_role.ci_deploy.name
  policy_arn = aws_iam_policy.ci_deploy.arn
}

# --- Prestataire -------------------------------------------------------------------
resource "aws_iam_user" "presta_bi" {
  name          = "presta-bi"
  force_destroy = true
}

resource "aws_iam_user_policy" "presta_bi" {
  name = "presta-bi"
  user = aws_iam_user.presta_bi.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = "*" },
      {
        Effect   = "Allow"
        Action   = "lambda:UpdateFunctionCode"
        Resource = "arn:aws:lambda:${local.region}:${local.account}:function:batch-*"
      },
    ]
  })
}

resource "aws_iam_access_key" "presta_bi" {
  count = var.contractor_access_key ? 1 : 0
  user  = aws_iam_user.presta_bi.name
}
