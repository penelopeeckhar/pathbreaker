resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}

resource "aws_subnet" "main" {
  vpc_id     = aws_vpc.main.id
  cidr_block = "10.0.1.0/24"
}

resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.main.id
  }
}

resource "aws_route_table_association" "main" {
  subnet_id      = aws_subnet.main.id
  route_table_id = aws_route_table.public.id
}

locals {
  servers = {
    "web-front" = { public = true, ports = var.ssh_open_to_world ? [443, 22] : [443] }
    "intranet"  = { public = false, ports = var.ssh_open_to_world ? [22] : [] }
  }
  roles = {
    "web-front" = aws_iam_role.web_front.name
    "intranet"  = aws_iam_role.intranet.name
  }
}

resource "aws_security_group" "server" {
  for_each    = local.servers
  name        = each.key
  description = each.key
  vpc_id      = aws_vpc.main.id

  dynamic "ingress" {
    for_each = each.value.ports
    content {
      protocol    = "tcp"
      from_port   = ingress.value
      to_port     = ingress.value
      cidr_blocks = ["0.0.0.0/0"]
    }
  }
}

resource "aws_iam_instance_profile" "server" {
  for_each = local.servers
  name     = each.key
  role     = local.roles[each.key]
}

resource "aws_instance" "server" {
  for_each                    = local.servers
  ami                         = var.ami_id
  instance_type               = "t3.micro"
  subnet_id                   = aws_subnet.main.id
  vpc_security_group_ids      = [aws_security_group.server[each.key].id]
  iam_instance_profile        = aws_iam_instance_profile.server[each.key].name
  associate_public_ip_address = each.value.public
  tags                        = { Name = each.key }

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = var.imdsv2_required ? "required" : "optional"
  }
}

data "archive_file" "function" {
  type        = "zip"
  output_path = "${path.module}/.build/function.zip"
  source {
    filename = "index.py"
    content  = "def handler(event, context):\n    return 'ok'\n"
  }
}

resource "aws_lambda_function" "function" {
  for_each = {
    "image-resize" = aws_iam_role.image_resize.arn
    "batch-export" = aws_iam_role.batch_export.arn
  }
  function_name    = each.key
  role             = each.value
  runtime          = "python3.13"
  handler          = "index.handler"
  filename         = data.archive_file.function.output_path
  source_code_hash = data.archive_file.function.output_base64sha256
}

resource "aws_lambda_function_url" "image_resize" {
  function_name      = aws_lambda_function.function["image-resize"].function_name
  authorization_type = var.function_url_auth
}
