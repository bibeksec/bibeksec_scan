# DELIBERATELY INSECURE. Never apply this.

resource "aws_s3_bucket_acl" "logs" {
  bucket = "example-logs"
  acl    = "public-read"
}

resource "aws_security_group" "web" {
  name = "web"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_iam_policy" "admin" {
  name = "admin"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}

resource "aws_ebs_volume" "data" {
  availability_zone = "ap-south-1a"
  size              = 20
}

resource "aws_db_instance" "app" {
  identifier          = "app"
  instance_class      = "db.t3.micro"
  storage_encrypted   = true
  publicly_accessible = true
}

resource "aws_vpc_security_group_ingress_rule" "rdp" {
  ip_protocol = "tcp"
  from_port   = 3389
  to_port     = 3389
  cidr_ipv4   = "0.0.0.0/0"
}
