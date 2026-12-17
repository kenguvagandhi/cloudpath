# Customer data. Private, but see compute.tf for who can read it.
resource "aws_s3_bucket" "customer_data" {
  bucket = "shop-customer-data"
  tags = {
    data_classification = "confidential"
  }
}

resource "aws_s3_bucket_public_access_block" "customer_data" {
  bucket                  = aws_s3_bucket.customer_data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Nightly exports of customer orders, shared with a partner "temporarily".
resource "aws_s3_bucket" "customer_exports" {
  bucket = "shop-customer-exports"
}

resource "aws_s3_bucket_policy" "customer_exports" {
  bucket = aws_s3_bucket.customer_exports.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "PartnerDownload"
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "${aws_s3_bucket.customer_exports.arn}/*"
    }]
  })
}

# Access logs. This one is configured safely.
resource "aws_s3_bucket" "logs" {
  bucket = "shop-access-logs"
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
