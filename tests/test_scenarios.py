"""Small end-to-end scenarios: things that should and should not be flagged."""

from pathlib import Path

import pytest

from cloudpath.engine import CloudpathError, scan

from .conftest import write


def patterns(root: Path):
    return sorted(p.pattern for p in scan(root, extra_scanners=False).paths)


def test_public_acl_bucket(tmp_path):
    write(tmp_path, "s3.tf", 'resource "aws_s3_bucket" "b" {\n  bucket = "payroll-data"\n  acl = "public-read"\n}\n')
    assert patterns(tmp_path) == ["public-data-bucket"]


def test_public_access_block_neutralizes_public_policy(tmp_path):
    write(tmp_path, "s3.tf", '''
resource "aws_s3_bucket" "b" { bucket = "x" }
resource "aws_s3_bucket_policy" "p" {
  bucket = aws_s3_bucket.b.id
  policy = jsonencode({ Statement = [{ Effect = "Allow", Principal = "*", Action = "s3:GetObject", Resource = "*" }] })
}
resource "aws_s3_account_public_access_block" "all" {
  block_public_policy     = true
  restrict_public_buckets = true
}
''')
    assert patterns(tmp_path) == []


def test_imdsv2_server_is_not_a_path(tmp_path):
    write(tmp_path, "ec2.tf", '''
resource "aws_security_group" "sg" {
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_iam_role" "r" { name = "r" }
resource "aws_iam_role_policy" "p" {
  role   = aws_iam_role.r.id
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "s3:*", Resource = "*" }] })
}
resource "aws_s3_bucket" "b" { bucket = "customer-data" }
resource "aws_iam_instance_profile" "ip" { role = aws_iam_role.r.name }
resource "aws_instance" "i" {
  associate_public_ip_address = true
  vpc_security_group_ids      = [aws_security_group.sg.id]
  iam_instance_profile        = aws_iam_instance_profile.ip.name
  metadata_options {
    http_tokens = "required"
  }
}
''')
    assert patterns(tmp_path) == []


def test_publicly_assumable_role(tmp_path):
    write(tmp_path, "iam.tf", '''
resource "aws_iam_role" "r" {
  name = "open"
  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", Principal = { AWS = "*" }, Action = "sts:AssumeRole" }] })
}
resource "aws_iam_role_policy" "p" {
  role   = aws_iam_role.r.id
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "*" }] })
}
resource "aws_s3_bucket" "b" { bucket = "backups" }
''')
    assert patterns(tmp_path) == ["public-role-takeover"]


def test_public_database(tmp_path):
    write(tmp_path, "db.tf", 'resource "aws_db_instance" "d" {\n  identifier = "orders"\n  publicly_accessible = true\n}\n')
    assert patterns(tmp_path) == ["public-database"]


def test_internal_privileged_pod_is_not_reachable(tmp_path):
    write(tmp_path, "k8s/pod.yaml", '''
apiVersion: v1
kind: Pod
metadata:
  name: agent
spec:
  containers:
    - name: a
      image: x
      securityContext:
        privileged: true
''')
    result = scan(tmp_path, extra_scanners=False)
    assert result.paths == []  # not exposed to the internet...
    assert any(f.check_id == "CP-K8S-ESCAPE" for f in result.findings)  # ...but still reported


def test_cluster_admin_binding(tmp_path):
    write(tmp_path, "k8s/app.yaml", '''
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: prod}
spec:
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      containers: [{name: web, image: web}]
---
apiVersion: v1
kind: Service
metadata: {name: web, namespace: prod}
spec:
  type: LoadBalancer
  selector: {app: web}
  ports: [{port: 80}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: oops}
subjects: [{kind: ServiceAccount, name: default, namespace: prod}]
roleRef: {kind: ClusterRole, name: cluster-admin, apiGroup: rbac.authorization.k8s.io}
''')
    assert patterns(tmp_path) == ["k8s-cluster-admin"]


def test_broken_file_is_skipped_with_a_note(tmp_path):
    write(tmp_path, "bad.tf", 'resource "aws_s3_bucket" "b" {\n  bucket = \n')
    write(tmp_path, "ok.tf", 'resource "aws_s3_bucket" "c" { bucket = "c" }\n')
    result = scan(tmp_path, extra_scanners=False)
    assert any("bad.tf" in w for w in result.warnings)


def test_friendly_errors(tmp_path):
    with pytest.raises(CloudpathError) as e:
        scan(tmp_path / "missing")
    assert e.value.hint
    with pytest.raises(CloudpathError):
        scan(tmp_path)  # empty folder
