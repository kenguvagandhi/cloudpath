from pathlib import Path

from cloudpath.graph.aws_iam import IAM
from cloudpath.parsers import terraform

from .conftest import write

ROLE = '''
resource "aws_iam_role" "r" {
  name = "r"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}
'''


def iam_for(tmp_path: Path, policy_tf: str):
    write(tmp_path, "main.tf", ROLE + policy_tf)
    res, warnings = terraform.parse_dir(tmp_path)
    assert warnings == []
    return IAM(res), next(r for r in res if r.id == "aws_iam_role.r")


def inline(action: str, resource: str = '"*"') -> str:
    return f'''
resource "aws_iam_role_policy" "p" {{
  role = aws_iam_role.r.id
  policy = jsonencode({{
    Version = "2012-10-17"
    Statement = [{{ Effect = "Allow", Action = {action}, Resource = {resource} }}]
  }})
}}
'''


def test_wildcard_action_matches(tmp_path):
    iam, role = iam_for(tmp_path, inline('"s3:*"'))
    ok, _ = iam.allowed(role, ["s3:GetObject", "s3:DeleteObject", "iam:PassRole"])
    assert ok == {"s3:GetObject", "s3:DeleteObject"}


def test_prefix_wildcard(tmp_path):
    iam, role = iam_for(tmp_path, inline('["s3:Get*"]'))
    ok, _ = iam.allowed(role, ["s3:GetObject", "s3:PutObject"])
    assert ok == {"s3:GetObject"}


def test_admin_is_escalation(tmp_path):
    iam, role = iam_for(tmp_path, inline('"*"'))
    assert iam.escalation(role) is not None


def test_passrole_combo_is_escalation(tmp_path):
    iam, role = iam_for(tmp_path, inline('["iam:PassRole", "ec2:RunInstances"]'))
    _how, actions, _src = iam.escalation(role)
    assert "iam:PassRole" in actions


def test_scoped_passrole_is_not_escalation(tmp_path):
    iam, role = iam_for(tmp_path, inline('["iam:PassRole", "ec2:RunInstances"]',
                                         '"arn:aws:iam::123456789012:role/app-worker"'))
    assert iam.escalation(role) is None


def test_deny_overrides_allow(tmp_path):
    tf = '''
resource "aws_iam_role_policy" "p" {
  role = aws_iam_role.r.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "s3:*", Resource = "*" },
      { Effect = "Deny", Action = "s3:DeleteObject", Resource = "*" },
    ]
  })
}
'''
    iam, role = iam_for(tmp_path, tf)
    ok, _ = iam.allowed(role, ["s3:GetObject", "s3:DeleteObject"])
    assert ok == {"s3:GetObject"}


def test_managed_policy_attachment(tmp_path):
    tf = '''
resource "aws_iam_role_policy_attachment" "a" {
  role       = aws_iam_role.r.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
'''
    iam, role = iam_for(tmp_path, tf)
    assert iam.escalation(role) is not None


def test_policy_document_data_source_and_heredoc(tmp_path):
    tf = '''
data "aws_iam_policy_document" "d" {
  statement {
    actions   = ["iam:AttachRolePolicy"]
    resources = ["*"]
  }
}
resource "aws_iam_policy" "pol" {
  policy = data.aws_iam_policy_document.d.json
}
resource "aws_iam_role_policy_attachment" "a" {
  role       = aws_iam_role.r.name
  policy_arn = aws_iam_policy.pol.arn
}
resource "aws_iam_role_policy" "h" {
  role   = aws_iam_role.r.id
  policy = <<POLICY
{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}
POLICY
}
'''
    iam, role = iam_for(tmp_path, tf)
    assert iam.escalation(role) is not None
    ok, _ = iam.allowed(role, ["s3:GetObject"])
    assert ok == {"s3:GetObject"}
