"""A small, offline evaluator for AWS IAM policies written in Terraform."""

from __future__ import annotations

from fnmatch import fnmatchcase
from typing import Any, Dict, List, Optional, Set, Tuple

from ..models import Resource
from ..parsers.terraform import as_list, block, blocks, refs, resolve_policy, statements

# AWS managed policies people commonly attach, reduced to what matters for attack paths.
MANAGED = {
    "AdministratorAccess": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
    "PowerUserAccess": [{"Effect": "Allow", "NotAction": ["iam:*", "organizations:*", "account:*"], "Resource": "*"}],
    "IAMFullAccess": [{"Effect": "Allow", "Action": "iam:*", "Resource": "*"}],
    "AmazonS3FullAccess": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}],
    "AmazonS3ReadOnlyAccess": [{"Effect": "Allow", "Action": ["s3:Get*", "s3:List*"], "Resource": "*"}],
    "SecretsManagerReadWrite": [{"Effect": "Allow", "Action": "secretsmanager:*", "Resource": "*"}],
    "ReadOnlyAccess": [{"Effect": "Allow", "Action": ["s3:Get*", "s3:List*", "secretsmanager:Describe*"], "Resource": "*"}],
}

S3_READ = ["s3:GetObject"]
S3_WRITE = ["s3:PutObject", "s3:DeleteObject"]
SECRET_READ = ["secretsmanager:GetSecretValue"]

# Permission combinations that let someone make themselves an administrator.
# Each entry: (actions that must ALL be allowed, plain-English explanation).
ESCALATIONS: List[Tuple[List[str], str]] = [
    (["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"],
     "create a new Lambda function, attach any role to it (including an admin role) and run it"),
    (["iam:PassRole", "ec2:RunInstances"],
     "start a new server with any role attached (including an admin role) and use that role"),
    (["iam:PassRole", "cloudformation:CreateStack"],
     "deploy a CloudFormation stack that runs with any role, including an admin role"),
    (["iam:PassRole", "glue:CreateDevEndpoint"],
     "create a Glue endpoint that runs with any role, including an admin role"),
    (["iam:CreatePolicyVersion"], "rewrite an existing permission policy to grant itself admin"),
    (["iam:AttachRolePolicy"], "attach the AdministratorAccess policy to a role"),
    (["iam:PutRolePolicy"], "write a new admin policy onto a role"),
    (["iam:AttachUserPolicy"], "attach the AdministratorAccess policy to a user"),
    (["iam:PutUserPolicy"], "write a new admin policy onto a user"),
    (["iam:CreateAccessKey"], "create login keys for other users, including admins"),
    (["iam:UpdateAssumeRolePolicy"], "let itself take over any role, including admin roles"),
]


def _match_action(pattern: str, action: str) -> bool:
    return fnmatchcase(action.lower(), str(pattern).lower())


def _match_resource(pattern: str, target_ref: Optional[str], target_arns: List[str]) -> bool:
    p = str(pattern)
    if p == "*":
        return True
    if target_ref and target_ref in p:
        return True
    return any(fnmatchcase(arn, p) for arn in target_arns)


def _statement_allows(st: Dict[str, Any], action: str, target_ref: Optional[str], target_arns: List[str]) -> bool:
    if "Action" in st:
        if not any(_match_action(a, action) for a in as_list(st.get("Action"))):
            return False
    elif "NotAction" in st:
        if any(_match_action(a, action) for a in as_list(st.get("NotAction"))):
            return False
    else:
        return False
    res = as_list(st.get("Resource")) or ["*"]
    return any(_match_resource(r, target_ref, target_arns) for r in res)


class IAM:
    """Resolves which policies apply to each role and what they allow."""

    def __init__(self, resources: List[Resource]):
        self.index = {r.id: r for r in resources}
        self.roles = [r for r in resources if r.kind == "aws_iam_role"]
        self._cache: Dict[str, List[Tuple[Dict[str, Any], Resource]]] = {}

    # -- which statements apply to a role --------------------------------------
    def _role_matches(self, role: Resource, value: Any) -> bool:
        if role.id in refs(value):
            return True
        names = {role.name, str(role.attrs.get("name", ""))}
        return any(str(v) in names for v in as_list(value) if isinstance(v, str))

    def _managed(self, arn: str) -> List[Dict[str, Any]]:
        name = str(arn).rsplit("/", 1)[-1]
        return MANAGED.get(name, [])

    def role_statements(self, role: Resource) -> List[Tuple[Dict[str, Any], Resource]]:
        """(statement, resource that defined it) for every statement that applies to the role."""
        if role.id in self._cache:
            return self._cache[role.id]
        out: List[Tuple[Dict[str, Any], Resource]] = []
        for ip in blocks(role.attrs.get("inline_policy")):
            for st in statements(resolve_policy(ip.get("policy"), self.index)):
                out.append((st, role))
        for arn in as_list(role.attrs.get("managed_policy_arns")):
            for st in self._managed(arn):
                out.append((st, role))
        for r in self.index.values():
            if r.kind == "aws_iam_role_policy" and self._role_matches(role, r.attrs.get("role")):
                for st in statements(resolve_policy(r.attrs.get("policy"), self.index)):
                    out.append((st, r))
            elif r.kind in ("aws_iam_role_policy_attachment", "aws_iam_policy_attachment"):
                target = r.attrs.get("role") if r.kind == "aws_iam_role_policy_attachment" else r.attrs.get("roles")
                if not self._role_matches(role, target):
                    continue
                parg = r.attrs.get("policy_arn")
                pol_refs = [x for x in refs(parg) if x.startswith("aws_iam_policy.")]
                if pol_refs and pol_refs[0] in self.index:
                    pol = self.index[pol_refs[0]]
                    for st in statements(resolve_policy(pol.attrs.get("policy"), self.index)):
                        out.append((st, pol))
                else:
                    for st in self._managed(str(parg)):
                        out.append((st, r))
        self._cache[role.id] = out
        return out

    # -- questions we ask about a role ----------------------------------------
    def allowed(self, role: Resource, actions: List[str], target_ref: Optional[str] = None,
                target_arns: Optional[List[str]] = None) -> Tuple[Set[str], List[Resource]]:
        """Which of `actions` the role may perform on the target, and which resources granted them."""
        arns = target_arns or []
        allowed: Set[str] = set()
        denied: Set[str] = set()
        sources: List[Resource] = []
        for st, src in self.role_statements(role):
            for a in actions:
                if _statement_allows(st, a, target_ref, arns):
                    if str(st.get("Effect", "Allow")).lower() == "deny":
                        denied.add(a)
                    else:
                        allowed.add(a)
                        if src not in sources:
                            sources.append(src)
        return allowed - denied, sources

    def escalation(self, role: Resource) -> Optional[Tuple[str, List[str], List[Resource]]]:
        """If the role can make itself admin, return (how, actions, defining resources)."""
        ok, src = self.allowed(role, ["*"])
        if "*" in ok:
            return ("do anything in the AWS account (it has full admin permissions)", ["*"], src)
        ok, src = self.allowed(role, ["iam:*"])
        if "iam:*" in ok:
            return ("change any permission in the account, including making itself admin", ["iam:*"], src)
        for needed, how in ESCALATIONS:
            ok, src = self.allowed(role, needed)
            if set(needed) <= ok:
                return (how, needed, src)
        return None

    def wildcard_statements(self, role: Resource) -> List[Tuple[Dict[str, Any], Resource]]:
        out = []
        for st, src in self.role_statements(role):
            if str(st.get("Effect", "Allow")).lower() != "allow":
                continue
            acts = [str(a) for a in as_list(st.get("Action"))]
            if any(a == "*" or a.endswith(":*") for a in acts):
                out.append((st, src))
        return out

    # -- trust policies --------------------------------------------------------
    def trust(self, role: Resource) -> List[Dict[str, Any]]:
        return statements(resolve_policy(role.attrs.get("assume_role_policy"), self.index))

    def publicly_assumable(self, role: Resource) -> bool:
        for st in self.trust(role):
            if str(st.get("Effect", "Allow")).lower() != "allow" or st.get("Condition"):
                continue
            p = st.get("Principal")
            if p == "*" or (isinstance(p, dict) and "*" in as_list(p.get("AWS"))):
                return True
        return False

    def trusts_service_account(self, role: Resource, namespace: str, sa: str) -> Optional[bool]:
        """True/False if the trust policy clearly allows/denies this K8s service account; None if unknown."""
        sts = self.trust(role)
        if not sts:
            return None
        subject = f"system:serviceaccount:{namespace}:{sa}"
        for st in sts:
            p = st.get("Principal")
            if not (isinstance(p, dict) and p.get("Federated")):
                continue
            conds = st.get("Condition") or {}
            subs: List[str] = []
            for _test, kv in conds.items():
                if isinstance(kv, dict):
                    for k, v in kv.items():
                        if str(k).endswith(":sub"):
                            subs += [str(x) for x in as_list(v)]
            if not subs or any(fnmatchcase(subject, s) for s in subs):
                return True
        return False


def bucket_arns(bucket: Resource) -> List[str]:
    name = str(bucket.attrs.get("bucket") or bucket.name)
    return [f"arn:aws:s3:::{name}", f"arn:aws:s3:::{name}/*", f"arn:aws:s3:::{name}/x"]


def bucket_policy_public(policy: Optional[Dict[str, Any]]) -> List[str]:
    """Actions a bucket policy grants to everyone on the internet."""
    granted: List[str] = []
    for st in statements(policy):
        if str(st.get("Effect", "Allow")).lower() != "allow" or st.get("Condition"):
            continue
        p = st.get("Principal")
        if not (p == "*" or (isinstance(p, dict) and "*" in as_list(p.get("AWS")))):
            continue
        for a in S3_READ + S3_WRITE:
            if any(_match_action(x, a) for x in as_list(st.get("Action"))):
                granted.append(a)
    return granted


__all__ = ["IAM", "bucket_arns", "bucket_policy_public", "S3_READ", "S3_WRITE", "SECRET_READ", "block"]
