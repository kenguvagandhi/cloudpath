"""Work out what each Kubernetes service account is allowed to do."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from ..models import Resource

BUILTIN_CLUSTER_ROLES = {
    "cluster-admin": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}],
    "admin": [{"apiGroups": [""], "resources": ["secrets", "pods", "pods/exec"], "verbs": ["*"]}],
    "edit": [{"apiGroups": [""], "resources": ["secrets", "pods", "pods/exec"], "verbs": ["*"]}],
}

READ_VERBS = {"get", "list", "watch", "*"}


@dataclass
class Grant:
    service_account: str  # Resource id of the SA (may be synthetic)
    role_id: str  # Resource id of the Role/ClusterRole, or "builtin:<name>"
    role_name: str
    binding: Resource
    cluster_wide: bool
    namespace: Optional[str]
    can_read_secrets: bool
    is_admin: bool


def _rules_for(kind: str, name: str, namespace: Optional[str], index: Dict[str, Resource]):
    if kind == "ClusterRole":
        rid = f"k8s:ClusterRole/{name}"
        if rid in index:
            return rid, index[rid].attrs.get("rules") or []
        if name in BUILTIN_CLUSTER_ROLES:
            return f"builtin:{name}", BUILTIN_CLUSTER_ROLES[name]
        return None, []
    rid = f"k8s:Role/{namespace or 'default'}/{name}"
    if rid in index:
        return rid, index[rid].attrs.get("rules") or []
    return None, []


def _lower(values: Any) -> List[str]:
    return [str(v).lower() for v in (values or [])]


def analyze_rules(rules: List[Dict[str, Any]]) -> Dict[str, bool]:
    secrets = admin = False
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        res, verbs, groups = _lower(rule.get("resources")), _lower(rule.get("verbs")), _lower(rule.get("apiGroups"))
        if ("secrets" in res or "*" in res) and READ_VERBS & set(verbs):
            secrets = True
        if "*" in res and "*" in verbs and ("*" in groups):
            admin = True
        if {"escalate", "bind", "impersonate"} & set(verbs):
            admin = True
    return {"secrets": secrets or admin, "admin": admin}


def grants(resources: List[Resource]) -> List[Grant]:
    index = {r.id: r for r in resources}
    out: List[Grant] = []
    for b in resources:
        if b.kind not in ("k8s:RoleBinding", "k8s:ClusterRoleBinding"):
            continue
        cluster_wide = b.kind == "k8s:ClusterRoleBinding"
        b_ns = (b.attrs.get("metadata") or {}).get("namespace")
        ref = b.attrs.get("roleRef") or {}
        role_id, rules = _rules_for(str(ref.get("kind")), str(ref.get("name")), b_ns, index)
        if not role_id:
            continue
        caps = analyze_rules(rules)
        for subj in b.attrs.get("subjects") or []:
            if not isinstance(subj, dict) or subj.get("kind") != "ServiceAccount":
                continue
            ns = subj.get("namespace") or b_ns or "default"
            out.append(Grant(
                service_account=f"k8s:ServiceAccount/{ns}/{subj.get('name')}",
                role_id=role_id,
                role_name=str(ref.get("name")),
                binding=b,
                cluster_wide=cluster_wide,
                namespace=None if cluster_wide else b_ns,
                can_read_secrets=caps["secrets"],
                is_admin=caps["admin"],
            ))
    return out
