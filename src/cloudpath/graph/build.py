"""Turn parsed resources into a permission/reachability graph, plus cloudpath's own findings.

Graph nodes are things (the internet, servers, apps, roles, data). A directed edge A -> B means
"whoever controls A can reach or act as B". Attack paths are walks from the internet to valuable data.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

import networkx as nx

from ..models import Finding, Node, Resource
from ..parsers.kubernetes import WORKLOAD_KINDS, pod_labels, pod_spec
from ..parsers.terraform import as_list, block, blocks, refs, resolve_policy, truthy
from . import aws_iam
from .k8s_rbac import grants

INTERNET = "internet"
AWS_ADMIN = "sink:aws-account-admin"
K8S_ADMIN = "sink:k8s-cluster-admin"
K8S_NODE = "sink:k8s-node"
K8S_SECRETS = "sink:k8s-secrets"

OPEN_CIDRS = {"0.0.0.0/0", "::/0"}
SENSITIVE_WORDS = ("customer", "pii", "secret", "backup", "export", "payroll", "finance", "user", "private", "patient", "card")
PUBLIC_WORDS = ("static", "assets", "public", "website", "cdn")
DANGEROUS_HOST_PATHS = ("/", "/etc", "/root", "/var/run/docker.sock", "/var/run/containerd", "/var/lib/kubelet", "/proc", "/dev")

AWS_NOUNS = {
    "aws_security_group": "Firewall rule",
    "aws_instance": "Server",
    "aws_iam_role": "AWS role",
    "aws_s3_bucket": "Storage bucket",
    "aws_db_instance": "Database",
    "aws_secretsmanager_secret": "Stored secret",
}
K8S_NOUNS = {
    "Service": "Kubernetes service",
    "Ingress": "Website address",
    "ServiceAccount": "App identity",
    "ClusterRole": "Permission set",
    "Role": "Permission set",
}


def label_for(res: Resource) -> str:
    if res.kind.startswith("k8s:"):
        kind = res.kind[4:]
        if kind in WORKLOAD_KINDS:
            return f"App '{res.name}' ({kind})"
        if kind == "Ingress":
            hosts = [r.get("host") for r in (res.attrs.get("spec") or {}).get("rules") or [] if isinstance(r, dict) and r.get("host")]
            if hosts:
                return f"Website {', '.join(hosts)} (Ingress)"
        return f"{K8S_NOUNS.get(kind, kind)} '{res.name}' ({kind})"
    noun = AWS_NOUNS.get(res.kind, res.kind)
    shown = res.attrs.get("bucket") or res.attrs.get("identifier") or res.attrs.get("name") \
        or (res.attrs.get("tags") or {}).get("Name") or res.name
    tech = {"aws_security_group": "security group", "aws_instance": "EC2", "aws_iam_role": "IAM",
            "aws_s3_bucket": "S3", "aws_db_instance": "RDS", "aws_secretsmanager_secret": "Secrets Manager"}.get(res.kind, "")
    return f"{noun} '{shown}'" + (f" ({tech})" if tech else "")


def bucket_sensitivity(bucket: Resource) -> float:
    tags = {str(k).lower(): str(v).lower() for k, v in (bucket.attrs.get("tags") or {}).items()}
    name = str(bucket.attrs.get("bucket") or bucket.name).lower()
    if any(v in ("confidential", "restricted", "pii", "secret", "sensitive") for v in tags.values()):
        return 9.0
    if blocks(bucket.attrs.get("website")) or any(w in name for w in PUBLIC_WORDS):
        return 2.0
    if any(w in name for w in SENSITIVE_WORDS):
        return 9.0
    if "log" in name:
        return 5.0
    return 7.0


class Builder:
    def __init__(self, resources: List[Resource]):
        self.resources = resources
        self.index: Dict[str, Resource] = {r.id: r for r in resources}
        self.G = nx.DiGraph()
        self.findings: List[Finding] = []
        self.iam = aws_iam.IAM(resources)
        self.G.add_node(INTERNET, data=Node(id=INTERNET, kind="internet", label="Anyone on the internet"))

    # -- helpers ------------------------------------------------------------
    def of(self, kind: str) -> List[Resource]:
        return [r for r in self.resources if r.kind == kind]

    def node(self, res: Resource, sink: bool = False, sensitivity: float = 0.0) -> str:
        if res.id not in self.G:
            self.G.add_node(res.id, data=Node(id=res.id, kind=res.kind, label=label_for(res), file=res.file,
                                              line=res.line, sink=sink, sensitivity=sensitivity))
        return res.id

    def synthetic(self, nid: str, kind: str, label: str, sensitivity: float) -> str:
        if nid not in self.G:
            self.G.add_node(nid, data=Node(id=nid, kind=kind, label=label, sink=sensitivity > 0, sensitivity=sensitivity))
        return nid

    def edge(self, a: str, b: str, kind: str, likelihood: float = 1.0, **attrs: Any) -> None:
        self.G.add_edge(a, b, kind=kind, likelihood=likelihood, attrs=attrs)

    def find(self, check: str, title: str, sev: str, res: Resource, detail: str = "", line: Optional[int] = None) -> None:
        f = Finding(check_id=check, title=title, severity=sev, resource=res.id, file=res.file,
                    line=line or res.line, detail=detail)
        if not any(x.key == f.key for x in self.findings):
            self.findings.append(f)

    def referenced(self, value: Any, kind: str) -> Optional[Resource]:
        for ref in refs(value):
            if ref.startswith(kind + ".") and ref in self.index:
                return self.index[ref]
        for v in as_list(value):
            if isinstance(v, str):
                for r in self.of(kind):
                    if str(r.attrs.get("name", "")) == v or r.name == v:
                        return r
        return None

    def attached_to(self, kind: str, attr: str, target: Resource) -> List[Resource]:
        return [r for r in self.of(kind) if target.id in refs(r.attrs.get(attr))
                or str(r.attrs.get(attr)) in (target.name, str(target.attrs.get("bucket", "")))]

    # -- AWS ------------------------------------------------------------------
    def s3(self) -> None:
        account_block = any(truthy(r.attrs.get("block_public_policy")) or truthy(r.attrs.get("restrict_public_buckets"))
                            for r in self.of("aws_s3_account_public_access_block"))
        for b in self.of("aws_s3_bucket"):
            self.node(b, sink=True, sensitivity=bucket_sensitivity(b))
            pab = (self.attached_to("aws_s3_bucket_public_access_block", "bucket", b) or [None])[0]
            pab_attrs = pab.attrs if pab else {}
            policy_blocked = account_block or truthy(pab_attrs.get("block_public_policy")) or truthy(pab_attrs.get("restrict_public_buckets"))
            acl_blocked = account_block or truthy(pab_attrs.get("ignore_public_acls")) or truthy(pab_attrs.get("block_public_acls"))

            public: List[str] = []
            causes: List[str] = []
            policy_sources = [(p, p.attrs.get("policy")) for p in self.attached_to("aws_s3_bucket_policy", "bucket", b)]
            if b.attrs.get("policy"):
                policy_sources.append((b, b.attrs.get("policy")))
            for src, pol in policy_sources:
                acts = aws_iam.bucket_policy_public(resolve_policy(pol, self.index))
                if acts and not policy_blocked:
                    public += acts
                    causes.append(src.id)
            acls = [(b, b.attrs.get("acl"))] + [(a, a.attrs.get("acl")) for a in self.attached_to("aws_s3_bucket_acl", "bucket", b)]
            for src, acl in acls:
                if str(acl) in ("public-read", "public-read-write") and not acl_blocked:
                    public += aws_iam.S3_READ + (aws_iam.S3_WRITE if acl == "public-read-write" else [])
                    causes.append(src.id)
            if public:
                acts = sorted(set(public))
                self.edge(INTERNET, b.id, "exposes", 1.0, actions=acts, cause=causes, bucket=b.id,
                          access_block=pab.id if pab else None)
                for c in causes:
                    self.find("CP-S3-PUBLIC", "Storage bucket can be read by anyone on the internet", "critical",
                              self.index[c], f"Public actions: {', '.join(acts)}")

    def security_groups(self) -> Dict[str, List[str]]:
        open_ports: Dict[str, List[str]] = {}

        def add(sg: Resource, rule: Dict[str, Any], src: Resource) -> None:
            cidrs = set(as_list(rule.get("cidr_blocks"))) | set(as_list(rule.get("ipv6_cidr_blocks"))) | set(as_list(rule.get("cidr_ipv4")))
            if not cidrs & OPEN_CIDRS:
                return
            lo, hi = rule.get("from_port", 0), rule.get("to_port", 65535)
            port = "all ports" if str(rule.get("protocol")) == "-1" or (str(lo) == "0" and str(hi) in ("0", "65535")) \
                else (f"port {lo}" if str(lo) == str(hi) else f"ports {lo}-{hi}")
            open_ports.setdefault(sg.id, []).append(port)
            risky = port == "all ports" or any(str(p) in ("22", "3389", "3306", "5432", "6379", "27017") for p in (lo, hi))
            self.find("CP-SG-OPEN", f"Firewall allows anyone on the internet ({port})", "high" if risky else "low", src)

        for sg in self.of("aws_security_group"):
            for rule in blocks(sg.attrs.get("ingress")):
                add(sg, rule, sg)
        for r in self.of("aws_security_group_rule"):
            if r.attrs.get("type") == "ingress":
                sg = self.referenced(r.attrs.get("security_group_id"), "aws_security_group")
                if sg:
                    add(sg, r.attrs, r)
        for r in self.of("aws_vpc_security_group_ingress_rule"):
            sg = self.referenced(r.attrs.get("security_group_id"), "aws_security_group")
            if sg:
                add(sg, {**r.attrs, "from_port": r.attrs.get("from_port", 0), "to_port": r.attrs.get("to_port", 65535)}, r)
        for sg_id, ports in open_ports.items():
            self.node(self.index[sg_id])
            self.edge(INTERNET, sg_id, "exposes", 1.0, ports=sorted(set(ports)), cause=[sg_id])
        return open_ports

    def instances(self, open_sgs: Dict[str, List[str]]) -> None:
        eips = [r for r in self.of("aws_eip")]
        for inst in self.of("aws_instance"):
            mo = block(inst.attrs.get("metadata_options"))
            imds_v1 = str(mo.get("http_tokens", "optional")) != "required" and str(mo.get("http_endpoint", "enabled")) != "disabled"
            profile = self.referenced(inst.attrs.get("iam_instance_profile"), "aws_iam_instance_profile")
            role = self.referenced(profile.attrs.get("role"), "aws_iam_role") if profile else None
            if imds_v1:
                self.find("CP-EC2-IMDSV1", "Server allows the old metadata service (IMDSv1), which leaks its credentials via SSRF",
                          "high" if role else "medium", inst)
            public = truthy(inst.attrs.get("associate_public_ip_address")) or any(inst.id in refs(e.attrs.get("instance")) for e in eips)
            sgs = [s for s in refs(inst.attrs.get("vpc_security_group_ids")) + refs(inst.attrs.get("security_groups")) if s in open_sgs]
            if public and sgs:
                self.node(inst)
                for sg in sgs:
                    self.edge(sg, inst.id, "routes_to", 1.0)
            if role and imds_v1:
                self.node(inst)
                self.node(role)
                self.edge(inst.id, role.id, "runs_as", 0.9, imds_v1=True, cause=[inst.id], via=profile.id if profile else None)

    def roles(self) -> None:
        buckets = self.of("aws_s3_bucket")
        secrets = self.of("aws_secretsmanager_secret")
        for role in self.iam.roles:
            esc = self.iam.escalation(role)
            if esc:
                how, actions, srcs = esc
                self.node(role)
                self.synthetic(AWS_ADMIN, "aws-admin", "Full control of your AWS account", 10.0)
                self.edge(role.id, AWS_ADMIN, "escalates_to", 0.9, how=how, actions=actions, cause=[s.id for s in srcs])
                for s in srcs:
                    self.find("CP-IAM-PRIVESC", "Role can turn itself into an administrator", "high", s,
                              f"Allowed: {', '.join(actions)}")
            for st, src in self.iam.wildcard_statements(role):
                acts = ", ".join(str(a) for a in as_list(st.get("Action")))
                self.find("CP-IAM-WILDCARD", f"Role has wildcard permissions ({acts})", "medium", src)
            if self.iam.publicly_assumable(role):
                self.node(role)
                self.edge(INTERNET, role.id, "can_assume", 1.0, public=True, cause=[role.id])
                self.find("CP-IAM-PUBLIC-TRUST", "Any AWS account in the world can take over this role", "critical", role)
            for b in buckets:
                acts, srcs = self.iam.allowed(role, aws_iam.S3_READ + aws_iam.S3_WRITE, b.id, aws_iam.bucket_arns(b))
                if acts:
                    self.node(role)
                    self.edge(role.id, b.id, "can_access", 1.0, actions=sorted(acts), cause=[s.id for s in srcs])
            for s in secrets:
                acts, srcs = self.iam.allowed(role, aws_iam.SECRET_READ, s.id, [f"arn:aws:secretsmanager:*:*:secret:{s.attrs.get('name', s.name)}*"])
                if acts:
                    self.node(role)
                    self.node(s, sink=True, sensitivity=9.0)
                    self.edge(role.id, s.id, "can_access", 1.0, actions=sorted(acts), cause=[x.id for x in srcs])

    def databases(self) -> None:
        for db in self.of("aws_db_instance"):
            if truthy(db.attrs.get("publicly_accessible")):
                self.node(db, sink=True, sensitivity=9.0)
                self.edge(INTERNET, db.id, "exposes", 0.8, ports=["database port"], cause=[db.id])
                self.find("CP-RDS-PUBLIC", "Database is reachable from the internet", "high", db)

    # -- Kubernetes ------------------------------------------------------------
    def kubernetes(self) -> None:
        k8s = [r for r in self.resources if r.kind.startswith("k8s:")]
        if not k8s:
            return
        workloads = [r for r in k8s if r.kind[4:] in WORKLOAD_KINDS]
        services = [r for r in k8s if r.kind == "k8s:Service"]

        def ns(r: Resource) -> str:
            return (r.attrs.get("metadata") or {}).get("namespace") or "default"

        for svc in services:
            spec = svc.attrs.get("spec") or {}
            selector = spec.get("selector") or {}
            targets = [w for w in workloads if ns(w) == ns(svc) and selector
                       and all(pod_labels(w.attrs).get(k) == v for k, v in selector.items())]
            for w in targets:
                self.node(svc)
                self.node(w)
                self.edge(svc.id, w.id, "routes_to", 1.0)
            if spec.get("type") in ("LoadBalancer", "NodePort") and targets:
                ports = [f"port {p.get('port')}" for p in spec.get("ports") or [] if isinstance(p, dict)]
                self.edge(INTERNET, svc.id, "exposes", 1.0, ports=ports, cause=[svc.id], public_service=True)

        for ing in [r for r in k8s if r.kind == "k8s:Ingress"]:
            spec = ing.attrs.get("spec") or {}
            names = []
            dflt = ((spec.get("defaultBackend") or {}).get("service") or {}).get("name")
            if dflt:
                names.append(dflt)
            for rule in spec.get("rules") or []:
                for p in ((rule or {}).get("http") or {}).get("paths") or []:
                    n = (((p or {}).get("backend") or {}).get("service") or {}).get("name") or ((p or {}).get("backend") or {}).get("serviceName")
                    if n:
                        names.append(n)
            for n in names:
                sid = f"k8s:Service/{ns(ing)}/{n}"
                if sid in self.G:
                    self.node(ing)
                    self.edge(INTERNET, ing.id, "exposes", 1.0, hosts=[r.get("host") for r in spec.get("rules") or [] if isinstance(r, dict) and r.get("host")], cause=[ing.id])
                    self.edge(ing.id, sid, "routes_to", 1.0)

        sa_index = {r.id: r for r in k8s if r.kind == "k8s:ServiceAccount"}
        for w in workloads:
            spec = pod_spec(w.attrs)
            self.workload_escape(w, spec)
            sa_name = spec.get("serviceAccountName") or spec.get("serviceAccount") or "default"
            sa_id = f"k8s:ServiceAccount/{ns(w)}/{sa_name}"
            sa_res = sa_index.get(sa_id)
            automount = spec.get("automountServiceAccountToken")
            if automount is None and sa_res is not None:
                automount = sa_res.attrs.get("automountServiceAccountToken")
            if automount is False:
                continue
            self.node(w)
            if sa_res:
                self.node(sa_res)
            else:
                self.synthetic(sa_id, "k8s:ServiceAccount", f"App identity '{sa_name}' (ServiceAccount)", 0.0)
            self.edge(w.id, sa_id, "runs_as", 0.8, cause=[w.id])

        for sa in sa_index.values():
            arn = ((sa.attrs.get("metadata") or {}).get("annotations") or {}).get("eks.amazonaws.com/role-arn")
            if not arn:
                continue
            role_name = str(arn).rsplit("/", 1)[-1]
            role = next((r for r in self.iam.roles if str(r.attrs.get("name", "")) == role_name or r.name == role_name), None)
            if not role:
                continue
            trusted = self.iam.trusts_service_account(role, ns(sa), sa.name)
            if trusted is False:
                continue
            self.node(sa)
            self.node(role)
            self.edge(sa.id, role.id, "can_assume", 1.0, irsa=True, cause=[sa.id, role.id])

        for g in grants(k8s):
            if not (g.can_read_secrets or g.is_admin):
                continue
            if g.service_account not in self.G:
                self.synthetic(g.service_account, "k8s:ServiceAccount",
                               f"App identity '{g.service_account.rsplit('/', 1)[-1]}' (ServiceAccount)", 0.0)
            if g.role_id in self.index:
                role_node = self.node(self.index[g.role_id])
            else:
                role_node = self.synthetic(g.role_id, "k8s:ClusterRole", f"Built-in permission set '{g.role_name}' (ClusterRole)", 0.0)
            self.edge(g.service_account, role_node, "bound_to", 1.0, binding=g.binding.id, cluster_wide=g.cluster_wide,
                      cause=[g.binding.id])
            if g.is_admin and g.cluster_wide:
                self.synthetic(K8S_ADMIN, "k8s-admin", "Full control of the Kubernetes cluster", 10.0)
                self.edge(role_node, K8S_ADMIN, "grants", 1.0, what="admin", cause=[g.role_id, g.binding.id])
                self.find("CP-K8S-ADMIN-RBAC", "App identity has cluster-admin rights", "critical", g.binding)
            else:
                if g.cluster_wide:
                    sink = self.synthetic(K8S_SECRETS, "k8s-secrets", "Every password and key stored in Kubernetes (all namespaces)", 9.0)
                else:
                    sink = self.synthetic(f"{K8S_SECRETS}/{g.namespace}", "k8s-secrets",
                                          f"Passwords and keys stored in Kubernetes namespace '{g.namespace}'", 8.0)
                self.edge(role_node, sink, "grants", 1.0, what="secrets", cause=[g.role_id, g.binding.id])
                target = self.index.get(g.role_id, g.binding)
                self.find("CP-K8S-SECRETS-RBAC",
                          "App identity can read Kubernetes secrets" + (" in every namespace" if g.cluster_wide else ""),
                          "high" if g.cluster_wide else "medium", target)

    def workload_escape(self, w: Resource, spec: Dict[str, Any]) -> None:
        reasons: List[str] = []
        containers = [c for c in (spec.get("containers") or []) + (spec.get("initContainers") or []) if isinstance(c, dict)]
        for c in containers:
            sc = c.get("securityContext") or {}
            if sc.get("privileged") is True:
                reasons.append(f"container '{c.get('name')}' runs in privileged mode")
            caps = [str(x).upper() for x in ((sc.get("capabilities") or {}).get("add") or [])]
            if {"SYS_ADMIN", "ALL"} & set(caps):
                reasons.append(f"container '{c.get('name')}' has the SYS_ADMIN capability")
        if spec.get("hostPID") is True:
            reasons.append("it shares the host's process list (hostPID)")
        for v in spec.get("volumes") or []:
            hp = ((v or {}).get("hostPath") or {}).get("path")
            if hp and (hp.rstrip("/") or "/") in DANGEROUS_HOST_PATHS:
                reasons.append(f"it mounts the host folder '{hp}'")
        if not reasons:
            return
        self.node(w)
        self.synthetic(K8S_NODE, "k8s-node", "The Kubernetes worker machine (and every app running on it)", 9.0)
        self.edge(w.id, K8S_NODE, "escapes_to", 0.8, reasons=reasons, cause=[w.id])
        self.find("CP-K8S-ESCAPE", "Container can break out to the host machine", "high", w, "; ".join(reasons))

    def build(self) -> Tuple[nx.DiGraph, List[Finding]]:
        self.s3()
        open_sgs = self.security_groups()
        self.instances(open_sgs)
        self.roles()
        self.databases()
        self.kubernetes()
        return self.G, self.findings


def build(resources: List[Resource]) -> Tuple[nx.DiGraph, List[Finding]]:
    return Builder(resources).build()
