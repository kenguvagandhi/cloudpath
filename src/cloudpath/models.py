"""Data models shared by every part of cloudpath."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

SEVERITY_ORDER = ["low", "medium", "high", "critical"]

SEVERITY_WORDS = {
    "critical": "Critical: fix today",
    "high": "High: fix this week",
    "medium": "Medium: plan a fix",
    "low": "Low: good to fix",
}


def severity_rank(sev: str) -> int:
    try:
        return SEVERITY_ORDER.index(sev.lower())
    except ValueError:
        return 0


class Resource(BaseModel):
    """One thing defined in the user's files: a Terraform resource or a Kubernetes object."""

    id: str  # e.g. "aws_s3_bucket.customer_data" or "k8s:Deployment/default/web"
    kind: str  # e.g. "aws_s3_bucket" or "k8s:Deployment"
    name: str
    file: str  # path relative to the scanned folder
    line: int = 1
    end_line: Optional[int] = None
    attrs: Dict[str, Any] = Field(default_factory=dict)


class Finding(BaseModel):
    """A single misconfiguration on one resource."""

    check_id: str
    title: str
    severity: str = "medium"
    resource: str  # Resource.id it belongs to
    file: str
    line: int = 1
    source: str = "cloudpath"  # cloudpath | checkov | trivy
    detail: str = ""

    @property
    def key(self) -> str:
        return f"{self.source}:{self.check_id}:{self.resource}"


class Node(BaseModel):
    id: str
    kind: str
    label: str
    file: Optional[str] = None
    line: Optional[int] = None
    sink: bool = False
    sensitivity: float = 0.0  # 0..10, only for sinks


class Edge(BaseModel):
    src: str
    dst: str
    kind: str  # exposes | routes_to | runs_as | can_assume | can_access | escalates_to | escapes_to | bound_to | grants
    likelihood: float = 1.0
    attrs: Dict[str, Any] = Field(default_factory=dict)


class Fix(BaseModel):
    summary: str
    files: Dict[str, str] = Field(default_factory=dict)  # relative path -> new full content
    diff: str = ""
    validated: bool = False
    source: str = "built-in"  # built-in | ai
    manual_steps: List[str] = Field(default_factory=list)


class AttackPath(BaseModel):
    id: str
    pattern: str
    title: str
    severity: str
    score: float
    nodes: List[Node]
    edges: List[Edge]
    summary: str  # one-paragraph "why this matters"
    steps: List[str]  # plain-English attacker steps
    impact: str
    learn: str = ""  # longer "why is this dangerous" text (markdown-ish)
    findings: List[Finding] = Field(default_factory=list)
    fix: Optional[Fix] = None
    explained_by: str = "built-in"  # built-in | ai


class ScanResult(BaseModel):
    target: str
    resources: List[Resource]
    findings: List[Finding]
    paths: List[AttackPath]
    scanners_used: List[str]
    warnings: List[str] = Field(default_factory=list)

    def max_severity(self) -> Optional[str]:
        sevs = [p.severity for p in self.paths]
        if not sevs:
            return None
        return max(sevs, key=severity_rank)
