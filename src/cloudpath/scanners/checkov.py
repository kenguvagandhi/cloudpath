"""Optional: run Checkov for extra findings. cloudpath works without it."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from ..models import Finding, Resource
from ..parsers.kubernetes import CLUSTER_SCOPED, WORKLOAD_KINDS

WORKLOADS = {f"k8s:{k}" for k in WORKLOAD_KINDS}

SEV = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}


def command() -> Optional[List[str]]:
    exe = shutil.which("checkov")
    if exe:
        return [exe]
    try:
        import checkov  # noqa: F401
        return [sys.executable, "-m", "checkov.main"]
    except ImportError:
        return None


def _resource_id(raw: str, by_alias: Dict[str, str], known: Dict[str, str]) -> str:
    # Terraform: "aws_s3_bucket.public_assets"; Kubernetes: "Deployment.default.web",
    # "ClusterRoleBinding.default.name", or Checkov's derived "Pod.shop.web.app-web".
    if raw in by_alias:
        return by_alias[raw]
    parts = raw.split(".")
    if len(parts) >= 3 and not raw.startswith(("aws_", "data.", "module.")):
        kind, ns, name = parts[0], parts[1], parts[2]
        if kind in CLUSTER_SCOPED:
            return f"k8s:{kind}/{name}"
        rid = f"k8s:{kind}/{ns}/{name}"
        if rid in known:
            return rid
        # Checkov reports containers of a Deployment as a synthetic Pod: map it back.
        for wid in known:
            if wid.endswith(f"/{ns}/{name}") and known[wid] in WORKLOADS:
                return wid
        return rid
    return raw


def run(root: Path, resources: List[Resource], timeout: int = 300) -> Tuple[List[Finding], Optional[str]]:
    cmd = command()
    if not cmd:
        return [], None
    known = {r.id: r.kind for r in resources}
    by_alias = {}
    for r in resources:
        if r.kind.startswith("k8s:"):
            parts = r.id[4:].split("/")
            if len(parts) == 2:
                by_alias[f"{parts[0]}.{parts[1]}"] = r.id
    try:
        proc = subprocess.run(
            cmd + ["-d", str(root), "-o", "json", "--quiet", "--compact", "--framework", "terraform", "kubernetes"],
            capture_output=True, text=True, timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return [], f"Checkov didn't finish ({type(exc).__name__}); showing cloudpath's own checks only."
    out = proc.stdout.strip()
    if not out:
        return [], None
    try:
        data = json.loads(out)
    except ValueError:
        return [], "Checkov's output couldn't be read; showing cloudpath's own checks only."
    reports = data if isinstance(data, list) else [data]
    findings: List[Finding] = []
    for rep in reports:
        for chk in ((rep or {}).get("results") or {}).get("failed_checks", []):
            line = (chk.get("file_line_range") or [1])[0]
            findings.append(Finding(
                check_id=chk.get("check_id", "CKV"),
                title=chk.get("check_name", "Checkov finding"),
                severity=SEV.get(str(chk.get("severity") or "").upper(), "medium"),
                resource=_resource_id(chk.get("resource", ""), by_alias, known),
                file=str(chk.get("file_path", "")).lstrip("/"),
                line=int(line or 1),
                source="checkov",
                detail=chk.get("guideline") or "",
            ))
    return findings, None
