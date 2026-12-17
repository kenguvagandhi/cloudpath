"""Read Kubernetes YAML manifests into Resource objects."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

from ..models import Resource
from .terraform import iter_files

WORKLOAD_KINDS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"}
CLUSTER_SCOPED = {"ClusterRole", "ClusterRoleBinding", "Namespace", "Node", "PersistentVolume"}


def k8s_id(kind: str, name: str, namespace: Optional[str]) -> str:
    if kind in CLUSTER_SCOPED:
        return f"k8s:{kind}/{name}"
    return f"k8s:{kind}/{namespace or 'default'}/{name}"


def pod_spec(obj: Dict[str, Any]) -> Dict[str, Any]:
    """Find the pod spec inside any workload kind."""
    kind = obj.get("kind")
    spec = obj.get("spec") or {}
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        return (((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec") or {}
    return ((spec.get("template") or {}).get("spec")) or {}


def pod_labels(obj: Dict[str, Any]) -> Dict[str, str]:
    if obj.get("kind") == "Pod":
        return (obj.get("metadata") or {}).get("labels") or {}
    return (((obj.get("spec") or {}).get("template") or {}).get("metadata") or {}).get("labels") or {}


def _doc_spans(lines: List[str]) -> List[Tuple[int, int]]:
    """1-based (start, end) line spans of each YAML document in a file."""
    spans = []
    start = 1
    for i, line in enumerate(lines, start=1):
        if re.match(r"^---\s*$", line):
            spans.append((start, i - 1))
            start = i + 1
    spans.append((start, len(lines)))
    return spans


def parse_file(path: Path, root: Path) -> List[Resource]:
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    spans = _doc_spans(lines)
    rel = path.relative_to(root).as_posix()
    out: List[Resource] = []
    for idx, doc in enumerate(yaml.safe_load_all(text)):
        if not isinstance(doc, dict) or "kind" not in doc or "apiVersion" not in doc:
            continue
        items = doc.get("items") if doc.get("kind") == "List" else [doc]
        for obj in items or []:
            if not isinstance(obj, dict):
                continue
            meta = obj.get("metadata") or {}
            name = str(meta.get("name", "unnamed"))
            kind = str(obj.get("kind"))
            start, end = spans[idx] if idx < len(spans) else (1, len(lines))
            # Skip leading blank/comment lines so line numbers point at real content.
            while start < end and (not lines[start - 1].strip() or lines[start - 1].lstrip().startswith("#")):
                start += 1
            out.append(Resource(
                id=k8s_id(kind, name, meta.get("namespace")),
                kind=f"k8s:{kind}",
                name=name,
                file=rel,
                line=start,
                end_line=end,
                attrs=obj,
            ))
    return out


def parse_dir(root: Path) -> Tuple[List[Resource], List[str]]:
    resources: List[Resource] = []
    warnings: List[str] = []
    for f in iter_files(root, (".yaml", ".yml")):
        try:
            resources += parse_file(f, root)
        except yaml.YAMLError as exc:
            warnings.append(f"Skipped {f.relative_to(root).as_posix()}: it isn't valid YAML ({str(exc).splitlines()[0]}).")
    return resources, warnings
