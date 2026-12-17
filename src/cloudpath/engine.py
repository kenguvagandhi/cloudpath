"""Run a full scan: parse files, run scanners, build the graph, find attack paths."""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional

from .graph.build import build
from .graph.paths import find_paths
from .models import Finding, ScanResult
from .parsers import kubernetes, terraform


class CloudpathError(Exception):
    """An error with a friendly message and an optional next step for the user."""

    def __init__(self, message: str, hint: Optional[str] = None):
        super().__init__(message)
        self.hint = hint


def scan(root: Path, extra_scanners: bool = True) -> ScanResult:
    root = Path(root).expanduser().resolve()
    if not root.exists():
        raise CloudpathError(f"The folder '{root}' doesn't exist.",
                             "Check the spelling, or run `cloudpath demo` to try the built-in example.")
    if not root.is_dir():
        raise CloudpathError(f"'{root}' is a file, not a folder.", "Point cloudpath at the folder that contains it.")

    tf, w1 = terraform.parse_dir(root)
    k8s, w2 = kubernetes.parse_dir(root)
    resources = tf + k8s
    warnings = w1 + w2
    if not resources:
        raise CloudpathError(
            f"No Terraform (.tf) or Kubernetes (.yaml) files were found in '{root}'.",
            "Run cloudpath in the folder that holds your infrastructure files, or try `cloudpath demo`.")

    G, findings = build(resources)
    used = ["cloudpath"]
    extra: List[Finding] = []
    if extra_scanners:
        from .scanners import checkov, trivy

        f, warn = checkov.run(root, resources)
        if checkov.command():
            used.append("checkov")
        extra += f
        if warn:
            warnings.append(warn)
        if trivy.available():
            f, warn = trivy.run(root)
            used.append("trivy")
            extra += f
            if warn:
                warnings.append(warn)
    seen = {f.key for f in findings}
    for f in extra:
        if f.key not in seen:
            seen.add(f.key)
            findings.append(f)
    paths = find_paths(G, findings)
    return ScanResult(target=str(root), resources=resources, findings=findings, paths=paths,
                      scanners_used=used, warnings=warnings)
