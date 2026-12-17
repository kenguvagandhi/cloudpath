"""Optional: run Trivy's config scanner for a second opinion."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import List, Optional, Tuple

from ..models import Finding

SEV = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}


def available() -> bool:
    return shutil.which("trivy") is not None


def run(root: Path, timeout: int = 300) -> Tuple[List[Finding], Optional[str]]:
    exe = shutil.which("trivy")
    if not exe:
        return [], None
    try:
        proc = subprocess.run([exe, "config", "--format", "json", "--quiet", str(root)],
                              capture_output=True, text=True, timeout=timeout)
        data = json.loads(proc.stdout or "{}")
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        return [], f"Trivy didn't finish ({type(exc).__name__}); skipping it."
    findings: List[Finding] = []
    for res in data.get("Results") or []:
        for mc in res.get("Misconfigurations") or []:
            cause = mc.get("CauseMetadata") or {}
            findings.append(Finding(
                check_id=mc.get("AVDID") or mc.get("ID", "TRIVY"),
                title=mc.get("Title", "Trivy finding"),
                severity=SEV.get(str(mc.get("Severity", "")).upper(), "medium"),
                resource=cause.get("Resource") or res.get("Target", ""),
                file=res.get("Target", ""),
                line=int(cause.get("StartLine") or 1),
                source="trivy",
                detail=mc.get("Resolution", ""),
            ))
    return findings, None
