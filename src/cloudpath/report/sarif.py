"""SARIF 2.1.0 output, so GitHub can show results in the Security tab."""

from __future__ import annotations

import json
from typing import Any, Dict, List

from .. import __version__
from ..models import ScanResult

LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
SCORE = {"critical": "9.5", "high": "7.5", "medium": "5.0", "low": "2.0"}


def render(result: ScanResult) -> str:
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    def rule(rid: str, name: str, text: str, sev: str) -> None:
        if rid not in rules:
            rules[rid] = {"id": rid, "name": name, "shortDescription": {"text": name[:200]},
                          "fullDescription": {"text": text[:1000] or name},
                          "properties": {"security-severity": SCORE.get(sev, "5.0"), "tags": ["security"]}}

    def loc(file: str, line: int) -> Dict[str, Any]:
        return {"physicalLocation": {"artifactLocation": {"uri": file}, "region": {"startLine": max(1, int(line))}}}

    for p in result.paths:
        rid = f"attack-path/{p.pattern}"
        rule(rid, p.title, p.learn, p.severity)
        anchor = next((f for f in p.findings), None)
        node = next((n for n in p.nodes if n.file), None)
        file, line = (anchor.file, anchor.line) if anchor else ((node.file, node.line or 1) if node else ("", 1))
        if not file:
            continue
        msg = p.summary + " Steps: " + " ".join(f"({i}) {s}" for i, s in enumerate(p.steps, 1))
        if p.fix:
            msg += f" Fix: {p.fix.summary}"
        results.append({"ruleId": rid, "level": LEVEL.get(p.severity, "warning"), "message": {"text": msg},
                        "locations": [loc(file, line)],
                        "partialFingerprints": {"cloudpathPath": p.id}})
    for f in result.findings:
        rid = f"{f.source}/{f.check_id}"
        rule(rid, f.title, f.detail, f.severity)
        if f.file:
            results.append({"ruleId": rid, "level": LEVEL.get(f.severity, "warning"), "message": {"text": f.title},
                            "locations": [loc(f.file, f.line)]})
    doc = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
           "runs": [{"tool": {"driver": {"name": "cloudpath", "version": __version__,
                                         "informationUri": "https://github.com/kenguvagandhi/cloudpath",
                                         "rules": list(rules.values())}},
                     "results": results}]}
    return json.dumps(doc, indent=2)
