"""Optional AI layer: friendlier explanations, and fixes for paths without a built-in fix.

Nothing here runs unless the user has set up an API key (`cloudpath setup`) or signed in with
`ant auth login`, and did not pass --no-ai. Only the files on the attack path are sent.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..models import AttackPath, Fix, ScanResult
from . import config

_MODEL: Optional[str] = os.environ.get("CLOUDPATH_MODEL")
MAX_FILE_CHARS = 60_000

EXPLAIN_SCHEMA = {
    "type": "object",
    "properties": {
        "title": {"type": "string"},
        "summary": {"type": "string"},
        "steps": {"type": "array", "items": {"type": "string"}},
        "impact": {"type": "string"},
    },
    "required": ["title", "summary", "steps", "impact"],
    "additionalProperties": False,
}

FIX_SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "edits": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {"file": {"type": "string"}, "new_content": {"type": "string"}},
                "required": ["file", "new_content"],
                "additionalProperties": False,
            },
        },
        "manual_steps": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["summary", "edits", "manual_steps"],
    "additionalProperties": False,
}

SYSTEM = (
    "You are cloudpath, a cloud security assistant. Your readers include students and developers with no "
    "security background. Write short, plain sentences. Avoid jargon; when a technical term is needed, explain "
    "it in a few words. Never exaggerate. Only describe what the given data supports."
)


def available() -> bool:
    try:
        import anthropic  # noqa: F401
    except ImportError:
        return False
    return config.has_credentials()


def _client():
    import anthropic

    key = config.get_api_key()
    return anthropic.Anthropic(api_key=key) if key else anthropic.Anthropic()


def _model(client) -> str:
    """CLOUDPATH_MODEL if set; otherwise the newest model the account offers (the Models API lists newest first)."""
    global _MODEL
    if not _MODEL:
        _MODEL = next(iter(client.models.list(limit=1))).id
    return _MODEL


def _ask(prompt: str, schema: Dict[str, Any], max_tokens: int = 16000) -> Optional[Dict[str, Any]]:
    client = _client()
    kwargs: Dict[str, Any] = dict(
        model=_model(client),
        max_tokens=max_tokens,
        system=SYSTEM,
        output_config={"effort": "medium", "format": {"type": "json_schema", "schema": schema}},
        messages=[{"role": "user", "content": prompt}],
    )
    try:
        # Server-side fallback: if the model declines, the API retries on a fallback model.
        resp = client.beta.messages.create(betas=["server-side-fallback-2026-07-01"], fallbacks="default", **kwargs)
    except TypeError:  # older SDK without these parameters
        resp = client.messages.create(**kwargs)
    if getattr(resp, "stop_reason", None) in ("refusal", "max_tokens"):
        return None
    text = next((b.text for b in resp.content if getattr(b, "type", "") == "text"), "")
    try:
        return json.loads(text)
    except ValueError:
        return None


def _path_payload(path: AttackPath) -> Dict[str, Any]:
    return {
        "chain": [n.label for n in path.nodes],
        "steps": path.steps,
        "pattern": path.pattern,
        "summary": path.summary,
        "impact": path.impact,
        "findings": [{"title": f.title, "file": f.file, "line": f.line} for f in path.findings],
    }


def explain(path: AttackPath) -> bool:
    """Rewrite a path's explanation in place. Returns True if the AI version was used."""
    prompt = (
        "Here is an attack path found in someone's Terraform/Kubernetes files, with a template explanation. "
        "Rewrite the title (under 90 characters), summary (2-4 sentences), steps (one sentence per step, same "
        "number of steps, same order) and impact (one sentence) so a first-year student understands them. "
        "Keep every resource name exactly as given.\n\n" + json.dumps(_path_payload(path), indent=2)
    )
    data = _ask(prompt, EXPLAIN_SCHEMA, max_tokens=4000)
    if not data or len(data.get("steps", [])) != len(path.steps):
        return False
    path.title, path.summary, path.steps, path.impact = data["title"], data["summary"], data["steps"], data["impact"]
    path.explained_by = "ai"
    return True


def _involved_files(path: AttackPath, result: ScanResult) -> List[str]:
    idx = {r.id: r for r in result.resources}
    ids = {n.id for n in path.nodes}
    for e in path.edges:
        ids |= set(e.attrs.get("cause") or [])
    return sorted({idx[i].file for i in ids if i in idx})


def propose_fix(root: Path, result: ScanResult, path: AttackPath) -> Optional[Fix]:
    """Ask the AI for a minimal fix, then keep it only if cloudpath's re-scan confirms it."""
    from ..remediate.fixes import make_diff, validate

    files = {}
    for rel in _involved_files(path, result):
        text = (root / rel).read_text(encoding="utf-8", errors="replace")
        if len(text) <= MAX_FILE_CHARS:
            files[rel] = text
    if not files:
        return None
    prompt = (
        "Break this attack path with the smallest, safest change to the files below. Prefer removing an "
        "over-broad permission or turning off an unsafe setting. Don't rename or delete resources, and don't "
        "change anything unrelated. Return the complete new content of each file you change (only files you "
        "change). Put anything that can't be done in these files in manual_steps.\n\n"
        f"Attack path:\n{json.dumps(_path_payload(path), indent=2)}\n\n"
        + "\n\n".join(f"=== FILE: {rel} ===\n{text}" for rel, text in files.items())
    )
    data = _ask(prompt, FIX_SCHEMA)
    if not data:
        return None
    edits = {e["file"]: e["new_content"] for e in data.get("edits", []) if e.get("file") in files}
    if not edits:
        return None
    ok, _why = validate(root, result, path, edits)
    if not ok:
        return None
    return Fix(summary=data["summary"], files=edits, diff=make_diff(root, edits), validated=True,
               source="ai", manual_steps=data.get("manual_steps", []))
