"""Built-in, deterministic fixes for attack paths.

Every fix is a small text edit to the user's own files. Before a fix is offered it is checked:
it is applied to a temporary copy, the copy is scanned again, and the fix is kept only if the
attack path is gone and no new problems appeared.
"""

from __future__ import annotations

import difflib
import re
import shutil
import tempfile
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from ..graph.paths import fix_hint
from ..models import AttackPath, Fix, Resource, ScanResult

Edit = Tuple[str, str]  # (relative file path, new full content)


# ---------------------------------------------------------------------------
# small text-editing helpers (all edits stay inside one resource's line span)
# ---------------------------------------------------------------------------

def _read(root: Path, rel: str, pending: Dict[str, str]) -> str:
    return pending.get(rel) if rel in pending else (root / rel).read_text(encoding="utf-8")


def _span(text: str, res: Resource) -> Tuple[List[str], int, int]:
    lines = text.splitlines(keepends=True)
    return lines, res.line - 1, (res.end_line or len(lines))


def _sub_in_span(text: str, res: Resource, pattern: str, repl: str, flags: int = 0) -> Optional[str]:
    lines, a, b = _span(text, res)
    chunk = "".join(lines[a:b])
    new_chunk, n = re.subn(pattern, repl, chunk, flags=flags)
    if n == 0:
        return None
    return "".join(lines[:a]) + new_chunk + "".join(lines[b:])


def _indent_of(line: str) -> str:
    return line[: len(line) - len(line.lstrip())]


def _insert_before_close(text: str, res: Resource, block: List[str]) -> str:
    lines, a, b = _span(text, res)
    close = b - 1
    base = _indent_of(lines[close])
    inner = base + "  "
    for ln in lines[a + 1:close]:
        if ln.strip():
            inner = _indent_of(ln)
            break
    add = "".join(inner + x + "\n" if x else "\n" for x in block)
    return "".join(lines[:close]) + add + "".join(lines[close:])


def _remove_list_item(text: str, res: Resource, item: str) -> Optional[str]:
    q = re.escape(item)
    # An item alone on its own line: `"iam:PassRole",`  or  `- secrets`
    out = _sub_in_span(text, res, rf"(?m)^[ \t]*(?:\"{q}\"|'{q}'|- \"?{q}\"?)[ \t]*,?[ \t]*\n", "")
    if out is not None:
        return out
    # An item inside an inline list: ["a", "iam:PassRole", "b"]
    out = _sub_in_span(text, res, rf"[\"']{q}[\"']\s*,\s*", "")
    if out is not None:
        return out
    return _sub_in_span(text, res, rf",\s*[\"']{q}[\"']", "")


# ---------------------------------------------------------------------------
# fix generators: each returns (summary, edits, manual_steps) or None
# ---------------------------------------------------------------------------

Candidate = Tuple[str, Dict[str, str], List[str]]


def _fix_public_bucket(path: AttackPath, idx: Dict[str, Resource], root: Path) -> Optional[Candidate]:
    edge = next((e for e in path.edges if e.kind == "exposes" and e.dst.startswith("aws_s3_bucket.")), None)
    if not edge:
        return None
    bucket = idx[edge.dst]
    keys = ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]
    pab_id = edge.attrs.get("access_block")
    if pab_id and pab_id in idx:
        pab = idx[pab_id]
        text = _read(root, pab.file, {})
        new = _sub_in_span(text, pab, r"(?m)^(\s*(?:%s)\s*=\s*)false\b" % "|".join(keys), r"\1true")
        if new is None:
            return None
        edits = {pab.file: new}
    else:
        name = bucket.name
        if f"aws_s3_bucket_public_access_block.{name}" in idx:
            name = name + "_block"
        text = _read(root, bucket.file, {})
        lines, a, b = _span(text, bucket)
        width = max(len(k) for k in keys + ["bucket"])
        block = (f'\nresource "aws_s3_bucket_public_access_block" "{name}" {{\n'
                 f'  {"bucket".ljust(width)} = aws_s3_bucket.{bucket.name}.id\n'
                 + "".join(f"  {k.ljust(width)} = true\n" for k in keys) + "}\n")
        edits = {bucket.file: "".join(lines[:b]) + block + "".join(lines[b:])}
    label = bucket.attrs.get("bucket") or bucket.name
    return (f"Turn on S3 Block Public Access for '{label}' so nobody on the internet can read it.",
            edits,
            ["If a partner really needs these files, share them with presigned URLs that expire, "
             "and then remove the public bucket policy."])


def _fix_imds(path: AttackPath, idx: Dict[str, Resource], root: Path) -> Optional[Candidate]:
    edge = next((e for e in path.edges if e.kind == "runs_as" and e.attrs.get("imds_v1")), None)
    if not edge or edge.src not in idx:
        return None
    inst = idx[edge.src]
    text = _read(root, inst.file, {})
    new = _sub_in_span(text, inst, r'(http_tokens\s*=\s*)"optional"', r'\1"required"')
    if new is None:
        if re.search(r"metadata_options\s*\{", "".join(text.splitlines(True)[inst.line - 1:inst.end_line])):
            new = _sub_in_span(text, inst, r"(?m)^(\s*)metadata_options\s*\{\s*\n",
                               lambda m: m.group(0) + m.group(1) + '  http_tokens = "required"\n')
        else:
            new = _insert_before_close(text, inst, ["", "metadata_options {", '  http_tokens = "required"', "}"])
    if new is None:
        return None
    role = idx.get(edge.dst)
    return ("Require IMDSv2 on the server, so a web request can no longer fetch its AWS keys.",
            {inst.file: new},
            [f"Also give {role.attrs.get('name', role.name) if role else 'the role'} only the S3 actions and buckets "
             "the app really uses (for example s3:GetObject on one bucket) instead of s3:*."])


ESCALATION_REMOVE = ["iam:PassRole", "iam:CreatePolicyVersion", "iam:AttachRolePolicy", "iam:PutRolePolicy",
                     "iam:AttachUserPolicy", "iam:PutUserPolicy", "iam:CreateAccessKey", "iam:UpdateAssumeRolePolicy"]


def _fix_escalation(path: AttackPath, idx: Dict[str, Resource], root: Path) -> Optional[Candidate]:
    edge = next((e for e in path.edges if e.kind == "escalates_to"), None)
    if not edge:
        return None
    actions = [a for a in edge.attrs.get("actions", []) if a in ESCALATION_REMOVE]
    if not actions:
        return None
    pending: Dict[str, str] = {}
    for rid in edge.attrs.get("cause") or []:
        res = idx.get(rid)
        if not res:
            continue
        text = _read(root, res.file, pending)
        for act in actions:
            new = _remove_list_item(text, res, act)
            if new is not None:
                text = new
        if text != _read(root, res.file, {}):
            pending[res.file] = text
    if not pending:
        return None
    return (f"Remove {', '.join(actions)} from the role's policy, so it can't hand itself an admin role.",
            pending,
            ["If the app really needs to pass a role, allow iam:PassRole only on that one role's ARN, "
             "never on \"*\"."])


def _fix_k8s_secrets(path: AttackPath, idx: Dict[str, Resource], root: Path) -> Optional[Candidate]:
    edge = next((e for e in path.edges if e.kind == "grants" and e.attrs.get("what") == "secrets"), None)
    if not edge:
        return None
    role = idx.get((edge.attrs.get("cause") or [None])[0])
    if not role:
        return None
    text = _read(root, role.file, {})
    new = _remove_list_item(text, role, "secrets")
    if new is None:
        return None
    return (f"Remove 'secrets' from the permission set '{role.name}', so the app can't read other apps' passwords.",
            {role.file: new},
            ["If the app needs one specific secret, create a namespaced Role with resourceNames: [that-secret]."])


def _fix_escape(path: AttackPath, idx: Dict[str, Resource], root: Path) -> Optional[Candidate]:
    edge = next((e for e in path.edges if e.kind == "escapes_to"), None)
    if not edge or edge.src not in idx:
        return None
    w = idx[edge.src]
    text = _read(root, w.file, {})
    new = _sub_in_span(text, w, r"(?m)^(\s*(?:privileged|hostPID)\s*:\s*)true\b", r"\1false")
    manual = []
    if any("mounts the host folder" in r for r in edge.attrs.get("reasons", [])):
        manual.append("Remove the hostPath volume, or mount only the one host folder the app needs, read-only.")
    if new is None:
        return None
    return (f"Turn off privileged mode for '{w.name}', so the app stays inside its container.", {w.file: new},
            manual or ["Run `cloudpath scan` again to confirm the app still has what it needs."])


def _fix_public_db(path: AttackPath, idx: Dict[str, Resource], root: Path) -> Optional[Candidate]:
    db = idx.get(path.edges[-1].dst)
    if not db or db.kind != "aws_db_instance":
        return None
    text = _read(root, db.file, {})
    new = _sub_in_span(text, db, r"(publicly_accessible\s*=\s*)true", r"\1false")
    if new is None:
        return None
    return ("Make the database private (publicly_accessible = false).", {db.file: new},
            ["Connect to it from inside the VPC, or through a bastion or VPN."])


GENERATORS: Dict[str, List[Callable[[AttackPath, Dict[str, Resource], Path], Optional[Candidate]]]] = {
    "public-data-bucket": [_fix_public_bucket],
    "ssrf-metadata-credential-theft": [_fix_imds],
    "k8s-to-aws-privilege-escalation": [_fix_escalation],
    "aws-privilege-escalation": [_fix_escalation],
    "k8s-secrets-theft": [_fix_k8s_secrets],
    "container-escape": [_fix_escape],
    "public-database": [_fix_public_db],
}


# ---------------------------------------------------------------------------
# validation
# ---------------------------------------------------------------------------

def make_diff(root: Path, edits: Dict[str, str]) -> str:
    chunks = []
    for rel, new in sorted(edits.items()):
        old_path = root / rel
        old = old_path.read_text(encoding="utf-8") if old_path.exists() else ""
        chunks.append("".join(difflib.unified_diff(old.splitlines(True), new.splitlines(True),
                                                   fromfile=f"a/{rel}", tofile=f"b/{rel}")))
    return "".join(chunks)


def validate(root: Path, result: ScanResult, path: AttackPath, edits: Dict[str, str]) -> Tuple[bool, str]:
    """Apply edits to a temporary copy and re-scan. Returns (ok, reason)."""
    from ..engine import CloudpathError, scan

    with tempfile.TemporaryDirectory(prefix="cloudpath-") as tmp:
        copy = Path(tmp) / "src"
        shutil.copytree(root, copy, ignore=shutil.ignore_patterns(".git", ".terraform", ".venv", "node_modules"))
        for rel, content in edits.items():
            (copy / rel).parent.mkdir(parents=True, exist_ok=True)
            (copy / rel).write_text(content, encoding="utf-8")
        try:
            after = scan(copy, extra_scanners=False)
        except CloudpathError as exc:
            return False, str(exc)
        if sum(w.startswith("Skipped") for w in after.warnings) > sum(w.startswith("Skipped") for w in result.warnings):
            return False, "the edited files could no longer be read"
        if any(p.id == path.id for p in after.paths):
            return False, "the attack path was still there afterwards"
        before = {f.key for f in result.findings if f.source == "cloudpath"}
        new = [f for f in after.findings if f.key not in before]
        if new:
            return False, f"it would introduce a new problem: {new[0].title}"
    return True, ""


def propose(root: Path, result: ScanResult, path: AttackPath) -> Fix:
    """Best validated built-in fix for a path, or a manual-steps-only Fix."""
    idx = {r.id: r for r in result.resources}
    reasons: List[str] = []
    for gen in GENERATORS.get(path.pattern, []):
        cand = gen(path, idx, root)
        if not cand:
            continue
        summary, edits, manual = cand
        ok, why = validate(root, result, path, edits)
        if ok:
            return Fix(summary=summary, files=edits, diff=make_diff(root, edits), validated=True, manual_steps=manual)
        reasons.append(why)
    hint = fix_hint(path.pattern) or "Break the easiest step on this path."
    steps = [hint]
    if reasons:
        steps.append(f"(An automatic fix was tried but not offered because {reasons[0]}.)")
    return Fix(summary=hint, validated=False, manual_steps=steps)


def apply(root: Path, fix: Fix) -> List[str]:
    for rel, content in fix.files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return sorted(fix.files)
