"""Read Terraform (.tf) files into Resource objects, without needing the terraform binary."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..models import Resource

SKIP_DIRS = {".terraform", ".git", ".venv", "node_modules", "__pycache__"}
REF_RE = re.compile(r"\b((?:data\.)?aws_[a-z0-9_]+)\.([A-Za-z0-9_-]+)")


def iter_files(root: Path, suffixes: Tuple[str, ...]) -> List[Path]:
    out = []
    for p in sorted(root.rglob("*")):
        if p.is_file() and p.suffix in suffixes and not (set(p.relative_to(root).parts) & SKIP_DIRS):
            out.append(p)
    return out


def _unquote(s: str) -> str:
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        inner = s[1:-1]
        # python-hcl2 >= 7 keeps the quotes and escapes; undo the common escapes.
        return inner.replace('\\"', '"').replace("\\\\", "\\")
    return s


def clean(value: Any) -> Any:
    """Normalize python-hcl2 output across versions: strip quotes and metadata keys."""
    if isinstance(value, dict):
        return {_unquote(k): clean(v) for k, v in value.items() if not k.startswith("__")}
    if isinstance(value, list):
        return [clean(v) for v in value]
    if isinstance(value, str):
        v = _unquote(value)
        m = re.match(r"^<<-?(\w+)\n(.*)\n\s*\1\s*$", v, re.S)
        if m:
            return m.group(2)
        return v
    return value


def refs(value: Any) -> List[str]:
    """All Terraform resource addresses referenced inside a value."""
    found: List[str] = []
    if isinstance(value, dict):
        for v in value.values():
            found += refs(v)
    elif isinstance(value, list):
        for v in value:
            found += refs(v)
    elif isinstance(value, str):
        for m in REF_RE.finditer(value):
            addr = f"{m.group(1)}.{m.group(2)}"
            if addr not in found:
                found.append(addr)
    return found


def block(value: Any) -> Dict[str, Any]:
    """Nested blocks come back as a list of dicts; return the first one (or {})."""
    if isinstance(value, list) and value and isinstance(value[0], dict):
        return value[0]
    if isinstance(value, dict):
        return value
    return {}


def blocks(value: Any) -> List[Dict[str, Any]]:
    if isinstance(value, list):
        return [v for v in value if isinstance(v, dict)]
    if isinstance(value, dict):
        return [value]
    return []


def as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() == "true"
    return bool(value)


def _block_span(lines: List[str], start: int) -> int:
    """Given the 0-based index of a block's header line, return the 0-based index of its closing brace."""
    depth = 0
    seen_open = False
    heredoc: Optional[str] = None
    for i in range(start, len(lines)):
        line = lines[i]
        if heredoc:
            if line.strip() == heredoc:
                heredoc = None
            continue
        hd = re.search(r"<<-?(\w+)\s*$", line)
        in_str = False
        prev = ""
        for ch in line:
            if ch == '"' and prev != "\\":
                in_str = not in_str
            elif not in_str:
                if ch == "#":
                    break
                if ch == "{":
                    depth += 1
                    seen_open = True
                elif ch == "}":
                    depth -= 1
            prev = ch
        if hd:
            heredoc = hd.group(1)
        if seen_open and depth <= 0:
            return i
    return len(lines) - 1


def _locate(lines: List[str], keyword: str, rtype: str, name: str) -> Tuple[int, int]:
    pat = re.compile(rf'^\s*{keyword}\s+"?{re.escape(rtype)}"?\s+"?{re.escape(name)}"?\s*\{{')
    for i, line in enumerate(lines):
        if pat.search(line):
            return i + 1, _block_span(lines, i) + 1
    return 1, len(lines)


def parse_file(path: Path, root: Path) -> List[Resource]:
    import hcl2  # imported lazily so `cloudpath doctor` can report it nicely

    text = path.read_text(encoding="utf-8", errors="replace")
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        data = hcl2.load(fh)
    lines = text.splitlines()
    rel = path.relative_to(root).as_posix()
    out: List[Resource] = []
    for keyword in ("resource", "data"):
        for entry in data.get(keyword, []):
            for rtype, named in clean(entry).items():
                for name, attrs in named.items():
                    start, end = _locate(lines, keyword, rtype, name)
                    rid = f"{rtype}.{name}" if keyword == "resource" else f"data.{rtype}.{name}"
                    kind = rtype if keyword == "resource" else f"data.{rtype}"
                    out.append(Resource(id=rid, kind=kind, name=name, file=rel, line=start,
                                        end_line=end, attrs=attrs if isinstance(attrs, dict) else {}))
    return out


def parse_dir(root: Path) -> Tuple[List[Resource], List[str]]:
    resources: List[Resource] = []
    warnings: List[str] = []
    for f in iter_files(root, (".tf",)):
        try:
            resources += parse_file(f, root)
        except Exception as exc:  # noqa: BLE001 - report and keep going
            first = str(exc).strip().splitlines()[0][:160] if str(exc).strip() else type(exc).__name__
            warnings.append(f"Skipped {f.relative_to(root).as_posix()}: it isn't valid Terraform ({first}).")
    return resources, warnings


# ---------------------------------------------------------------------------
# IAM policy helpers
# ---------------------------------------------------------------------------

def _hcl_expr_to_obj(expr: str) -> Optional[Any]:
    import hcl2

    try:
        return clean(hcl2.loads(f"x = {expr}\n")).get("x")
    except Exception:  # noqa: BLE001
        return None


def _policy_doc_from_data(res: Resource) -> Dict[str, Any]:
    statements = []
    for st in blocks(res.attrs.get("statement")):
        s: Dict[str, Any] = {
            "Effect": st.get("effect", "Allow"),
            "Action": as_list(st.get("actions")),
            "Resource": as_list(st.get("resources")) or ["*"],
        }
        principals = blocks(st.get("principals"))
        if principals:
            p: Dict[str, List[str]] = {}
            for pr in principals:
                p.setdefault(pr.get("type", "AWS"), []).extend(as_list(pr.get("identifiers")))
            s["Principal"] = p
        conds = blocks(st.get("condition"))
        if conds:
            c: Dict[str, Dict[str, Any]] = {}
            for cd in conds:
                c.setdefault(cd.get("test", "StringEquals"), {})[cd.get("variable", "")] = as_list(cd.get("values"))
            s["Condition"] = c
        statements.append(s)
    return {"Version": "2012-10-17", "Statement": statements}


def resolve_policy(value: Any, index: Dict[str, Resource]) -> Optional[Dict[str, Any]]:
    """Turn whatever a `policy = ...` attribute holds into a policy dict, if we can."""
    if value is None:
        return None
    if isinstance(value, dict):
        return value
    if not isinstance(value, str):
        return None
    v = value.strip()
    m = re.match(r"^\$\{jsonencode\((.*)\)\}$", v, re.S)
    if m:
        obj = _hcl_expr_to_obj(m.group(1))
        return obj if isinstance(obj, dict) else None
    m = re.match(r"^\$\{(data\.aws_iam_policy_document\.[A-Za-z0-9_-]+)\.json\}$", v)
    if m and m.group(1) in index:
        return _policy_doc_from_data(index[m.group(1)])
    try:
        obj = json.loads(v)
        return obj if isinstance(obj, dict) else None
    except ValueError:
        return None


def statements(policy: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    if not policy:
        return []
    sts = policy.get("Statement", [])
    return [s for s in as_list(sts) if isinstance(s, dict)]
