"""Open a GitHub pull request with a fix (uses git and, if installed, the GitHub CLI `gh`)."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import List

from ..engine import CloudpathError
from ..models import AttackPath


def _git(root: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True)
    if proc.returncode != 0:
        raise CloudpathError(f"git {' '.join(args[:2])} failed: {(proc.stderr or proc.stdout).strip()[:300]}")
    return proc.stdout.strip()


def body(path: AttackPath) -> str:
    steps = "\n".join(f"{i}. {s}" for i, s in enumerate(path.steps, 1))
    manual = "\n".join(f"- {m}" for m in (path.fix.manual_steps if path.fix else []))
    chain = "\n".join(f'  n{i}["{n.label.replace(chr(34), chr(39))}"]' for i, n in enumerate(path.nodes))
    arrows = "\n".join(f"  n{i} --> n{i + 1}" for i in range(len(path.nodes) - 1))
    return f"""## Fix: {path.title}

**Risk:** {path.severity} · cloudpath path `{path.id}`

{path.summary}

```mermaid
flowchart LR
{chain}
{arrows}
```

### How an attacker would do it
{steps}

### What this change does
{path.fix.summary if path.fix else ""}

cloudpath re-scanned the files with this change applied: the attack path is gone and no new problems appeared.

{"### Also worth doing" + chr(10) + manual if manual else ""}

---
Opened by [cloudpath](https://github.com/kenguvagandhi/cloudpath).
"""


def open_pr(root: Path, path: AttackPath, files: List[str], push: bool = True) -> str:
    if not shutil.which("git"):
        raise CloudpathError("git isn't installed, so cloudpath can't make a branch.",
                             "Install git, or run `cloudpath fix` without --pr to change the files directly.")
    top = Path(_git(root, "rev-parse", "--show-toplevel"))
    branch = f"cloudpath/fix-{path.id.lower()}"
    original = _git(top, "rev-parse", "--abbrev-ref", "HEAD")
    _git(top, "checkout", "-b", branch)
    rels = [str((root / f).resolve().relative_to(top.resolve())) for f in files]
    _git(top, "add", "--", *rels)
    _git(top, "commit", "-m", f"cloudpath: {path.fix.summary if path.fix else path.title}\n\nFixes attack path {path.id}: {path.title}")
    if not push:
        _git(top, "checkout", original)
        return f"Committed on branch {branch} (not pushed)."
    _git(top, "push", "-u", "origin", branch)
    _git(top, "checkout", original)
    if not shutil.which("gh"):
        return (f"Pushed branch {branch}. Install the GitHub CLI (gh) to have cloudpath open the pull request, "
                "or open it from the link GitHub shows for the branch.")
    proc = subprocess.run(["gh", "pr", "create", "--head", branch, "--title", f"cloudpath: {path.title}",
                           "--body", body(path)], cwd=top, capture_output=True, text=True)
    if proc.returncode != 0:
        return f"Pushed branch {branch}, but gh couldn't open the PR: {proc.stderr.strip()[:300]}"
    return f"Opened pull request: {proc.stdout.strip()}"
