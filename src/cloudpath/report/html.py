"""A single, self-contained HTML report (no internet needed to view it)."""

from __future__ import annotations

import datetime as _dt
from html import escape
from typing import Dict, List

from .. import __version__
from ..models import SEVERITY_WORDS, AttackPath, Finding, ScanResult, severity_rank

ICONS: Dict[str, str] = {
    "internet": "&#127760;",  # globe
    "aws_security_group": "&#128737;",  # shield
    "aws_instance": "&#128421;",  # desktop computer
    "aws_iam_role": "&#128273;",  # key
    "aws_s3_bucket": "&#128451;",  # file cabinet
    "aws_db_instance": "&#128452;",
    "aws_secretsmanager_secret": "&#128274;",
    "aws-admin": "&#128081;",  # crown
    "k8s-admin": "&#128081;",
    "k8s-node": "&#9881;",  # gear
    "k8s-secrets": "&#128274;",  # lock
    "k8s:Service": "&#128268;",  # plug
    "k8s:Ingress": "&#128279;",  # link
    "k8s:ServiceAccount": "&#129706;",  # id card
    "k8s:ClusterRole": "&#128220;",  # scroll
    "k8s:Role": "&#128220;",
}
DEFAULT_ICON = "&#128230;"  # package (apps)

CSS = """
:root{--bg:#f7f7f5;--card:#fff;--ink:#1d1d1f;--muted:#5f6368;--line:#e3e3df;--code:#f3f3f0;
--crit:#b42318;--crit-bg:#fef3f2;--high:#b54708;--high-bg:#fffaeb;--med:#175cd3;--med-bg:#eff8ff;--low:#3f621a;--low-bg:#f3fee7;
--add:#e6f4ea;--del:#fce8e6;--accent:#1d4ed8}
@media (prefers-color-scheme:dark){:root{--bg:#151517;--card:#1f1f22;--ink:#ececec;--muted:#a1a1aa;--line:#34343a;--code:#26262b;
--crit:#f97066;--crit-bg:#3a1715;--high:#fdb022;--high-bg:#3a2a0d;--med:#84caff;--med-bg:#102a43;--low:#a6ef67;--low-bg:#1f3310;
--add:#16361f;--del:#3d1714;--accent:#84adff}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
main{max-width:980px;margin:0 auto;padding:32px 20px 64px}
h1{font-size:28px;margin:0 0 4px}h2{font-size:21px;margin:0}h3{font-size:15px;margin:20px 0 8px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
.muted{color:var(--muted)}.small{font-size:14px}
.hero{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:24px;margin:20px 0 28px}
.verdict{font-size:20px;font-weight:600;margin:6px 0 14px}
.counts{display:flex;gap:10px;flex-wrap:wrap}
.pill{border-radius:999px;padding:4px 12px;font-size:14px;font-weight:600;border:1px solid transparent}
.critical{color:var(--crit);background:var(--crit-bg);border-color:var(--crit)}
.high{color:var(--high);background:var(--high-bg);border-color:var(--high)}
.medium{color:var(--med);background:var(--med-bg);border-color:var(--med)}
.low{color:var(--low);background:var(--low-bg);border-color:var(--low)}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:24px;margin:0 0 24px;border-left-width:6px}
.card.sev-critical{border-left-color:var(--crit)}.card.sev-high{border-left-color:var(--high)}
.card.sev-medium{border-left-color:var(--med)}.card.sev-low{border-left-color:var(--low)}
.cardhead{display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin-bottom:10px}
.num{font-weight:700;color:var(--muted)}
.chain{display:flex;flex-wrap:wrap;align-items:stretch;gap:6px;margin:14px 0 6px}
.step{display:flex;align-items:center;gap:6px}
.box{border:1px solid var(--line);background:var(--bg);border-radius:10px;padding:8px 10px;max-width:190px;font-size:13px;line-height:1.3}
.box .ic{font-size:20px;display:block}
.box.sink{border-color:var(--crit);background:var(--crit-bg)}
.arrow{color:var(--muted);font-size:20px;padding:0 2px}
ol.steps{padding-left:22px;margin:6px 0}ol.steps li{margin:6px 0}
.impact{background:var(--crit-bg);color:var(--ink);border-radius:10px;padding:10px 14px}
.fix{background:var(--bg);border:1px solid var(--line);border-radius:10px;padding:14px}
.cmd{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:var(--code);border-radius:6px;padding:2px 6px;font-size:14px}
pre.diff{background:var(--code);border-radius:8px;padding:10px 0;overflow-x:auto;font:13px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;margin:10px 0}
pre.diff span{display:block;padding:0 12px;white-space:pre}
pre.diff .a{background:var(--add)}pre.diff .d{background:var(--del)}pre.diff .h{color:var(--muted)}
details{margin-top:12px;border-top:1px solid var(--line);padding-top:10px}
summary{cursor:pointer;font-weight:600;color:var(--accent)}
table{border-collapse:collapse;width:100%;font-size:14px;margin-top:8px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
footer{margin-top:40px;font-size:14px;color:var(--muted)}
a{color:var(--accent)}
"""


def _sev_pill(sev: str) -> str:
    return f'<span class="pill {sev}">{escape(SEVERITY_WORDS.get(sev, sev))}</span>'


def _diff_html(diff: str) -> str:
    out = []
    for line in diff.splitlines():
        cls = "h" if line.startswith(("---", "+++", "@@")) else "a" if line.startswith("+") else "d" if line.startswith("-") else ""
        out.append(f'<span class="{cls}">{escape(line) or " "}</span>')
    return '<pre class="diff">' + "".join(out) + "</pre>"


def _chain(path: AttackPath) -> str:
    parts = []
    for i, n in enumerate(path.nodes):
        icon = ICONS.get(n.kind, DEFAULT_ICON)
        where = f'<div class="muted">{escape(n.file)}:{n.line}</div>' if n.file else ""
        box = f'<div class="box{" sink" if i == len(path.nodes) - 1 else ""}"><span class="ic">{icon}</span>{escape(n.label)}{where}</div>'
        arrow = '<span class="arrow" aria-hidden="true">&rarr;</span>' if i < len(path.nodes) - 1 else ""
        parts.append(f'<div class="step">{box}{arrow}</div>')
    return '<div class="chain" role="list" aria-label="Attack path">' + "".join(parts) + "</div>"


def _findings_table(findings: List[Finding]) -> str:
    if not findings:
        return '<p class="muted small">No individual scanner findings on this path.</p>'
    rows = "".join(
        f"<tr><td>{_sev_pill(f.severity)}</td><td>{escape(f.title)}</td>"
        f"<td><span class='cmd'>{escape(f.file)}:{f.line}</span></td><td>{escape(f.check_id)}<br><span class='muted'>{escape(f.source)}</span></td></tr>"
        for f in sorted(findings, key=lambda f: -severity_rank(f.severity)))
    return f"<table><thead><tr><th>Risk</th><th>Problem</th><th>Where</th><th>Check</th></tr></thead><tbody>{rows}</tbody></table>"


def _card(i: int, p: AttackPath, folder_arg: str) -> str:
    steps = "".join(f"<li>{escape(s)}</li>" for s in p.steps)
    fix = ""
    if p.fix:
        manual = "".join(f"<li>{escape(m)}</li>" for m in p.fix.manual_steps)
        if p.fix.validated and p.fix.diff:
            fix = (f'<div class="fix"><strong>{escape(p.fix.summary)}</strong>'
                   f'{_diff_html(p.fix.diff)}'
                   f'<p class="small">Apply it automatically: <span class="cmd">cloudpath fix {escape(folder_arg)} --path {p.id}</span>'
                   f'<br><span class="muted">cloudpath checked this change: the attack path disappears and nothing new breaks.</span></p>'
                   + (f'<p class="small"><strong>Also worth doing:</strong></p><ul class="small">{manual}</ul>' if manual else "")
                   + "</div>")
        else:
            fix = f'<div class="fix"><strong>What to change</strong><ul>{manual}</ul></div>'
    ai = ' <span class="muted small">(AI-written explanation)</span>' if p.explained_by == "ai" else ""
    return f"""
<section class="card sev-{p.severity}" id="{p.id}">
  <div class="cardhead"><span class="num">#{i}</span>{_sev_pill(p.severity)}<span class="muted small">{p.id}</span></div>
  <h2>{escape(p.title)}</h2>
  <p>{escape(p.summary)}{ai}</p>
  {_chain(p)}
  <h3>How an attacker would do it</h3>
  <ol class="steps">{steps}</ol>
  <h3>What could happen</h3>
  <p class="impact">{escape(p.impact)}</p>
  <h3>How to fix it</h3>
  {fix}
  <details><summary>Why is this dangerous? (learn more)</summary><p>{escape(p.learn)}</p></details>
  <details><summary>Technical details</summary>
    <p class="small muted">Pattern: <span class="cmd">{escape(p.pattern)}</span> &middot; risk score {p.score}/10
    (how easy each step is &times; how valuable the target is)</p>
    {_findings_table(p.findings)}
  </details>
</section>"""


def render(result: ScanResult, folder_arg: str = ".") -> str:
    paths = result.paths
    counts: Dict[str, int] = {}
    for p in paths:
        counts[p.severity] = counts.get(p.severity, 0) + 1
    pills = "".join(f'<span class="pill {s}">{counts[s]} {s}</span>' for s in ["critical", "high", "medium", "low"] if counts.get(s))
    if not paths:
        verdict = "No attack paths found. Nice work!"
        sub = "cloudpath couldn't find a way from the internet to your important data. Smaller issues are listed below."
    else:
        worst = max(paths, key=lambda p: severity_rank(p.severity)).severity
        n = len(paths)
        verdict = f"Found {n} way{'s' if n != 1 else ''} an attacker could get from the internet to something important."
        sub = ("Start with card #1: it's the most dangerous. Each card explains the problem in plain English and shows the fix."
               if worst in ("critical", "high") else "None of them are urgent, but they're worth fixing.")
    on_path = {f.key for p in paths for f in p.findings}
    others = [f for f in result.findings if f.key not in on_path]
    others.sort(key=lambda f: (-severity_rank(f.severity), f.file, f.line))
    other_html = ""
    if others:
        rows = "".join(
            f"<tr><td>{_sev_pill(f.severity)}</td><td>{escape(f.title)}</td><td><span class='cmd'>{escape(f.file)}:{f.line}</span></td>"
            f"<td>{escape(f.check_id)} <span class='muted'>({escape(f.source)})</span></td></tr>" for f in others[:300])
        more = f"<p class='muted small'>Showing 300 of {len(others)}.</p>" if len(others) > 300 else ""
        other_html = (f"<h2 style='margin:36px 0 6px'>Other things to tidy up</h2>"
                      f"<p class='muted'>These problems are not part of an attack path right now, but they make one easier to create later.</p>"
                      f"<div class='card'><table><thead><tr><th>Risk</th><th>Problem</th><th>Where</th><th>Check</th></tr></thead><tbody>{rows}</tbody></table>{more}</div>")
    warnings = "".join(f"<li>{escape(w)}</li>" for w in result.warnings)
    warn_html = f'<div class="card"><strong>Notes</strong><ul class="small">{warnings}</ul></div>' if warnings else ""
    cards = "".join(_card(i, p, folder_arg) for i, p in enumerate(paths, start=1))
    when = _dt.datetime.now().strftime("%d %b %Y, %H:%M")
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>cloudpath report</title><style>{CSS}</style></head>
<body><main>
<h1>cloudpath report</h1>
<div class="muted small">{escape(result.target)} &middot; {when} &middot; {len(result.resources)} things checked</div>
<div class="hero">
  <div class="verdict">{escape(verdict)}</div>
  <div class="counts">{pills}</div>
  <p class="muted" style="margin-bottom:0">{escape(sub)}</p>
</div>
{warn_html}
{cards}
{other_html}
<footer>Made by cloudpath {__version__}. Checks used: {escape(", ".join(result.scanners_used))}.
cloudpath only reads your files. It never connects to your cloud account.</footer>
</main></body></html>"""
