import json
import subprocess
from pathlib import Path

from typer.testing import CliRunner

from cloudpath.cli import app
from cloudpath.engine import scan
from cloudpath.report import html, markdown, sarif

runner = CliRunner()


def test_reports_render(demo_copy: Path):
    result = scan(demo_copy, extra_scanners=False)
    page = html.render(result, "demo")
    assert page.startswith("<!DOCTYPE html>") and "How an attacker would do it" in page
    assert "<script" not in page  # fully self-contained, no remote code
    md = markdown.render(result)
    assert md.count("```mermaid") == len(result.paths)
    doc = json.loads(sarif.render(result))
    assert doc["version"] == "2.1.0" and doc["runs"][0]["results"]


def test_html_escapes_user_content(tmp_path: Path):
    (tmp_path / "x.tf").write_text(
        'resource "aws_s3_bucket" "b" {\n  bucket = "<script>alert(1)</script>"\n  acl = "public-read"\n}\n')
    page = html.render(scan(tmp_path, extra_scanners=False))
    assert "<script>alert(1)</script>" not in page


def test_cli_demo_scan_fix(tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    r = runner.invoke(app, ["demo", "--no-open", "--no-ai"])
    assert r.exit_code == 0, r.output
    assert (tmp_path / "cloudpath-report" / "index.html").exists()
    r = runner.invoke(app, ["scan", "cloudpath-demo", "--no-open", "--no-ai", "--fail-on", "high"])
    assert r.exit_code == 1
    r = runner.invoke(app, ["fix", "cloudpath-demo", "--yes", "--no-ai"])
    assert r.exit_code == 0, r.output
    r = runner.invoke(app, ["scan", "cloudpath-demo", "--no-open", "--no-ai", "--fail-on", "low", "-f", "md,sarif,json"])
    assert r.exit_code == 0, r.output


def test_fix_as_pull_request_commits_on_a_branch(demo_copy: Path):
    from cloudpath.remediate import fixes
    from cloudpath.remediate.pr import open_pr

    def git(*a):
        subprocess.run(["git", *a], cwd=demo_copy, check=True, capture_output=True)

    git("init", "-q")
    git("config", "user.email", "test@example.com")
    git("config", "user.name", "test")
    git("add", ".")
    git("commit", "-qm", "init")
    result = scan(demo_copy, extra_scanners=False)
    p = result.paths[0]
    p.fix = fixes.propose(demo_copy, result, p)
    fixes.apply(demo_copy, p.fix)
    msg = open_pr(demo_copy, p, sorted(p.fix.files), push=False)
    assert "cloudpath/fix-" in msg
    branches = subprocess.run(["git", "branch"], cwd=demo_copy, capture_output=True, text=True).stdout
    assert f"cloudpath/fix-{p.id.lower()}" in branches
    status = subprocess.run(["git", "status", "--porcelain"], cwd=demo_copy, capture_output=True, text=True).stdout
    assert status.strip() == ""  # back on the original branch, files unchanged
