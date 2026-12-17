"""The `cloudpath` command."""

from __future__ import annotations

import os
import shutil
import sys
import webbrowser
from pathlib import Path
from typing import List, Optional

import typer
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.syntax import Syntax

from . import __version__
from .engine import CloudpathError, scan as run_scan
from .models import SEVERITY_WORDS, ScanResult, severity_rank

app = typer.Typer(add_completion=False, no_args_is_help=True, rich_markup_mode="rich",
                  help="Find attack paths in your Terraform and Kubernetes files, explained in plain English.\n\n"
                       "New here? Run [bold]cloudpath demo[/bold].")
console = Console()
DEBUG = False
DEMO_DIR = Path(__file__).resolve().parent / "demo_data"
COLORS = {"critical": "red", "high": "dark_orange", "medium": "blue", "low": "green"}


# ---------------------------------------------------------------------------
# shared helpers
# ---------------------------------------------------------------------------

def _analyze(folder: Path, ai: bool, with_fixes: bool = True, extra_scanners: bool = True) -> ScanResult:
    from .remediate.fixes import propose

    with console.status("Reading your files and looking for attack paths..."):
        result = run_scan(folder, extra_scanners=extra_scanners)
    use_ai = False
    if ai:
        from .llm import assistant
        use_ai = assistant.available()
    if with_fixes:
        with console.status("Working out and testing fixes..."):
            for p in result.paths:
                p.fix = propose(Path(result.target), result, p)
                if use_ai and not p.fix.validated:
                    from .llm import assistant
                    try:
                        ai_fix = assistant.propose_fix(Path(result.target), result, p)
                    except Exception:  # noqa: BLE001 - AI is a bonus; never break the scan
                        ai_fix = None
                    if ai_fix:
                        p.fix = ai_fix
    if use_ai and result.paths:
        from .llm import assistant
        with console.status("Asking the AI assistant to explain each path..."):
            for p in result.paths:
                try:
                    assistant.explain(p)
                except Exception as exc:  # noqa: BLE001
                    result.warnings.append(f"AI explanations were skipped ({type(exc).__name__}). "
                                           "Built-in explanations are shown instead.")
                    break
    return result


def _print_summary(result: ScanResult) -> None:
    if not result.paths:
        console.print(Panel("[bold green]No attack paths found.[/bold green] "
                            "cloudpath found no route from the internet to your important data.",
                            border_style="green"))
    else:
        n = len(result.paths)
        console.print(Panel(f"[bold]Found {n} way{'s' if n != 1 else ''} an attacker could get from the internet "
                            f"to something important.[/bold]", border_style="red"))
        for i, p in enumerate(result.paths, start=1):
            color = COLORS.get(p.severity, "white")
            fix = "  [green]fix ready[/green]" if p.fix and p.fix.validated else ""
            console.print(f" [bold]{i}.[/bold] [{color}]{SEVERITY_WORDS[p.severity]}[/{color}]  {p.title}  "
                          f"[dim]{p.id}[/dim]{fix}")
    others = len({f.key for f in result.findings} - {f.key for p in result.paths for f in p.findings})
    if others:
        console.print(f"\n [dim]+ {others} smaller issue(s) listed in the report.[/dim]")
    for w in result.warnings:
        console.print(f" [yellow]Note:[/yellow] {escape(w)}")


def _write_reports(result: ScanResult, out_dir: Path, formats: List[str], folder_arg: str) -> Optional[Path]:
    from .report import html, markdown, sarif

    out_dir.mkdir(parents=True, exist_ok=True)
    html_path = None
    for fmt in formats:
        fmt = fmt.strip().lower()
        if fmt == "html":
            html_path = out_dir / "index.html"
            html_path.write_text(html.render(result, folder_arg), encoding="utf-8")
        elif fmt in ("md", "markdown"):
            (out_dir / "report.md").write_text(markdown.render(result, folder_arg), encoding="utf-8")
        elif fmt == "sarif":
            (out_dir / "cloudpath.sarif").write_text(sarif.render(result), encoding="utf-8")
        elif fmt == "json":
            (out_dir / "report.json").write_text(result.model_dump_json(indent=2), encoding="utf-8")
        else:
            raise CloudpathError(f"'{fmt}' isn't a report format cloudpath knows.", "Use html, md, sarif or json.")
    return html_path


def _open(html_path: Optional[Path], no_open: bool) -> None:
    if not html_path:
        return
    console.print(f"\n[bold]Your report:[/bold] {html_path}")
    if os.environ.get("CODESPACES") or os.environ.get("CI"):
        console.print("[dim]In Codespaces: right-click the file in the Explorer and choose "
                      "'Open with Live Preview', or run `cloudpath demo --serve`.[/dim]")
        return
    if not no_open:
        try:
            webbrowser.open(html_path.resolve().as_uri())
        except Exception:  # noqa: BLE001
            pass


def _serve(out_dir: Path, port: int) -> None:
    import functools
    import http.server

    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(out_dir))
    console.print(f"\nServing the report at [bold]http://localhost:{port}[/bold]  (press Ctrl+C to stop)")
    with http.server.ThreadingHTTPServer(("127.0.0.1", port), handler) as srv:
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass


def _fail_check(result: ScanResult, fail_on: Optional[str]) -> None:
    if not fail_on or fail_on.lower() == "never":
        return
    if fail_on.lower() not in ("low", "medium", "high", "critical"):
        raise CloudpathError(f"--fail-on '{fail_on}' isn't a risk level.", "Use low, medium, high, critical or never.")
    worst = result.max_severity()
    if worst and severity_rank(worst) >= severity_rank(fail_on.lower()):
        raise typer.Exit(code=1)


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------

@app.command()
def demo(
    folder: Path = typer.Option(Path("cloudpath-demo"), "--into", help="Where to copy the example files."),
    no_open: bool = typer.Option(False, "--no-open", help="Don't open the report in a browser."),
    serve: bool = typer.Option(False, "--serve", help="Serve the report on a local web address (handy in Codespaces)."),
    no_ai: bool = typer.Option(False, "--no-ai", help="Don't use the AI assistant, even if it's set up."),
) -> None:
    """Try cloudpath on a built-in, deliberately insecure example. No setup needed."""
    if not folder.exists():
        shutil.copytree(DEMO_DIR, folder, ignore=shutil.ignore_patterns("__pycache__"))
        console.print(f"Copied the example shop's files into [bold]{folder}/[/bold] (they are safe to edit).")
    result = _analyze(folder, ai=not no_ai)
    _print_summary(result)
    out = Path("cloudpath-report")
    html_path = _write_reports(result, out, ["html"], str(folder))
    _open(html_path, no_open or serve)
    console.print(f"\n[bold]Next:[/bold] fix everything with [cyan]cloudpath fix {folder}[/cyan], "
                  f"then run [cyan]cloudpath scan {folder}[/cyan] again.\n"
                  "Scan your own project with [cyan]cloudpath scan path/to/your/folder[/cyan].")
    if serve:
        _serve(out, 8000)


@app.command()
def scan(
    folder: Path = typer.Argument(Path("."), help="Folder with your Terraform (.tf) and/or Kubernetes (.yaml) files."),
    output: Path = typer.Option(Path("cloudpath-report"), "--output", "-o", help="Folder to write the report to."),
    fmt: str = typer.Option("html", "--format", "-f", help="Report formats, comma-separated: html, md, sarif, json."),
    no_open: bool = typer.Option(False, "--no-open", help="Don't open the report in a browser."),
    no_ai: bool = typer.Option(False, "--no-ai", help="Don't use the AI assistant, even if it's set up."),
    fail_on: Optional[str] = typer.Option(None, "--fail-on",
                                          help="For CI: exit with code 1 if a path at this risk or higher is found "
                                               "(low, medium, high, critical)."),
) -> None:
    """Scan a folder and make a report."""
    result = _analyze(folder, ai=not no_ai)
    _print_summary(result)
    html_path = _write_reports(result, output, fmt.split(","), str(folder))
    if html_path:
        _open(html_path, no_open)
    else:
        console.print(f"\nReports written to [bold]{output}/[/bold]")
    if result.paths:
        console.print(f"\n[bold]Next:[/bold] run [cyan]cloudpath fix {folder}[/cyan] to fix them one by one.")
    _fail_check(result, fail_on)


@app.command()
def fix(
    folder: Path = typer.Argument(Path("."), help="The folder you scanned."),
    path_id: Optional[str] = typer.Option(None, "--path", "-p", help="Fix just this attack path (e.g. CP-1A2B3C)."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Apply fixes without asking."),
    pr: bool = typer.Option(False, "--pr", help="Open a GitHub pull request instead of changing files here."),
    no_ai: bool = typer.Option(False, "--no-ai", help="Don't use the AI assistant, even if it's set up."),
) -> None:
    """Show each fix and apply it if you say yes."""
    from .remediate import fixes

    done = 0
    skipped: set = set()
    while True:
        result = _analyze(folder, ai=not no_ai, extra_scanners=False)
        root = Path(result.target)
        todo = [p for p in result.paths if p.id not in skipped and (path_id is None or p.id.lower() == path_id.lower())]
        if path_id and not todo and done == 0:
            raise CloudpathError(f"There is no attack path called {path_id} in this folder.",
                                 f"Run `cloudpath scan {folder}` to see the current IDs.")
        if not todo:
            break
        p = todo[0]
        color = COLORS.get(p.severity, "white")
        console.rule(f"[{color}]{SEVERITY_WORDS[p.severity]}[/{color}]  {escape(p.title)}")
        console.print(escape(p.summary) + "\n")
        if not (p.fix and p.fix.validated):
            console.print("[yellow]cloudpath can't fix this one automatically. Here's what to change:[/yellow]")
            for m in (p.fix.manual_steps if p.fix else []):
                console.print(f"  - {escape(m)}")
            skipped.add(p.id)
            continue
        console.print(f"[bold]Fix:[/bold] {escape(p.fix.summary)}" + ("  [dim](suggested by AI)[/dim]" if p.fix.source == "ai" else ""))
        console.print(Syntax(p.fix.diff, "diff", theme="ansi_dark", background_color="default"))
        console.print("[dim]Checked: with this change the attack path is gone and nothing new breaks.[/dim]")
        action = "Open a pull request with this fix?" if pr else "Apply this fix?"
        if not yes and not typer.confirm(action, default=True):
            skipped.add(p.id)
            continue
        if pr:
            from .remediate.pr import open_pr
            msg = open_pr(root, p, sorted(p.fix.files))
            console.print(f"[green]{msg}[/green]")
            skipped.add(p.id)  # files here are unchanged; move on to the next path
        else:
            changed = fixes.apply(root, p.fix)
            console.print(f"[green]Done.[/green] Changed: {', '.join(changed)}")
        for m in p.fix.manual_steps:
            console.print(f"  [dim]Also worth doing:[/dim] {escape(m)}")
        done += 1
        if path_id:
            break
    if done:
        console.print(f"\n[bold green]{done} fix(es) {'proposed' if pr else 'applied'}.[/bold green] "
                      f"Review the changes (for example with `git diff`) before you deploy them.")
    elif not skipped:
        console.print("[green]Nothing to fix: no attack paths found.[/green]")


@app.command()
def setup(
    forget: bool = typer.Option(False, "--forget", help="Remove the saved API key."),
) -> None:
    """Optional: connect an AI assistant for even friendlier explanations and smarter fixes."""
    from .llm import config

    if forget:
        config.forget_api_key()
        console.print("Removed the saved key. cloudpath will use its built-in explanations.")
        return
    console.print(Panel(
        "cloudpath works fully without this. With the AI assistant connected, it also:\n"
        " - rewrites each explanation for your exact setup\n"
        " - suggests fixes for problems that have no built-in fix (every fix is still checked by re-scanning)\n\n"
        "Only the files on an attack path are sent to Anthropic's API, and only when you scan.\n"
        "Use [bold]--no-ai[/bold] on any command to turn it off.\n\n"
        "Easiest sign-in: install the Anthropic CLI and run [cyan]ant auth login[/cyan] (no key to copy).\n"
        "Or paste an API key from https://console.anthropic.com/settings/keys below.",
        title="Connect an AI assistant (optional)"))
    try:
        import anthropic  # noqa: F401
    except ImportError:
        console.print("[yellow]First install the AI extras:[/yellow] " + escape('pip install "cloudpath[ai]"'))
        raise typer.Exit(code=1)
    key = typer.prompt("Anthropic API key (input is hidden; press Enter to skip)", default="", hide_input=True,
                       show_default=False).strip()
    if not key:
        console.print("Skipped. You can run `cloudpath setup` any time.")
        return
    if not key.startswith("sk-ant-"):
        console.print("[yellow]That doesn't look like an Anthropic API key (they start with sk-ant-). Not saved.[/yellow]")
        raise typer.Exit(code=1)
    where = config.save_api_key(key)
    console.print(f"[green]Saved to {where}.[/green] Try it: cloudpath demo")


@app.command()
def doctor() -> None:
    """Check that everything is set up, with a fix for anything that isn't."""
    ok = True

    def line(good: bool, what: str, help_text: str = "", optional: bool = False) -> None:
        nonlocal ok
        mark = "[green]OK[/green]  " if good else ("[yellow]--[/yellow]  " if optional else "[red]NO[/red]  ")
        console.print(f" {mark}{escape(what)}" + (f"\n      [dim]{escape(help_text)}[/dim]" if not good and help_text else ""))
        if not good and not optional:
            ok = False

    console.print(f"[bold]cloudpath {__version__}[/bold] on Python {sys.version.split()[0]}\n")
    line(sys.version_info >= (3, 9), "Python 3.9 or newer", "Install a newer Python, or use the one-line installer.")
    for mod, pip in [("hcl2", "python-hcl2"), ("yaml", "pyyaml"), ("networkx", "networkx"), ("pydantic", "pydantic")]:
        try:
            __import__(mod)
            line(True, f"{pip} installed")
        except ImportError:
            line(False, f"{pip} installed", f"Run: pip install {pip}")
    try:
        run_scan(DEMO_DIR, extra_scanners=False)
        line(True, "Built-in demo scans correctly")
    except Exception as exc:  # noqa: BLE001
        line(False, "Built-in demo scans correctly", f"{type(exc).__name__}: {exc}")
    from .scanners import checkov, trivy
    line(checkov.command() is not None, "Checkov (extra checks)",
         "Optional. Install with: uv tool install checkov  (or: pipx install checkov)", optional=True)
    line(trivy.available(), "Trivy (extra checks)", "Optional. See https://trivy.dev for install steps.", optional=True)
    from .llm import config
    try:
        import anthropic  # noqa: F401
        have_sdk = True
    except ImportError:
        have_sdk = False
    line(have_sdk and config.has_credentials(), "AI assistant connected (friendlier explanations)",
         "Optional. Run: cloudpath setup", optional=True)
    line(shutil.which("git") is not None, "git (needed only for --pr)", "Optional. Install git.", optional=True)
    line(shutil.which("gh") is not None, "GitHub CLI (needed only for --pr)", "Optional. See https://cli.github.com",
         optional=True)
    console.print("\n[bold green]All good![/bold green] Run `cloudpath demo`." if ok
                  else "\n[bold red]Something needs fixing (see above).[/bold red]")
    if not ok:
        raise typer.Exit(code=1)


@app.command()
def version() -> None:
    """Show the cloudpath version."""
    console.print(__version__)


@app.callback()
def _root(debug: bool = typer.Option(False, "--debug", help="Show full error details.")) -> None:
    global DEBUG
    DEBUG = debug


def main() -> None:
    try:
        rc = app(standalone_mode=False)
        sys.exit(rc if isinstance(rc, int) else 0)
    except CloudpathError as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        if exc.hint:
            console.print(f"[dim]Try this:[/dim] {escape(exc.hint)}")
        sys.exit(2)
    except typer.Exit as exc:
        sys.exit(exc.exit_code)
    except typer.Abort:
        console.print("Cancelled.")
        sys.exit(1)
    except KeyboardInterrupt:
        console.print("\nStopped.")
        sys.exit(130)
    except Exception as exc:  # noqa: BLE001
        import click

        if isinstance(exc, click.ClickException):
            exc.show()
            sys.exit(exc.exit_code)
        if DEBUG or "--debug" in sys.argv:
            raise
        console.print(f"[red]Something went wrong: {type(exc).__name__}: {escape(str(exc))}[/red]")
        console.print("[dim]Run the same command with --debug for details, and please open an issue at "
                      "https://github.com/kenguvagandhi/cloudpath/issues[/dim]")
        sys.exit(1)


if __name__ == "__main__":
    main()
