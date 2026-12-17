# cloudpath

**Find the ways an attacker could get from the internet to your data, explained in plain English, with one-click fixes.**

cloudpath reads your Terraform and Kubernetes files. It doesn't just list problems one by one; it connects them, for example:

> A public web server **+** the old metadata service **+** a role with `s3:*` = **anyone can steal your customer data.**

Then it shows you the smallest change that breaks the chain, checks that the change really works, and can open a pull request for you.

![A cloudpath report showing an attack path from the internet to an S3 bucket](docs/report-example.jpg)

- **No cloud account needed.** It only reads files. It never connects to AWS or your cluster.
- **No API key needed.** Everything works offline. Connecting an AI assistant is an optional extra.
- **No security background needed.** Every finding says what an attacker would do, what could happen, and how to fix it.

---

## Try it in one minute

Pick **one** of these:

### 1. In your browser, nothing to install

[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/kenguvagandhi/cloudpath)

Click the button, wait for the terminal to appear, then type:

```bash
cloudpath demo --serve
```

and open the link it prints.

### 2. On your computer

**macOS or Linux:** paste this into Terminal:

```bash
curl -LsSf https://raw.githubusercontent.com/kenguvagandhi/cloudpath/main/install.sh | sh
```

**Windows:** paste this into PowerShell:

```powershell
irm https://raw.githubusercontent.com/kenguvagandhi/cloudpath/main/install.ps1 | iex
```

Then run:

```bash
cloudpath demo
```

Your browser opens a report on a small, deliberately insecure online shop. The installers set everything up for you, including Python if you don't have it.

<details>
<summary>Other ways to install (pip, Docker)</summary>

```bash
pip install cloudpath              # if you already use Python 3.9+
pip install "cloudpath[ai]"        # plus the optional AI assistant
pipx install checkov               # optional extra checks (kept separate: its dependencies clash)
docker run --rm -v "$PWD:/src" ghcr.io/kenguvagandhi/cloudpath scan /src
```

</details>

---

## Use it on your own project

```bash
cloudpath scan path/to/your/infrastructure      # makes the report
cloudpath fix  path/to/your/infrastructure      # shows each fix and asks "Apply it? (y/n)"
```

That's it. Two more commands are there when you need them:

| Command | What it does |
|---|---|
| `cloudpath doctor` | Checks your setup and tells you exactly how to fix anything missing. |
| `cloudpath setup` | Optional: connect an AI assistant for explanations tailored to your files, and fixes for unusual cases. |

Useful options: `cloudpath fix --pr` opens a GitHub pull request instead of editing files; `--no-ai` never sends anything anywhere; `--format md,sarif,json` writes other report types.

## Add it to GitHub (for teams)

Create `.github/workflows/cloudpath.yml`:

```yaml
name: cloudpath
on: pull_request
permissions:
  contents: read
  pull-requests: write
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: kenguvagandhi/cloudpath@v1
```

Every pull request then gets a plain-English comment with any attack paths and their fixes, and results show up in the repository's **Security** tab. The check fails on high-risk paths (change it with `fail-on: critical` or `fail-on: never`).

To have the comment posted under your own GitHub account rather than the default Actions bot, save a personal access token as a repository secret (for example `CLOUDPATH_TOKEN`) and add `with: { github-token: "${{ secrets.CLOUDPATH_TOKEN }}" }` under the `uses:` line.

You can also block risky commits locally with [pre-commit](https://pre-commit.com):

```yaml
- repo: https://github.com/kenguvagandhi/cloudpath
  rev: v0.1.0
  hooks: [{ id: cloudpath }]
```

---

## What it finds

| Attack path | Example |
|---|---|
| Public data | An S3 bucket anyone on the internet can read |
| Stolen server keys | Public server + IMDSv1 + a powerful role leads to your data |
| Kubernetes to AWS takeover | Public app → its service account → an AWS role that can make itself admin |
| Container escape | Public app running in privileged mode leads to the whole machine |
| Secrets theft | Public app whose identity can read every Kubernetes secret |
| Cluster takeover | Public app bound to `cluster-admin` |
| Public role / database | A role anyone can assume; a database open to the internet |

With Checkov installed (the one-line installers include it), the report also lists hundreds of smaller best-practice checks under "Other things to tidy up".

Learn more: [Quickstart](docs/quickstart.md) · [FAQ](docs/faq.md) · [How it works](docs/how-it-works.md) · [Contributing](CONTRIBUTING.md)

## License

MIT
