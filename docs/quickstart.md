# Your first scan in 5 minutes

No security knowledge needed. You don't need an AWS account either.

## 1. Install (1 minute)

Pick one:

- **No install:** open the project page on GitHub and click **Open in GitHub Codespaces**. A terminal opens in your browser with cloudpath ready.
- **macOS / Linux:** open Terminal and paste:
  ```bash
  curl -LsSf https://raw.githubusercontent.com/kenguvagandhi/cloudpath/main/install.sh | sh
  ```
- **Windows:** open PowerShell (search "PowerShell" in the Start menu) and paste:
  ```powershell
  irm https://raw.githubusercontent.com/kenguvagandhi/cloudpath/main/install.ps1 | iex
  ```

If `cloudpath` isn't found afterwards, close the terminal and open a new one.

## 2. Run the demo (1 minute)

```bash
cloudpath demo
```

cloudpath copies a small, deliberately insecure online shop into a folder called `cloudpath-demo`, scans it, and opens a report in your browser. (In Codespaces, run `cloudpath demo --serve` and open the link.)

## 3. Read one card (2 minutes)

Each card in the report is one **attack path**: a chain of small mistakes that together let an outsider reach something valuable. Read the first card from top to bottom:

1. **The title** says what could happen.
2. **The boxes and arrows** show the chain, from "Anyone on the internet" to the valuable thing.
3. **How an attacker would do it** walks through each step.
4. **How to fix it** shows the exact change, in red (removed) and green (added).
5. **Why is this dangerous?** is a short lesson. Open it!

## 4. Fix it (1 minute)

```bash
cloudpath fix cloudpath-demo
```

For each path, cloudpath shows the change and asks `Apply this fix? [Y/n]`. Press Enter to accept. Then scan again:

```bash
cloudpath scan cloudpath-demo
```

You should see **No attack paths found.**

## 5. Try your own files

```bash
cloudpath scan path/to/your/project
```

cloudpath looks for `.tf` (Terraform) and `.yaml` / `.yml` (Kubernetes) files in that folder and every folder inside it.

Stuck? Run `cloudpath doctor`. It checks everything and tells you what to do.
