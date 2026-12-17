# FAQ

**Do I need an AWS account or a Kubernetes cluster?**
No. cloudpath only reads files on your computer. It never connects to any cloud.

**Do I need an API key?**
No. Every feature works without one. With the optional AI assistant connected (`cloudpath setup`), explanations are written for your exact files, and cloudpath can suggest fixes for cases it has no built-in fix for.

**What gets sent to the AI assistant?**
Only when the AI assistant is connected, and only during a scan: the description of each attack path and the files on that path. Use `--no-ai` on any command to send nothing, or `cloudpath setup --forget` to disconnect.

**Can a fix break my setup?**
Before offering a fix, cloudpath applies it to a temporary copy of your files, scans the copy again, and only offers the fix if the attack path is gone and no new problem appeared. That checks security, not your app's behaviour, so review the change (for example with `git diff`) and test before you deploy. `cloudpath fix --pr` puts each fix in its own pull request so your normal review applies.

**What's the difference between an "attack path" and the "other things to tidy up"?**
An attack path is a complete route from the internet to something valuable. Fix those first. The other items are single problems that aren't part of a route today but could become one later.

**What do the risk levels mean?**
Each step in a path gets a score for how easy it is, and the target gets a score for how valuable it is. Multiplied together, they give a 0 to 10 score: 8+ is **Critical: fix today**, 6+ **High: fix this week**, 4+ **Medium**, below that **Low**.

**Why doesn't cloudpath flag my server even though it has a powerful role?**
cloudpath reports paths an outsider can realistically walk. A server that requires IMDSv2 can't leak its keys through a simple SSRF bug, so that chain is broken. The over-broad role still shows under "Other things to tidy up".

**It says "Skipped file.tf: it isn't valid Terraform".**
cloudpath couldn't read that file, so it scanned everything else. Run `terraform validate` to find the typo.

**Which files does it read?**
Every `.tf`, `.yaml` and `.yml` file in the folder you name and its subfolders, except `.terraform`, `.git`, `.venv` and `node_modules`. Terraform modules from the registry and Helm templates aren't expanded yet.

**Can I use it in CI?**
Yes: use the GitHub Action (see the README), or run `cloudpath scan . --no-open --fail-on high` in any CI system. It exits with code 1 when it finds a path at that risk or higher.
