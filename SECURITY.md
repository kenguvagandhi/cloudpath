# Security policy

## Reporting a vulnerability

Please don't open a public issue. Use GitHub's **Report a vulnerability** button (Security tab → Advisories) to send a private report. We aim to reply within 7 days.

## What cloudpath does with your files

- It reads `.tf`, `.yaml` and `.yml` files in the folder you name. It never connects to a cloud account or cluster.
- `cloudpath fix` writes only the files listed in the diff it shows you, and only after you confirm (or pass `--yes`).
- Nothing leaves your machine unless you connect the optional AI assistant (`cloudpath setup`). Then the attack-path description and the files on that path are sent to Anthropic's API during a scan. `--no-ai` turns this off for any command.
- The API key is stored in your system keychain when one is available, otherwise in a config file readable only by you.

The files in `src/cloudpath/demo_data/` are insecure **on purpose**. Never deploy them.
