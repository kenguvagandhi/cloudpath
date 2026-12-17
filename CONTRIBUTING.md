# Contributing

Thanks for helping! First-time contributors are very welcome.

## Set up

```bash
git clone https://github.com/kenguvagandhi/cloudpath
cd cloudpath
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest
```

Or click **Open in GitHub Codespaces** and everything is ready.

## Good first contributions

- **Improve an explanation.** All the wording lives in `src/cloudpath/rules/attack_paths.yaml`. If anything in a report confused you, it will confuse others: please send a fix.
- **Add a pattern.** Add an entry to `attack_paths.yaml` with a `match` block (see the comments at the top of the file), then add a scenario test in `tests/test_scenarios.py`.
- **Add a fix.** Write a small generator in `src/cloudpath/remediate/fixes.py` and register it in `GENERATORS`. It must keep edits inside one resource's lines. cloudpath re-scans automatically to check the fix.
- **Teach the graph something new** (for example Lambda function URLs or load balancers) in `src/cloudpath/graph/build.py`.

## Rules of thumb

- Output is for people with no security background: short sentences, no unexplained jargon.
- Every new detection needs a test that shows it fires, and one that shows a safe setup does **not** fire.
- `pytest` must pass, and `cloudpath demo` must still find exactly the planted paths (`tests/test_demo.py`).
