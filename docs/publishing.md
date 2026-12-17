# Publishing checklist (for maintainers)

Do these once, in order. (The GitHub username `kenguvagandhi` is already filled in everywhere.)

1. **Push to GitHub** as a public repository named `cloudpath`. The one-line installers and the Codespaces button work from this point.
2. **Check the PyPI name.** Search pypi.org for `cloudpath`. If it's taken, change `name` in `pyproject.toml` (for example `cloudpath-scan`), and update the `pip install` lines in the README and the `CLOUDPATH_SOURCE` default in both installers.
3. **Set up PyPI trusted publishing.** On pypi.org: Account → Publishing → add a pending publisher with this repository, workflow `release.yml` and environment `pypi`. No tokens are needed.
4. **Release.** Tag and push:
   ```bash
   git tag v0.1.0 && git push origin v0.1.0
   ```
   This publishes to PyPI and pushes the Docker image to `ghcr.io/<you>/cloudpath`. Make the package public under your GitHub profile → Packages.
5. **Make the Action usable as `@v1`.**
   ```bash
   git tag -f v1 && git push -f origin v1
   ```
   Optionally list it on the GitHub Marketplace from the release page.
6. **After PyPI works**, switch the installers to PyPI by changing the `SOURCE` default to `cloudpath` (faster installs).

Before each release, check that CI is green. It runs the tests on macOS, Windows and Linux, plus a fresh-machine install followed by `cloudpath demo`.
