#!/bin/sh
# cloudpath installer for macOS and Linux.
#   curl -LsSf https://raw.githubusercontent.com/kenguvagandhi/cloudpath/main/install.sh | sh
# It installs uv (a fast Python tool installer) if you don't have it, then cloudpath.
# You don't need Python installed: uv downloads a private copy if needed.
set -eu

REPO="${CLOUDPATH_REPO:-https://github.com/kenguvagandhi/cloudpath}"
SOURCE="${CLOUDPATH_SOURCE:-git+${REPO}}"   # set CLOUDPATH_SOURCE=cloudpath to install from PyPI

say() { printf '\033[1m%s\033[0m\n' "$*"; }

if ! command -v uv >/dev/null 2>&1; then
  say "Installing uv (used to install cloudpath)..."
  curl -LsSf https://astral.sh/uv/install.sh | sh
  # make uv usable in this same terminal
  [ -f "$HOME/.local/bin/env" ] && . "$HOME/.local/bin/env"
  export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
fi

say "Installing cloudpath..."
case "$SOURCE" in
  git+*|http*) FULL="cloudpath[full] @ ${SOURCE}"; CORE="cloudpath @ ${SOURCE}" ;;
  /*)          FULL="cloudpath[full] @ file://${SOURCE}"; CORE="cloudpath @ file://${SOURCE}" ;;
  *)           FULL="${SOURCE}[full]"; CORE="${SOURCE}" ;;
esac
# Python 3.12: every dependency has ready-made builds for it, so nothing needs compiling.
PY=3.12
if ! uv tool install --force --python "$PY" "$FULL"; then
  say "The optional AI extras couldn't be installed on this machine; installing the core tool (it still fully works)..."
  uv tool uninstall cloudpath >/dev/null 2>&1 || true
  uv tool install --force --python "$PY" "$CORE"
fi
# Checkov adds hundreds of extra checks. It lives in its own environment so it can't clash with cloudpath.
say "Adding the extra Checkov scanner (optional)..."
if uv tool install --force --python "$PY" checkov >/dev/null 2>&1; then
  echo "  Checkov added."
else
  echo "  Skipped Checkov. cloudpath still works fully without it."
fi
uv tool update-shell >/dev/null 2>&1 || true
export PATH="$HOME/.local/bin:$PATH"

echo
say "cloudpath is installed!"
echo "Try it now:"
echo
echo "    cloudpath demo"
echo
echo "(If your terminal says 'command not found', open a new terminal window and try again.)"
