"""Where cloudpath keeps the optional Anthropic API key: the OS keychain, or a private config file."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Optional

SERVICE = "cloudpath"
USER = "anthropic-api-key"


def config_file() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or (os.environ.get("APPDATA") if os.name == "nt" else None) \
        or str(Path.home() / ".config")
    return Path(base) / "cloudpath" / "config.json"


def _keyring():
    try:
        import keyring

        keyring.get_keyring()
        return keyring
    except Exception:  # noqa: BLE001 - no usable keychain (e.g. headless Linux)
        return None


def get_api_key() -> Optional[str]:
    if os.environ.get("ANTHROPIC_API_KEY"):
        return os.environ["ANTHROPIC_API_KEY"]
    kr = _keyring()
    if kr:
        try:
            key = kr.get_password(SERVICE, USER)
            if key:
                return key
        except Exception:  # noqa: BLE001
            pass
    f = config_file()
    if f.exists():
        try:
            return json.loads(f.read_text()).get("anthropic_api_key")
        except ValueError:
            return None
    return None


def has_credentials() -> bool:
    if get_api_key() or os.environ.get("ANTHROPIC_AUTH_TOKEN"):
        return True
    # A browser sign-in made with the `ant` CLI also works with the SDK.
    if shutil.which("ant"):
        try:
            out = subprocess.run(["ant", "auth", "status"], capture_output=True, text=True, timeout=10).stdout
            return "(active)" in out
        except (OSError, subprocess.TimeoutExpired):
            return False
    return False


def save_api_key(key: str) -> str:
    """Store the key. Returns where it was stored, in words."""
    kr = _keyring()
    if kr:
        try:
            kr.set_password(SERVICE, USER, key)
            return "your system keychain"
        except Exception:  # noqa: BLE001
            pass
    f = config_file()
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(json.dumps({"anthropic_api_key": key}))
    try:
        f.chmod(stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    return str(f)


def forget_api_key() -> None:
    kr = _keyring()
    if kr:
        try:
            kr.delete_password(SERVICE, USER)
        except Exception:  # noqa: BLE001
            pass
    f = config_file()
    if f.exists():
        f.unlink()
