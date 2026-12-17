import shutil
from pathlib import Path

import pytest

DEMO = Path(__file__).resolve().parent.parent / "src" / "cloudpath" / "demo_data"


@pytest.fixture
def demo_copy(tmp_path: Path) -> Path:
    dst = tmp_path / "demo"
    shutil.copytree(DEMO, dst)
    return dst


def write(root: Path, rel: str, text: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p
