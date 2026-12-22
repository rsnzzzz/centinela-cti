import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
SAMPLES = ROOT / "samples"


@pytest.fixture
def sample():
    def _read(name: str, binary: bool = False):
        p = SAMPLES / name
        return p.read_bytes() if binary else p.read_text(encoding="utf-8")

    return _read
