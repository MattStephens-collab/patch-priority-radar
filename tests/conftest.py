import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def kev_sample():
    return json.loads((FIXTURES / "kev_sample.json").read_text(encoding="utf-8"))
