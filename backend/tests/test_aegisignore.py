import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

pytest.importorskip("sqlalchemy")
from agents.common import is_ignored, load_aegisignore  # noqa: E402


def test_load_and_match_aegisignore(tmp_path):
    (tmp_path / ".aegisignore").write_text(
        "# Ignore test fixtures and generated files\n"
        "tests/fixtures/\n"
        "*.min.js\n"
        "demo/sample.py\n",
        encoding="utf-8",
    )
    patterns = load_aegisignore(tmp_path)
    assert patterns == ["tests/fixtures/", "*.min.js", "demo/sample.py"]

    assert is_ignored("tests/fixtures/bad.py", patterns) is True
    assert is_ignored("frontend/static/app.min.js", patterns) is True
    assert is_ignored("demo/sample.py", patterns) is True
    assert is_ignored("app/main.py", patterns) is False
