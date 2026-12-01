import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

sqlalchemy = pytest.importorskip("sqlalchemy")

from agents.secrets_agent import _is_placeholder, _mask_secret, _scan_line  # noqa: E402


def test_mask_secret_never_exposes_full_value():
    secret = "AKIAIOSFODNN7REALKEY"
    masked = _mask_secret(secret)
    assert masked == "AKIA****LKEY"
    assert secret not in masked


def test_detects_aws_and_github_tokens_with_redaction():
    aws_hits = _scan_line('AWS_KEY = "AKIAIOSFODNN7REALKEY"', "config.py", 10)
    assert len(aws_hits) == 1
    assert aws_hits[0]["severity"] == "critical"
    assert "AKIAIOSFODNN7REALKEY" not in aws_hits[0]["description"]
    assert "AKIA****LKEY" in aws_hits[0]["description"]

    gh_hits = _scan_line('TOKEN = "ghp_a9B8c7D6e5F4g3H2i1J0kLmNoPqRsTuVwXyZ"', "deploy.py", 4)
    assert len(gh_hits) == 1
    assert gh_hits[0]["severity"] == "critical"


def test_ignores_placeholders_and_env_lookups():
    assert _is_placeholder("your_api_key_here", 'API_KEY = "your_api_key_here"')
    assert _scan_line('API_KEY = os.getenv("API_KEY")', "settings.py", 3) == []
    assert _scan_line('SECRET_KEY = "changeme_please_replace"', "settings.py", 4) == []
