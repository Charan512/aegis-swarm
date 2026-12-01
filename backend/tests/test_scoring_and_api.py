import io
import sys
import zipfile
from types import SimpleNamespace
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def test_compute_score_deduplication_and_agent_cap():
    pytest.importorskip("langgraph")
    from orchestrator.graph import compute_score

    # Same file & line reported by recon (high) and sast (critical) -> counts once as critical (20)
    findings = [
        SimpleNamespace(id=1, agent="recon", severity="high", file_path="app.py", line_number=10),
        SimpleNamespace(id=2, agent="sast", severity="critical", file_path="app.py", line_number=10),
        # 3 more criticals from sast -> capped at 25 total for sast
        SimpleNamespace(id=3, agent="sast", severity="critical", file_path="app.py", line_number=20),
        SimpleNamespace(id=4, agent="sast", severity="critical", file_path="app.py", line_number=30),
    ]
    assert compute_score(findings) == 75


def test_api_health_and_upload_validation(tmp_path, monkeypatch):
    pytest.importorskip("fastapi")
    pytest.importorskip("sqlalchemy")
    pytest.importorskip("langgraph")
    if sys.version_info < (3, 10):
        pytest.skip("Aegis Swarm backend requires Python 3.10+")
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    import db.database as database
    import main

    test_engine = create_engine(
        f"sqlite:///{(tmp_path / 'test.db').as_posix()}",
        connect_args={"check_same_thread": False},
    )
    TestSession = sessionmaker(bind=test_engine, autoflush=False, autocommit=False)
    monkeypatch.setattr(database, "engine", test_engine)
    monkeypatch.setattr(database, "SessionLocal", TestSession)
    monkeypatch.setattr("api.routes.SessionLocal", TestSession)
    monkeypatch.setattr("api.routes.UPLOAD_DIR", tmp_path / "uploads")
    database.Base.metadata.create_all(bind=test_engine)

    def override_get_db():
        s = TestSession()
        try:
            yield s
        finally:
            s.close()

    main.app.dependency_overrides[database.get_db] = override_get_db
    try:
        with TestClient(main.app) as client:
            res = client.get("/health")
            assert res.status_code == 200
            assert res.json()["status"] == "ok"

            # Non-zip upload rejected
            bad = client.post("/projects", files={"file": ("notes.txt", b"hello", "text/plain")})
            assert bad.status_code == 400

            # Zip with path traversal rejected
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr("../../evil.py", "print('pwned')")
            buf.seek(0)
            trav = client.post("/projects", files={"file": ("evil.zip", buf.read(), "application/zip")})
            assert trav.status_code == 400
    finally:
        main.app.dependency_overrides.clear()
