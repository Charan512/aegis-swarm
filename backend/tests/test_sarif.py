import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from api.sarif import render_sarif


def test_render_sarif_structure_and_levels():
    project = {"id": 42, "name": "demo-app"}
    findings = [
        {
            "id": 1,
            "agent": "secrets",
            "severity": "critical",
            "title": "Hardcoded secret: AWS Access Key ID",
            "description": "Detected AWS key AKIA****MPLE",
            "file_path": "app/config.py",
            "line_number": 12,
            "fix_explanation": "Use os.getenv('AWS_ACCESS_KEY_ID')",
            "fix_effort": "trivial",
        },
        {
            "id": 2,
            "agent": "sast",
            "severity": "medium",
            "title": "SAST: sql-injection",
            "description": "Raw SQL string interpolation",
            "file_path": "app/db.py",
            "line_number": 30,
        },
        {
            "id": 3,
            "agent": "recon",
            "severity": "info",
            "title": "Route: GET /health",
            "description": "Auth: no",
            "file_path": "app/main.py",
            "line_number": 5,
        },
        {
            "id": 4,
            "agent": "sast",
            "severity": "high",
            "status": "false_positive",
            "title": "SAST: dismissed-finding",
            "description": "Dismissed by user",
            "file_path": "app/db.py",
            "line_number": 45,
        },
    ]

    doc = render_sarif(project, findings)
    assert doc["version"] == "2.1.0"
    assert len(doc["runs"]) == 1

    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "Aegis Swarm"
    # Info findings are excluded from SARIF results
    assert len(run["results"]) == 2
    assert len(run["tool"]["driver"]["rules"]) == 2

    first = run["results"][0]
    assert first["level"] == "error"
    assert first["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "app/config.py"
    assert first["locations"][0]["physicalLocation"]["region"]["startLine"] == 12
    assert "Suggested fix (trivial effort)" in first["message"]["text"]

    second = run["results"][1]
    assert second["level"] == "warning"
