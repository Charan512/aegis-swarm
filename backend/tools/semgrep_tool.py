import json
import logging
import os
import shutil
import subprocess
import sys
from pathlib import Path

logger = logging.getLogger("aegis.semgrep")


def run_semgrep(repo_path: str) -> list[dict]:
    # The venv's Scripts/bin dir is not on PATH unless the venv is activated, so search it too.
    search_path = os.pathsep.join([str(Path(sys.executable).parent), os.environ.get("PATH", "")])
    exe = shutil.which("semgrep", path=search_path)
    if not exe:
        logger.warning("semgrep is not installed; skipping static analysis")
        return []

    try:
        proc = subprocess.run(
            [exe, "--config=auto", "--json", repo_path],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600,
            env={**os.environ, "PYTHONUTF8": "1"},
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.warning("semgrep failed to run: %s", exc)
        return []

    if not proc.stdout.strip():
        logger.warning("semgrep produced no output: %s", proc.stderr[:200])
        return []
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        logger.warning("semgrep output was not valid JSON")
        return []

    return [
        {
            "rule_id": r.get("check_id", ""),
            "message": r.get("extra", {}).get("message", ""),
            "severity": r.get("extra", {}).get("severity", ""),
            "path": r.get("path", ""),
            "line": r.get("start", {}).get("line"),
        }
        for r in data.get("results", [])
    ]
