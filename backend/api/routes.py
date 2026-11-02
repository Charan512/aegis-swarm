import io
import os
import re
import shutil
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel
from sqlalchemy.orm import Session

from api.report_html import render_report, safe_filename
from db.database import BACKEND_DIR, get_db
from db.models import AttackChain, Finding, GeneratedTest, Project
from orchestrator.graph import run_scan

router = APIRouter()

UPLOAD_DIR = (BACKEND_DIR / os.getenv("UPLOAD_DIR", "./uploads")).resolve()
MAX_UPLOAD_BYTES = 100 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 500 * 1024 * 1024
MAX_ZIP_ENTRIES = 20_000
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _project_dict(p: Project) -> dict:
    return {
        "id": p.id, "name": p.name, "status": p.status, "repo_path": p.repo_path,
        "created_at": p.created_at.isoformat() if p.created_at else None,
        "launch_score": p.launch_score,
    }


def _finding_dict(f: Finding) -> dict:
    return {
        "id": f.id, "project_id": f.project_id, "agent": f.agent, "severity": f.severity,
        "title": f.title, "description": f.description, "file_path": f.file_path,
        "line_number": f.line_number,
        "created_at": f.created_at.isoformat() if f.created_at else None,
        "fix_before": f.fix_before, "fix_after": f.fix_after,
        "fix_explanation": f.fix_explanation, "fix_effort": f.fix_effort,
    }


def _chain_dict(c: AttackChain) -> dict:
    return {
        "id": c.id, "project_id": c.project_id, "title": c.title, "description": c.description,
        "severity": c.severity,
        "finding_ids": [int(x) for x in c.finding_ids.split(",") if x] if c.finding_ids else [],
        "created_at": c.created_at.isoformat() if c.created_at else None,
    }


def _test_dict(t: GeneratedTest) -> dict:
    return {
        "id": t.id, "finding_id": t.finding_id, "kind": t.kind, "framework": t.framework,
        "file_name": t.file_name, "title": t.title, "runnable": bool(t.runnable), "note": t.note,
        "source": t.source, "code": t.code,
    }


TESTS_README = """Aegis Swarm generated security tests
====================================

What these are
- Security regression tests generated from the findings of your Aegis Swarm scan. Each one asserts the
  SECURE behaviour, so it is EXPECTED to FAIL until the matching finding is fixed, and to PASS afterwards.
- They were machine-generated: read them before running them. They only use in-process test clients (no
  network), but they do import your application code.

Setup
- Unzip the aegis_tests/ folder into the ROOT of your repository, next to your application code.

Python (pytest)
    pip install pytest httpx fastapi      # Flask projects need flask instead of fastapi
    python -m pytest aegis_tests

JavaScript (jest + supertest)
    npm install --save-dev jest supertest
    npx jest --testMatch "**/aegis_tests/test_*.js"
  The Express app must be exported (module.exports = app) to be testable.

Tests marked "not runnable" in the Aegis report need a small change first; see the comment at the top of
the file.
"""


def _get_project(db: Session, project_id: int) -> Project:
    project = db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    return project


def _safe_extract(zip_path: Path, dest: Path) -> None:
    with zipfile.ZipFile(zip_path) as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ZIP_ENTRIES:
            raise HTTPException(status_code=400, detail="Zip contains too many files")
        if sum(i.file_size for i in infos) > MAX_UNCOMPRESSED_BYTES:
            raise HTTPException(status_code=400, detail="Zip is too large when extracted")
        dest_resolved = dest.resolve()
        for info in infos:
            if not (dest / info.filename).resolve().is_relative_to(dest_resolved):
                raise HTTPException(status_code=400, detail="Zip contains an unsafe path")
        zf.extractall(dest)


def _unwrap_single_root(dest: Path) -> None:
    """If the archive holds exactly one top-level folder, lift its contents up one level and drop the wrapper."""
    junk = {"__MACOSX", ".DS_Store"}  # macOS adds these next to the real folder
    entries = [e for e in dest.iterdir() if e.name not in junk]
    if len(entries) != 1 or not entries[0].is_dir():
        return
    try:
        for name in junk:
            leftover = dest / name
            if leftover.is_dir():
                shutil.rmtree(leftover, ignore_errors=True)
            elif leftover.exists():
                leftover.unlink()
        # park the wrapper under a temporary name first, so a child that shares its name can move up
        parked = dest / ".aegis-unwrap"
        entries[0].rename(parked)
        for child in parked.iterdir():
            shutil.move(str(child), str(dest / child.name))
        parked.rmdir()
    except OSError as exc:
        raise HTTPException(status_code=500, detail="Could not unpack the archive") from exc


@router.get("/health")
def health():
    return {"status": "ok", "version": "0.1.0"}


@router.post("/projects")
def create_project(
    file: UploadFile = File(...),
    name: str | None = Form(None),
    db: Session = Depends(get_db),
):
    filename = Path(file.filename or "upload.zip").name
    if not filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Please upload a .zip file")

    project = Project(name=name or Path(filename).stem, status="pending", repo_path="")
    db.add(project)
    db.commit()
    db.refresh(project)

    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    zip_path = UPLOAD_DIR / f"project_{project.id}.zip"
    extract_dir = UPLOAD_DIR / f"project_{project.id}"
    try:
        size = 0
        with zip_path.open("wb") as out:
            while chunk := file.file.read(1024 * 1024):
                size += len(chunk)
                if size > MAX_UPLOAD_BYTES:
                    raise HTTPException(status_code=413, detail="Upload exceeds 100 MB")
                out.write(chunk)
        if not zipfile.is_zipfile(zip_path):
            raise HTTPException(status_code=400, detail="File is not a valid zip archive")
        extract_dir.mkdir(parents=True, exist_ok=True)
        _safe_extract(zip_path, extract_dir)
        _unwrap_single_root(extract_dir)
    except HTTPException:
        project.status = "failed"
        db.commit()
        shutil.rmtree(extract_dir, ignore_errors=True)
        raise

    project.repo_path = str(extract_dir)
    project.status = "scanning"
    db.commit()

    run_scan(project.id, str(extract_dir))  # synchronous for now
    db.refresh(project)
    return {"project_id": project.id, "status": project.status}


GITHUB_MAX_BYTES = 50 * 1024 * 1024
GITHUB_HOSTS = {"api.github.com", "codeload.github.com"}  # the zipball endpoint redirects to codeload
GITHUB_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
GITHUB_TOKEN_PLACEHOLDER = "optional_for_private_repos"


class GithubScanRequest(BaseModel):
    github_url: str
    name: str | None = None


class _GithubRedirects(urllib.request.HTTPRedirectHandler):
    """Follow redirects only to https GitHub hosts, and never forward the token to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urlparse(newurl)
        if target.scheme != "https" or target.hostname not in GITHUB_HOSTS:
            raise urllib.error.URLError("redirect to a non-GitHub host refused")
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and target.hostname != urllib.parse.urlparse(req.full_url).hostname:
            new.headers.pop("Authorization", None)
        return new


def _parse_github_url(url: str) -> tuple[str, str]:
    bad = HTTPException(status_code=400, detail="Please enter a valid GitHub repository URL (https://github.com/owner/repo)")
    if not url.startswith("https://github.com/"):
        raise bad
    parts = [p for p in urllib.parse.urlparse(url.strip()).path.split("/") if p]
    if len(parts) < 2:
        raise bad
    owner, repo = parts[0], parts[1].removesuffix(".git")
    if not all(GITHUB_NAME_RE.match(x) and x not in {".", ".."} for x in (owner, repo)):
        raise bad
    return owner, repo


def _download_github_zip(owner: str, repo: str, dest: Path) -> None:
    headers = {"User-Agent": "aegis-swarm", "Accept": "application/vnd.github+json"}
    token = os.getenv("GITHUB_TOKEN", "").strip()
    if token and token != GITHUB_TOKEN_PLACEHOLDER:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(f"https://api.github.com/repos/{owner}/{repo}/zipball/HEAD", headers=headers)
    opener = urllib.request.build_opener(_GithubRedirects)
    too_large = HTTPException(status_code=413, detail="Repository too large to scan")
    try:
        with opener.open(request, timeout=30) as resp:
            declared = resp.headers.get("Content-Length")
            if declared and declared.isdigit() and int(declared) > GITHUB_MAX_BYTES:
                raise too_large
            size = 0
            with dest.open("wb") as out:
                while chunk := resp.read(1024 * 1024):
                    size += len(chunk)
                    if size > GITHUB_MAX_BYTES:
                        raise too_large
                    out.write(chunk)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise HTTPException(status_code=404, detail="Repository not found or private") from exc
        if exc.code == 401:
            raise HTTPException(status_code=401, detail="GitHub rejected the access token (GITHUB_TOKEN)") from exc
        if exc.code in (403, 429):
            raise HTTPException(status_code=429, detail="GitHub rate limit reached. Set GITHUB_TOKEN for a higher limit.") from exc
        raise HTTPException(status_code=502, detail=f"GitHub returned an error ({exc.code})") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise HTTPException(status_code=502, detail="Could not reach GitHub") from exc


@router.post("/projects/github")
def create_project_from_github(body: GithubScanRequest, db: Session = Depends(get_db)):
    owner, repo = _parse_github_url(body.github_url)
    name = (body.name or "").strip()[:80] or repo

    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    tmp_zip = UPLOAD_DIR / f"github_{uuid.uuid4().hex}.zip"
    try:
        _download_github_zip(owner, repo, tmp_zip)
        if not zipfile.is_zipfile(tmp_zip):
            raise HTTPException(status_code=502, detail="GitHub did not return a valid zip archive")

        project = Project(name=name, status="pending", repo_path="")  # created only after a good download
        db.add(project)
        db.commit()
        db.refresh(project)
    except BaseException:
        tmp_zip.unlink(missing_ok=True)
        raise

    zip_path = UPLOAD_DIR / f"project_{project.id}.zip"
    extract_dir = UPLOAD_DIR / f"project_{project.id}"
    try:
        tmp_zip.replace(zip_path)
        extract_dir.mkdir(parents=True, exist_ok=True)
        _safe_extract(zip_path, extract_dir)
        _unwrap_single_root(extract_dir)
    except BaseException:
        project.status = "failed"
        db.commit()
        shutil.rmtree(extract_dir, ignore_errors=True)
        tmp_zip.unlink(missing_ok=True)
        raise

    project.repo_path = str(extract_dir)
    project.status = "scanning"
    db.commit()

    run_scan(project.id, str(extract_dir))  # synchronous, same pipeline as POST /projects
    db.refresh(project)
    return {"project_id": project.id, "status": project.status, "name": project.name}


@router.get("/projects")
def list_projects(db: Session = Depends(get_db)):
    rows = db.query(Project).order_by(Project.id.desc()).all()
    return [
        {
            "id": p.id, "name": p.name, "status": p.status, "launch_score": p.launch_score,
            "created_at": p.created_at.isoformat() if p.created_at else None,
        }
        for p in rows
    ]


@router.get("/projects/{project_id}")
def get_project(project_id: int, db: Session = Depends(get_db)):
    return _project_dict(_get_project(db, project_id))


@router.get("/projects/{project_id}/findings")
def get_findings(project_id: int, db: Session = Depends(get_db)):
    _get_project(db, project_id)
    rows = db.query(Finding).filter(Finding.project_id == project_id).order_by(Finding.id).all()
    rows.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 9))
    return [_finding_dict(f) for f in rows]


@router.get("/projects/{project_id}/chains")
def get_chains(project_id: int, db: Session = Depends(get_db)):
    _get_project(db, project_id)
    rows = db.query(AttackChain).filter(AttackChain.project_id == project_id).order_by(AttackChain.id).all()
    return [_chain_dict(c) for c in rows]


@router.get("/projects/{project_id}/report/download")
def download_report(project_id: int, db: Session = Depends(get_db)):
    project = _get_project(db, project_id)
    html_report = render_report(
        _project_dict(project), get_findings(project_id, db), get_chains(project_id, db), get_tests(project_id, db)
    )
    return Response(
        content=html_report.encode("utf-8"),
        media_type="text/html; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="aegis-report-{safe_filename(project.name)}.html"',
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
        },
    )


@router.get("/projects/{project_id}/tests")
def get_tests(project_id: int, db: Session = Depends(get_db)):
    _get_project(db, project_id)
    rows = db.query(GeneratedTest).filter(GeneratedTest.project_id == project_id).order_by(GeneratedTest.id).all()
    return [_test_dict(t) for t in rows]


@router.get("/projects/{project_id}/tests/download")
def download_tests(project_id: int, db: Session = Depends(get_db)):
    _get_project(db, project_id)
    rows = db.query(GeneratedTest).filter(GeneratedTest.project_id == project_id).order_by(GeneratedTest.id).all()
    if not rows:
        raise HTTPException(status_code=404, detail="No generated tests for this project")

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("README.txt", TESTS_README)
        for t in rows:
            if re.fullmatch(r"[a-z0-9_]+\.(py|js)", t.file_name or ""):  # never trust a stored name as a zip path
                zf.writestr(f"aegis_tests/{t.file_name}", t.code)
    return Response(
        content=buffer.getvalue(), media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="aegis-tests-project-{project_id}.zip"'},
    )


@router.get("/projects/{project_id}/report")
def get_report(project_id: int, db: Session = Depends(get_db)):
    project = _get_project(db, project_id)
    findings = get_findings(project_id, db)
    chains = get_chains(project_id, db)
    generated = db.query(GeneratedTest).filter(
        GeneratedTest.project_id == project_id, GeneratedTest.file_name != "conftest.py").count()
    count = lambda sev: sum(1 for f in findings if f["severity"] == sev)  # noqa: E731
    return {
        "project": _project_dict(project),
        "launch_score": project.launch_score,
        "findings": findings,
        "attack_chains": chains,
        "generated_tests": generated,
        "summary": f"{count('critical')} critical, {count('high')} high, {count('medium')} medium findings",
    }
