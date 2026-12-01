import difflib
import io
import json
import logging
import os
import queue
import re
import shutil
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
from pathlib import Path

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from api.report_html import render_report, safe_filename
from api.sarif import render_sarif
from db.database import BACKEND_DIR, SessionLocal, get_db
from db.models import AttackChain, Finding, GeneratedTest, Project
from orchestrator.graph import compute_score, run_scan
from queue_client import (
    CHANNEL_PREFIX,
    enqueue_scan,
    get_redis,
    local_subscription,
    publish_progress,
    redis_configured,
)

router = APIRouter()
logger = logging.getLogger("aegis.api")

UPLOAD_DIR = (BACKEND_DIR / os.getenv("UPLOAD_DIR", "./uploads")).resolve()
MAX_UPLOAD_BYTES = 100 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 500 * 1024 * 1024
MAX_ZIP_ENTRIES = 20_000
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _project_dict(p: Project) -> dict:
    return {
        "id": p.id, "name": p.name, "status": p.status,
        "current_stage": p.current_stage, "progress_message": p.progress_message,
        "source_url": p.source_url,
        "repo_path": p.repo_path,
        "created_at": p.created_at.isoformat() if p.created_at else None,
        "launch_score": p.launch_score,
    }


def _finding_dict(f: Finding) -> dict:
    return {
        "id": f.id, "project_id": f.project_id, "agent": f.agent, "severity": f.severity,
        "title": f.title, "description": f.description, "file_path": f.file_path,
        "line_number": f.line_number, "status": getattr(f, "status", None) or "open",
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
    return {"status": "ok", "version": "0.2.0", "queue": "redis" if redis_configured() else "background"}


def _dispatch_scan(project_id: int, repo_path: str, background_tasks: BackgroundTasks) -> None:
    publish_progress(project_id, stage="queued", status="scanning", message="Scan queued")
    if redis_configured():
        try:
            enqueue_scan(project_id, repo_path)
        except Exception as exc:
            with SessionLocal() as db:
                p = db.get(Project, project_id)
                if p is not None:
                    p.status = "failed"
                    p.current_stage = "failed"
                    p.progress_message = "Could not enqueue scan job"
                    db.commit()
            raise HTTPException(status_code=503, detail="Scan queue unavailable") from exc
    else:
        background_tasks.add_task(run_scan, project_id, repo_path)


@router.post("/projects", status_code=202)
def create_project(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    name: str | None = Form(None),
    db: Session = Depends(get_db),
):
    filename = Path(file.filename or "upload.zip").name
    if not filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Please upload a .zip file")

    project = Project(name=name or Path(filename).stem, status="pending", current_stage="queued", repo_path="")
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
        project.current_stage = "failed"
        db.commit()
        shutil.rmtree(extract_dir, ignore_errors=True)
        raise

    project.repo_path = str(extract_dir)
    project.status = "scanning"
    db.commit()

    _dispatch_scan(project.id, str(extract_dir), background_tasks)
    return {"project_id": project.id, "status": project.status, "name": project.name}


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
        with opener.open(request, timeout=60) as resp:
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
        logger.warning("GitHub HTTP error for %s/%s: %s", owner, repo, exc.code)
        raise HTTPException(status_code=502, detail=f"GitHub returned an error ({exc.code})") from exc
    except TimeoutError as exc:
        logger.warning("GitHub download timed out for %s/%s: %s", owner, repo, exc)
        raise HTTPException(status_code=504, detail="Timed out downloading repository from GitHub") from exc
    except (urllib.error.URLError, OSError) as exc:
        logger.warning("GitHub download failed for %s/%s: %s", owner, repo, exc)
        raise HTTPException(status_code=502, detail=f"Could not reach GitHub ({type(exc).__name__})") from exc


@router.post("/projects/github", status_code=202)
def create_project_from_github(
    body: GithubScanRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    owner, repo = _parse_github_url(body.github_url)
    name = (body.name or "").strip()[:80] or repo

    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    tmp_zip = UPLOAD_DIR / f"github_{uuid.uuid4().hex}.zip"
    try:
        _download_github_zip(owner, repo, tmp_zip)
        if not zipfile.is_zipfile(tmp_zip):
            raise HTTPException(status_code=502, detail="GitHub did not return a valid zip archive")

        project = Project(
            name=name, status="pending", current_stage="queued",
            source_url=body.github_url.strip(), repo_path="",
        )  # created only after a good download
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
        project.current_stage = "failed"
        db.commit()
        shutil.rmtree(extract_dir, ignore_errors=True)
        tmp_zip.unlink(missing_ok=True)
        raise

    project.repo_path = str(extract_dir)
    project.status = "scanning"
    db.commit()

    _dispatch_scan(project.id, str(extract_dir), background_tasks)
    return {"project_id": project.id, "status": project.status, "name": project.name}


@router.get("/projects")
def list_projects(db: Session = Depends(get_db)):
    rows = db.query(Project).order_by(Project.id.desc()).all()
    return [
        {
            "id": p.id, "name": p.name, "status": p.status,
            "current_stage": p.current_stage, "source_url": p.source_url,
            "launch_score": p.launch_score,
            "created_at": p.created_at.isoformat() if p.created_at else None,
        }
        for p in rows
    ]


@router.delete("/projects/{project_id}")
def delete_project(project_id: int, db: Session = Depends(get_db)):
    project = _get_project(db, project_id)
    db.query(AttackChain).filter(AttackChain.project_id == project_id).delete()
    db.query(GeneratedTest).filter(GeneratedTest.project_id == project_id).delete()
    db.query(Finding).filter(Finding.project_id == project_id).delete()
    db.delete(project)
    db.commit()

    shutil.rmtree(UPLOAD_DIR / f"project_{project_id}", ignore_errors=True)
    (UPLOAD_DIR / f"project_{project_id}.zip").unlink(missing_ok=True)
    return {"deleted": True, "project_id": project_id}


@router.post("/projects/{project_id}/rescan", status_code=202)
def rescan_project(project_id: int, background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    project = _get_project(db, project_id)
    if project.status == "scanning":
        raise HTTPException(status_code=409, detail="A scan is already running for this project")

    extract_dir = UPLOAD_DIR / f"project_{project.id}"
    if project.source_url:
        owner, repo = _parse_github_url(project.source_url)
        UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
        tmp_zip = UPLOAD_DIR / f"github_{uuid.uuid4().hex}.zip"
        try:
            _download_github_zip(owner, repo, tmp_zip)
            if not zipfile.is_zipfile(tmp_zip):
                raise HTTPException(status_code=502, detail="GitHub did not return a valid zip archive")
            shutil.rmtree(extract_dir, ignore_errors=True)
            extract_dir.mkdir(parents=True, exist_ok=True)
            zip_path = UPLOAD_DIR / f"project_{project.id}.zip"
            tmp_zip.replace(zip_path)
            _safe_extract(zip_path, extract_dir)
            _unwrap_single_root(extract_dir)
            project.repo_path = str(extract_dir)
        except BaseException:
            tmp_zip.unlink(missing_ok=True)
            raise
    elif not project.repo_path or not Path(project.repo_path).is_dir():
        raise HTTPException(status_code=400, detail="Original project files are no longer on disk; please re-upload the archive")

    db.query(AttackChain).filter(AttackChain.project_id == project_id).delete()
    db.query(GeneratedTest).filter(GeneratedTest.project_id == project_id).delete()
    db.query(Finding).filter(Finding.project_id == project_id).delete()
    project.launch_score = None
    project.status = "scanning"
    project.current_stage = "queued"
    project.progress_message = "Re-scan queued"
    db.commit()

    _dispatch_scan(project.id, project.repo_path, background_tasks)
    return {"project_id": project.id, "status": project.status, "name": project.name}


VALID_FINDING_STATUSES = {"open", "false_positive", "accepted_risk", "resolved"}


class FindingStatusUpdate(BaseModel):
    status: str


@router.patch("/projects/{project_id}/findings/{finding_id}")
def update_finding_status(
    project_id: int,
    finding_id: int,
    body: FindingStatusUpdate,
    db: Session = Depends(get_db),
):
    project = _get_project(db, project_id)
    next_status = body.status.strip().lower()
    if next_status not in VALID_FINDING_STATUSES:
        raise HTTPException(status_code=400, detail=f"Invalid status; must be one of {sorted(VALID_FINDING_STATUSES)}")
    finding = db.get(Finding, finding_id)
    if not finding or finding.project_id != project_id:
        raise HTTPException(status_code=404, detail="Finding not found")

    finding.status = next_status
    db.flush()
    rows = (
        db.query(Finding.id, Finding.agent, Finding.severity, Finding.file_path, Finding.line_number, Finding.status)
        .filter(Finding.project_id == project_id, Finding.severity != "info")
        .all()
    )
    project.launch_score = compute_score(rows)
    db.commit()
    db.refresh(finding)
    return {"finding": _finding_dict(finding), "launch_score": project.launch_score}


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


@router.get("/projects/{project_id}/events")
def stream_project_events(project_id: int, db: Session = Depends(get_db)):
    project = _get_project(db, project_id)
    initial = {
        "project_id": project.id,
        "stage": project.current_stage or ("complete" if project.status == "complete" else "queued"),
        "status": project.status,
        "message": project.progress_message,
    }

    def event_stream():
        yield f"data: {json.dumps(initial)}\n\n"
        if initial["status"] in ("complete", "failed"):
            return

        if redis_configured():
            client = get_redis()
            pubsub = client.pubsub()
            pubsub.subscribe(f"{CHANNEL_PREFIX}{project_id}")
            try:
                while True:
                    msg = pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
                    if msg and msg.get("data"):
                        data = json.loads(msg["data"])
                        yield f"data: {json.dumps(data)}\n\n"
                        if data.get("status") in ("complete", "failed"):
                            break
                    else:
                        with SessionLocal() as check_db:
                            p = check_db.get(Project, project_id)
                            if p and p.status in ("complete", "failed"):
                                done = {
                                    "project_id": p.id, "stage": p.current_stage or p.status,
                                    "status": p.status, "message": p.progress_message,
                                }
                                yield f"data: {json.dumps(done)}\n\n"
                                break
                        yield ": heartbeat\n\n"
            finally:
                pubsub.close()
        else:
            with local_subscription(project_id) as q:
                while True:
                    try:
                        data = q.get(timeout=1.0)
                        yield f"data: {json.dumps(data)}\n\n"
                        if data.get("status") in ("complete", "failed"):
                            break
                    except queue.Empty:
                        with SessionLocal() as check_db:
                            p = check_db.get(Project, project_id)
                            if p and p.status in ("complete", "failed"):
                                done = {
                                    "project_id": p.id, "stage": p.current_stage or p.status,
                                    "status": p.status, "message": p.progress_message,
                                }
                                yield f"data: {json.dumps(done)}\n\n"
                                break
                        yield ": heartbeat\n\n"

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.get("/projects/{project_id}/patches/download")
def download_patches(project_id: int, db: Session = Depends(get_db)):
    project = _get_project(db, project_id)
    rows = (
        db.query(Finding)
        .filter(
            Finding.project_id == project_id,
            Finding.fix_before.isnot(None),
            Finding.fix_after.isnot(None),
        )
        .order_by(Finding.id)
        .all()
    )
    open_fixes = [f for f in rows if (getattr(f, "status", None) or "open") == "open"]
    if not open_fixes:
        raise HTTPException(status_code=404, detail="No remediation patches available for this project")

    root = Path(project.repo_path) if project.repo_path else None
    diffs: list[str] = []
    for f in open_fixes:
        rel = f.file_path or "unknown"
        before_lines = (f.fix_before or "").splitlines(keepends=True)
        after_lines = (f.fix_after or "").splitlines(keepends=True)
        if before_lines and not before_lines[-1].endswith("\n"):
            before_lines[-1] += "\n"
        if after_lines and not after_lines[-1].endswith("\n"):
            after_lines[-1] += "\n"

        patched = False
        if root and f.file_path:
            candidate = (root / f.file_path).resolve()
            if candidate.is_file() and candidate.is_relative_to(root.resolve()):
                orig_text = candidate.read_text(encoding="utf-8", errors="ignore")
                if f.fix_before in orig_text:
                    new_text = orig_text.replace(f.fix_before, f.fix_after, 1)
                    patch_lines = list(difflib.unified_diff(
                        orig_text.splitlines(keepends=True),
                        new_text.splitlines(keepends=True),
                        fromfile=f"a/{rel}",
                        tofile=f"b/{rel}",
                    ))
                    if patch_lines:
                        diffs.append(f"# Finding #{f.id}: {f.title}\n" + "".join(patch_lines))
                        patched = True

        if not patched:
            patch_lines = list(difflib.unified_diff(
                before_lines,
                after_lines,
                fromfile=f"a/{rel}",
                tofile=f"b/{rel}",
            ))
            if patch_lines:
                diffs.append(f"# Finding #{f.id}: {f.title}\n" + "".join(patch_lines))

    return Response(
        content="\n".join(diffs).encode("utf-8"),
        media_type="text/x-diff; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="aegis-fixes-{safe_filename(project.name)}.diff"'},
    )


@router.get("/projects/{project_id}/report/sarif")
def download_sarif(project_id: int, db: Session = Depends(get_db)):
    project = _get_project(db, project_id)
    findings = get_findings(project_id, db)
    sarif_doc = render_sarif(_project_dict(project), findings)
    return Response(
        content=json.dumps(sarif_doc, indent=2).encode("utf-8"),
        media_type="application/sarif+json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="aegis-report-{safe_filename(project.name)}.sarif"'},
    )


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
    open_findings = [f for f in findings if (f.get("status") or "open") == "open"]
    count = lambda sev: sum(1 for f in open_findings if f["severity"] == sev)  # noqa: E731
    return {
        "project": _project_dict(project),
        "launch_score": project.launch_score,
        "findings": findings,
        "attack_chains": chains,
        "generated_tests": generated,
        "summary": f"{count('critical')} critical, {count('high')} high, {count('medium')} medium findings",
    }
