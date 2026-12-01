import logging
import math
import os
import re
from pathlib import Path

from agents.common import is_ignored, load_aegisignore
from db.database import SessionLocal
from db.models import Finding

logger = logging.getLogger("aegis.secrets")

MAX_FILES = 1_500
MAX_FILE_BYTES = 512_000
MAX_FINDINGS = 40
SKIP_DIRS = {
    "node_modules", ".git", ".venv", "venv", "env", "__pycache__", ".next", "dist",
    "build", ".idea", ".vscode", "site-packages", ".mypy_cache", ".pytest_cache", "aegis_tests",
}
SCAN_EXTS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".json", ".yaml", ".yml",
    ".toml", ".ini", ".cfg", ".conf", ".env", ".sh", ".bash", ".properties", ".xml",
}
SKIP_FILENAMES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock"}

# High-confidence provider/format signatures: (name, regex, severity)
PROVIDER_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("Private Key Material", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"), "critical"),
    ("AWS Access Key ID", re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), "critical"),
    ("GitHub Personal Access Token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"), "critical"),
    ("Stripe Live Secret Key", re.compile(r"\b([sr]k_live_[0-9A-Za-z]{16,})\b"), "critical"),
    ("Slack Token", re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b"), "high"),
    ("Google API Key", re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"), "high"),
    ("Groq API Key", re.compile(r"\b(gsk_[A-Za-z0-9]{20,})\b"), "high"),
    ("OpenAI / Anthropic Key", re.compile(r"\b(sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,})\b"), "high"),
    ("Database URL with Credentials", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s/]+:([^@\s/]{4,})@[^\s/]+"), "critical"),
    ("Hardcoded JWT Token", re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"), "high"),
]

# Generic assignment pattern: key = "value" or key: "value"
GENERIC_ASSIGN = re.compile(
    r"""(?i)\b([A-Za-z0-9_.-]*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|client[_-]?secret|jwt[_-]?secret|signing[_-]?key|private[_-]?key)[A-Za-z0-9_.-]*)\s*[:=]\s*["']([^"'\n]{8,120})["']"""
)

PLACEHOLDER_HINTS = re.compile(
    r"(?i)(?:example|changeme|placeholder|replace[_-]?me|your[_-]|paste[_-]|dummy|sample|test[_-]?|fake|mock|redacted|localhost|127\.0\.0\.1|\*{3,}|x{4,}|0{5,}|12345)"
)
ENV_LOOKUP_HINT = re.compile(r"(?i)(?:os\.getenv|os\.environ|process\.env|getenv|environ\.get|\$\{[A-Z0-9_]+\})")


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _mask_secret(value: str) -> str:
    value = value.strip()
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}****{value[-4:]}"


def _is_placeholder(value: str, line: str) -> bool:
    if PLACEHOLDER_HINTS.search(value) or ENV_LOOKUP_HINT.search(line):
        return True
    if value.startswith(("<", "${", "{{", "%(")):
        return True
    if len(set(value)) <= 3:
        return True
    return False


def _scan_line(line: str, rel: str, line_no: int) -> list[dict]:
    hits: list[dict] = []
    stripped = line.strip()
    if not stripped or stripped.startswith("#") and "BEGIN " not in stripped:
        # Still allow .env files or commented-out private keys, skip ordinary prose comments
        if not rel.endswith(".env") and not rel.endswith(".env.example"):
            return hits

    matched_spans: list[tuple[int, int]] = []
    for name, rx, severity in PROVIDER_PATTERNS:
        m = rx.search(line)
        if not m:
            continue
        secret_val = m.group(1) if m.lastindex else m.group(0)
        if _is_placeholder(secret_val, line) and "PRIVATE KEY" not in name:
            continue
        matched_spans.append(m.span())
        masked = "[PRIVATE KEY BLOCK]" if "PRIVATE KEY" in name else _mask_secret(secret_val)
        hits.append({
            "severity": severity,
            "title": f"Hardcoded secret: {name}",
            "description": (
                f"Detected {name} ({masked}) in {rel}:{line_no}. "
                "Move credentials to environment variables or a secret manager and rotate the exposed value."
            ),
            "file_path": rel,
            "line_number": line_no,
        })

    if not matched_spans:
        for m in GENERIC_ASSIGN.finditer(line):
            key_name, val = m.group(1), m.group(2)
            if _is_placeholder(val, line):
                continue
            # Require reasonable randomness/entropy for generic assignments to avoid false positives
            if _shannon_entropy(val) < 2.8 and len(val) < 16:
                continue
            hits.append({
                "severity": "high",
                "title": f"Hardcoded credential in '{key_name}'",
                "description": (
                    f"Potential hardcoded secret assigned to '{key_name}' ({_mask_secret(val)}) in {rel}:{line_no}. "
                    "Load secrets from environment variables instead of committing them to source control."
                ),
                "file_path": rel,
                "line_number": line_no,
            })
            break
    return hits


class SecretsAgent:
    def __init__(self, project_id: int, repo_path: str):
        self.project_id = project_id
        self.root = Path(repo_path)

    def _iter_target_files(self) -> list[Path]:
        patterns = load_aegisignore(self.root)
        found: list[Path] = []
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for name in sorted(filenames):
                if name in SKIP_FILENAMES or name.endswith(".env.example"):
                    continue
                full = Path(dirpath) / name
                rel = full.relative_to(self.root).as_posix()
                if is_ignored(rel, patterns):
                    continue
                if full.suffix.lower() in SCAN_EXTS or name.startswith(".env"):
                    found.append(full)
                    if len(found) >= MAX_FILES:
                        return found
        return found

    def run(self) -> dict:
        files = self._iter_target_files()
        findings: list[dict] = []
        for path in files:
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    continue
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            rel = path.relative_to(self.root).as_posix()
            for line_no, line in enumerate(text.splitlines(), 1):
                findings.extend(_scan_line(line, rel, line_no))
                if len(findings) >= MAX_FINDINGS:
                    break
            if len(findings) >= MAX_FINDINGS:
                break

        sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        findings.sort(key=lambda f: (sev_rank.get(f["severity"], 9), f["file_path"] or "", f["line_number"] or 0))
        saved = findings[:MAX_FINDINGS]
        saved.append({
            "severity": "info",
            "title": f"Secrets scanned: {len(files)} files",
            "description": f"{len(files)} file(s) scanned for hardcoded credentials and API keys; {len(findings)} issue(s) found.",
            "file_path": None,
            "line_number": None,
        })

        with SessionLocal() as db:
            for f in saved:
                db.add(Finding(project_id=self.project_id, agent="secrets", **f))
            db.commit()

        return {
            "files_scanned": len(files),
            "secrets_found": len(findings),
            "findings_saved": len(saved),
        }
