import json
import logging
import os
import re
from collections import Counter
from pathlib import Path

from agents.common import is_ignored, load_aegisignore
from db.database import SessionLocal
from db.models import Finding
from llm_client import LLMUnavailable, ask_llm

logger = logging.getLogger("aegis.recon")

SKIP_DIRS = {
    "node_modules", ".git", ".venv", "venv", "env", "__pycache__", ".next", "dist",
    "build", ".idea", ".vscode", "site-packages", ".mypy_cache", ".pytest_cache",
}
PY_EXTS = {".py"}
NODE_EXTS = {".js", ".ts", ".mjs", ".cjs"}
REACT_EXTS = {".jsx", ".tsx"}
CODE_EXTS = PY_EXTS | NODE_EXTS | REACT_EXTS
MAX_FILE_BYTES = 1_000_000
MAX_ROUTES_IN_PROMPT = 200

# Depends(get_db) is a DB session, not authentication, so it is excluded.
PY_AUTH = re.compile(
    r"Depends\(\s*(?!get_db\b|get_session\b|get_database\b)"
    r"|get_current_\w+|current_user|jwt\.decode|verify_token|login_required|jwt_required"
    r"|token_required|HTTPBearer|OAuth2PasswordBearer|require_auth|Security\(",
    re.I,
)
# A bare "middleware" match would count logging/cors middleware as auth, so require an auth-ish word.
NODE_AUTH = re.compile(
    r"verifyToken|authenticate|passport|req\.user|requireAuth|isAuthenticated|jwt\.verify"
    r"|ensureLoggedIn|\bauth\b(?=\s*[,)])|(?:auth|jwt|token|session)\w*middleware",
    re.I,
)
NODE_GLOBAL_AUTH = re.compile(r"\.use\([^)]*(?:auth|jwt|passport|session|token)", re.I)
NEXT_AUTH = re.compile(
    r"getServerSession|getSession|\bauth\(\)|currentUser|getToken|verifyToken|jwt\.verify"
    r"|req\.user|authenticate|withAuth|requireAuth",
    re.I,
)

PY_ROUTE = re.compile(
    r"^\s*@(\w+)\.(get|post|put|delete|patch|head|options)\(\s*(?:path\s*=\s*)?[rf]?[\"']([^\"']*)[\"']"
)
PY_FLASK = re.compile(r"^\s*@(\w+)\.route\(\s*[rf]?[\"']([^\"']*)[\"'](.*)")
PY_DEF = re.compile(r"^\s*(async\s+)?def\s+(\w+)")
NODE_ROUTE = re.compile(
    r"(?<![\w.])(app|router|api|server|\w*Router|\w*router|\w*App)"
    r"\.(get|post|put|delete|patch|all)\(\s*([\'\"`])([^\'\"`]*)\3"
)

SENSITIVE_KEYWORDS = [
    "payment", "billing", "checkout", "card", "order", "invoice", "wallet", "transfer", "refund",
    "admin", "user", "account", "profile", "password", "token", "secret", "credential",
    "delete", "upload", "export", "internal", "config", "settings", "session",
]
PUBLIC_HINTS = ["health", "ping", "login", "signin", "register", "signup", "docs", "openapi", "static", "favicon", "public"]


def _iter_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            yield Path(dirpath) / name


def _read(path: Path) -> str:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return ""
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _rel(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()


# ---------------------------------------------------------------- STEP 1: language / framework
def detect_stack(root: Path, files: list[Path], contents: dict[Path, str]) -> dict:
    ext_counts = Counter(f.suffix.lower() for f in files)
    lang_counts = {
        "Python": sum(ext_counts[e] for e in PY_EXTS),
        "Node/JavaScript": sum(ext_counts[e] for e in NODE_EXTS),
        "React/Next.js": sum(ext_counts[e] for e in REACT_EXTS),
    }
    language = max(lang_counts, key=lang_counts.get) if any(lang_counts.values()) else "Unknown"

    scores: Counter = Counter()
    for path, text in contents.items():
        if re.search(r"\b(from|import)\s+fastapi\b", text):
            scores["FastAPI"] += 1
        if re.search(r"\b(from|import)\s+flask\b", text):
            scores["Flask"] += 1
        if re.search(r"require\(\s*['\"]express['\"]\s*\)|from\s+['\"]express['\"]", text):
            scores["Express"] += 1
    for f in files:
        rel = _rel(root, f)
        if f.name == "package.json" and re.search(r'"next"\s*:', _read(f)):
            scores["Next.js"] += 3
        elif re.match(r"next\.config\.\w+$", f.name):
            scores["Next.js"] += 3
        elif re.search(r"(^|/)(pages|app)/api/", rel) and f.suffix.lower() in CODE_EXTS:
            scores["Next.js"] += 1
    framework = scores.most_common(1)[0][0] if scores else "Unknown"
    if framework == "Next.js" and language in ("Node/JavaScript", "Unknown"):
        language = "React/Next.js"
    return {"language": language, "framework": framework}


# ---------------------------------------------------------------- STEP 2 + 3: routes and auth
def _py_routes(rel: str, text: str) -> list[dict]:
    lines = text.splitlines()
    hits = []
    for i, line in enumerate(lines):
        m = PY_ROUTE.match(line)
        if m:
            hits.append((i, [m.group(2).upper()], m.group(3), m.group(1)))
            continue
        m = PY_FLASK.match(line)
        if m:
            methods = re.findall(r"[\"'](GET|POST|PUT|DELETE|PATCH)[\"']", m.group(3), re.I) or ["GET"]
            hits.append((i, [x.upper() for x in methods], m.group(2), m.group(1)))

    router_deps = bool(re.search(r"dependencies\s*=\s*\[\s*(Depends|Security)\(", text))

    def block_start(idx: int) -> int:
        while idx > 0 and lines[idx - 1].lstrip().startswith("@"):
            idx -= 1
        return idx

    routes = []
    for n, (i, methods, path, receiver) in enumerate(hits):
        start = block_start(i)
        def_line, func = None, "unknown"
        for j in range(i, min(i + 15, len(lines))):
            dm = PY_DEF.match(lines[j])
            if dm:
                def_line, func = j, dm.group(2)
                break
        end = min((def_line if def_line is not None else i) + 10, len(lines) - 1)
        if n + 1 < len(hits):
            end = min(end, block_start(hits[n + 1][0]) - 1)
        if def_line is not None:
            for k in range(def_line + 1, end + 1):
                s = lines[k]
                if s.strip() and not s[0].isspace() and not s.startswith((")", "]", "}")):
                    end = k - 1
                    break
        end = max(end, i)
        match = PY_AUTH.search("\n".join(lines[start:end + 1]))
        status = "authenticated" if match else ("unknown" if router_deps else "unauthenticated")
        for method in methods:
            routes.append({
                "method": method, "path": path or "/", "function": func, "file": rel,
                "line": i + 1, "auth_status": status, "router": receiver,
                "auth_evidence": match.group(0) if match else ("router-level dependencies" if router_deps else ""),
            })
    return routes


def _node_routes(rel: str, text: str) -> list[dict]:
    lines = text.splitlines()
    hits = []
    for i, line in enumerate(lines):
        for m in NODE_ROUTE.finditer(line):
            path = m.group(4)
            if path.startswith("/") or path == "*":
                hits.append((i, m, path))

    routes = []
    for n, (i, m, path) in enumerate(hits):
        end = min(i + 10, len(lines) - 1)
        if n + 1 < len(hits) and hits[n + 1][0] > i:
            end = min(end, hits[n + 1][0] - 1)
        end = max(end, i)
        window = "\n".join(lines[i:end + 1])
        match = NODE_AUTH.search(window)
        global_hint = any(NODE_GLOBAL_AUTH.search(x) for x in lines[:i])
        if match:
            status, evidence = "authenticated", match.group(0)
        elif global_hint:
            status, evidence = "unknown", "global auth middleware earlier in file (scope unclear)"
        else:
            status, evidence = "unauthenticated", ""

        handler = "anonymous"
        for arg in lines[i][m.end():].split(","):
            cleaned = arg.strip().rstrip(");").strip()
            if re.fullmatch(r"[A-Za-z_$][\w$.]*", cleaned):
                handler = cleaned
        routes.append({
            "method": m.group(2).upper(), "path": path, "function": handler, "file": rel,
            "line": i + 1, "auth_status": status, "auth_evidence": evidence,
        })
    return routes


def _next_routes(rel: str, text: str) -> list[dict]:
    m = re.search(r"(?:^|/)(?:src/)?(pages|app)/api/(.*)$", rel)
    if not m:
        return []
    kind, tail = m.group(1), m.group(2)
    stem = re.sub(r"\.(js|jsx|ts|tsx)$", "", tail)
    if kind == "app":
        if stem != "route" and not stem.endswith("/route"):
            return []
        stem = stem[: -len("route")].rstrip("/")
        methods = sorted(set(re.findall(
            r"export\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|DELETE|PATCH)\b", text)))
    else:
        if stem.endswith("/index") or stem == "index":
            stem = stem[: -len("index")].rstrip("/")
        methods = sorted(set(re.findall(r"req\.method\s*===?\s*['\"](GET|POST|PUT|DELETE|PATCH)['\"]", text)))
    path = "/api" + (("/" + stem) if stem else "")
    lines = text.splitlines()
    line_no = next((i + 1 for i, s in enumerate(lines) if s.lstrip().startswith("export")), 1)
    match = NEXT_AUTH.search(text)
    return [{
        "method": ",".join(methods) if methods else "ANY", "path": path, "function": "handler",
        "file": rel, "line": line_no,
        "auth_status": "authenticated" if match else "unauthenticated",
        "auth_evidence": match.group(0) if match else "",
    }]


# ---- FastAPI router prefixes: APIRouter(prefix=...) plus app.include_router(x.router, prefix=...)
ROUTER_DEF = re.compile(r"(\w+)\s*(?::[^=\n]+)?=\s*(?:\w+\.)?APIRouter\s*\(")
INCLUDE_CALL = re.compile(r"([A-Za-z_][\w.]*)\.include_router\s*\(")
PREFIX_KW = re.compile(r"\bprefix\s*=\s*([\"'])([^\"']*)\1")
FROM_IMPORT = re.compile(r"^[ \t]*from[ \t]+(\.*)([\w.]*)[ \t]+import[ \t]+(\([^)]*\)|[^\n#]+)", re.M)
PLAIN_IMPORT = re.compile(r"^[ \t]*import[ \t]+([\w.]+)(?:[ \t]+as[ \t]+(\w+))?", re.M)


def _cat(*parts: str) -> str:
    segments = [p.strip("/") for p in parts if p and p.strip("/")]
    return "/" + "/".join(segments) if segments else ""


def _scan_parens(text: str, start: int, stop_at_comma: bool = False) -> str:
    """Text from `start` (just after an opening paren) to the matching close paren, or the first top-level comma."""
    depth, quote, i = 0, None, start
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 1
            elif ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                return text[start:i]
            depth -= 1
        elif ch == "," and depth == 0 and stop_at_comma:
            return text[start:i]
        i += 1
    return text[start:]


def _import_table(text: str) -> dict[str, tuple[int, str, str | None]]:
    """local name -> (relative level, module, imported name or None when the name is a module itself)."""
    table: dict[str, tuple[int, str, str | None]] = {}
    for m in FROM_IMPORT.finditer(text):
        level, module = len(m.group(1)), m.group(2)
        for part in m.group(3).strip("() \t\r\n").split(","):
            pieces = re.split(r"\s+as\s+", part.strip())
            if pieces[0] and pieces[0] != "*":
                table[pieces[-1]] = (level, module, pieces[0])
    for m in PLAIN_IMPORT.finditer(text):
        module, alias = m.group(1), m.group(2)
        table[alias or module.split(".")[0]] = (0, module if alias else module.split(".")[0], None)
    return table


def _module_file(files: set[str], importer: str, level: int, module: str) -> str | None:
    parts = [p for p in module.split(".") if p]
    if level:
        package = Path(importer).parent.parts
        parts = list(package[: max(0, len(package) - (level - 1))]) + parts
    stem = "/".join(parts)
    if not stem:
        return None
    candidates = (f"{stem}.py", f"{stem}/__init__.py")
    found = next((c for c in candidates if c in files), None)
    if found or level:
        return found
    # the project may sit in a subfolder of the archive: accept a single unambiguous suffix match
    matches = [f for f in files if any(f.endswith(f"/{c}") for c in candidates)]
    return matches[0] if len(matches) == 1 else None


def _resolve_child(ref: str, importer: str, imports: dict, local_routers: set[str], files: set[str]):
    """The (file, router variable) that an include_router(...) argument points at, or None."""
    ref = re.sub(r"^router\s*=\s*", "", ref.strip())
    if not re.fullmatch(r"[A-Za-z_][\w.]*", ref):
        return None
    head, dot, var = ref.rpartition(".")
    if not dot:
        if var in local_routers:
            return importer, var
        imported = imports.get(var)
        if imported and imported[2]:
            target = _module_file(files, importer, imported[0], imported[1])
            return (target, imported[2]) if target else None
        return None
    first, _, rest = head.partition(".")
    imported = imports.get(first)
    if not imported:
        return None
    target = _module_file(files, importer, imported[0], ".".join(p for p in (imported[1], imported[2], rest) if p))
    return (target, var) if target else None


class _RouterPrefixes:
    def __init__(self, root: Path, contents: dict[Path, str]):
        sources = {_rel(root, p): t for p, t in contents.items() if p.suffix.lower() in PY_EXTS}
        files = set(sources)
        self.own: dict[tuple[str, str], str] = {}
        self.mount: dict[tuple[str, str], tuple[str, str, str]] = {}
        for rel, text in sources.items():
            for m in ROUTER_DEF.finditer(text):
                prefix = PREFIX_KW.search(_scan_parens(text, m.end()))
                self.own[(rel, m.group(1))] = prefix.group(2) if prefix else ""
        for rel, text in sources.items():
            if "include_router" not in text:
                continue
            imports = _import_table(text)
            local_routers = {var for (f, var) in self.own if f == rel}
            for m in INCLUDE_CALL.finditer(text):
                child = _resolve_child(_scan_parens(text, m.end(), stop_at_comma=True), rel, imports, local_routers, files)
                if child is None or child in self.mount:  # a router mounted twice keeps its first mount
                    continue
                prefix = PREFIX_KW.search(_scan_parens(text, m.end()))
                self.mount[child] = (rel, m.group(1), prefix.group(2) if prefix else "")

    def prefix_for(self, rel: str, var: str, seen: frozenset = frozenset()) -> str:
        key = (rel, var)
        own, edge = self.own.get(key, ""), self.mount.get(key)
        if edge is None or key in seen:
            return _cat(own)
        parent_rel, parent_var, mounted_at = edge
        parent = self.prefix_for(parent_rel, parent_var, seen | {key}) if (parent_rel, parent_var) in self.own else ""
        return _cat(parent, mounted_at, own)


def discover_routes(root: Path, contents: dict[Path, str]) -> list[dict]:
    routes: list[dict] = []
    for path, text in contents.items():
        rel = _rel(root, path)
        ext = path.suffix.lower()
        if ext in PY_EXTS:
            routes += _py_routes(rel, text)
        else:
            routes += _next_routes(rel, text)
            routes += _node_routes(rel, text)

    prefixes = _RouterPrefixes(root, contents)
    for r in routes:
        if r.get("router"):
            prefix = prefixes.prefix_for(r["file"], r["router"])
            if prefix:
                r["path"] = _cat(prefix, r["path"]) or "/"
    routes.sort(key=lambda r: (r["file"], r["line"]))
    return routes


# ---------------------------------------------------------------- STEP 4: analysis
def _extract_json(text: str) -> dict:
    text = text.strip()
    fence = re.search(r"```(?:json)?\s*(.*?)```", text, re.S)
    if fence:
        text = fence.group(1).strip()
    start, end = text.find("{"), text.rfind("}")
    if start != -1 and end > start:
        text = text[start:end + 1]
    return json.loads(text)


def _gemini_analysis(routes: list[dict]) -> dict:
    listing = "\n".join(
        f"- {r['method']} {r['path']} | auth: {r['auth_status']} | {r['file']}:{r['line']}"
        for r in routes[:MAX_ROUTES_IN_PROMPT]
    )
    prompt = (
        "You are a security expert. I found these routes in a codebase:\n"
        f"{listing}\n"
        "Analyze them and identify:\n"
        "1. Which unauthenticated routes are security risks?\n"
        "2. Which routes likely handle sensitive data (payment, user data, admin functions, "
        "passwords, tokens)?\n"
        "3. What is the overall auth coverage percentage?\n"
        "Return your analysis as JSON with keys: risky_routes, sensitive_routes, "
        "auth_coverage_percent, summary.\n"
        'risky_routes and sensitive_routes must be lists of objects like '
        '{"method": "POST", "path": "/api/payment", "reason": "short explanation"}. '
        "Return only the JSON object, with no markdown."
    )
    return _extract_json(ask_llm(prompt))


def _heuristic_analysis(routes: list[dict], reason: str) -> dict:
    risky, sensitive = [], []
    for r in routes:
        path = r["path"].lower()
        keyword = next((k for k in SENSITIVE_KEYWORDS if k in path), None)
        if keyword is None and r["method"] in ("DELETE", "PUT", "PATCH"):
            keyword = r["method"].lower() + " operation"
        if keyword is None or any(h in path for h in PUBLIC_HINTS):
            continue
        item = {
            "method": r["method"], "path": r["path"],
            "reason": f"Matches sensitive pattern '{keyword}' but no authentication was detected.",
        }
        sensitive.append(item)
        if r["auth_status"] == "unauthenticated":
            risky.append(item)
    return {
        "risky_routes": risky,
        "sensitive_routes": sensitive,
        "summary": f"Heuristic analysis only ({reason}). {len(risky)} unauthenticated route(s) match sensitive patterns.",
    }


def _resolve(item, routes: list[dict]):
    """Map a Gemini route reference (string or object) back to a discovered route + reason."""
    method = path = None
    reason = ""
    if isinstance(item, str):
        m = re.match(r"\s*([A-Za-z,]+)\s+(\S+)", item)
        if m:
            method, path = m.group(1).upper(), m.group(2)
    elif isinstance(item, dict):
        method = (item.get("method") or "").upper() or None
        path = item.get("path") or item.get("route")
        reason = str(item.get("reason") or item.get("explanation") or "")
        if path and " " in path and not method:
            method, path = path.split(None, 1)
            method = method.upper()
    if not path:
        return None, reason
    for r in routes:
        if r["path"] == path and (method is None or r["method"] in method.split(",") or method in r["method"].split(",")):
            return r, reason
    return None, reason


class ReconAgent:
    def __init__(self, project_id: int, repo_path: str):
        self.project_id = project_id
        self.repo_path = Path(repo_path)

    def run(self) -> dict:
        root = self.repo_path
        patterns = load_aegisignore(root)
        files = [f for f in _iter_files(root) if not is_ignored(_rel(root, f), patterns)]
        contents = {f: _read(f) for f in files if f.suffix.lower() in CODE_EXTS}
        stack = detect_stack(root, files, contents)
        routes = discover_routes(root, contents)

        total = len(routes)
        authed = sum(1 for r in routes if r["auth_status"] == "authenticated")
        unauthed = sum(1 for r in routes if r["auth_status"] == "unauthenticated")
        coverage = round(authed / total * 100) if total else 100

        analysis, gemini_used = {}, False
        if routes:
            try:
                analysis, gemini_used = _gemini_analysis(routes), True
            except LLMUnavailable as exc:
                analysis = _heuristic_analysis(routes, str(exc))
            except Exception as exc:  # noqa: BLE001 - network/quota/parse errors must not abort the scan
                logger.warning("Gemini analysis failed: %s", exc)
                analysis = _heuristic_analysis(routes, f"Gemini call failed: {type(exc).__name__}")

        risky: list[tuple[dict, str]] = []
        seen = set()
        for item in analysis.get("risky_routes", []) or []:
            route, reason = _resolve(item, routes)
            # Only flag routes that really lack auth; this also drops hallucinated routes.
            if route and route["auth_status"] == "unauthenticated" and id(route) not in seen:
                seen.add(id(route))
                risky.append((route, reason or "Flagged as a risk by the analysis."))

        with SessionLocal() as db:
            for r in routes:
                auth_word = {"authenticated": "yes", "unauthenticated": "no"}.get(r["auth_status"], "unknown")
                db.add(Finding(
                    project_id=self.project_id, agent="recon", severity="info",
                    title=f"Route: {r['method']} {r['path']}",
                    description=f"Auth: {auth_word} | File: {r['file']} | Line: {r['line']}",
                    file_path=r["file"], line_number=r["line"],
                ))
            for r, reason in risky:
                db.add(Finding(
                    project_id=self.project_id, agent="recon", severity="high",
                    title=f"Unauthenticated sensitive route: {r['method']} {r['path']}",
                    description=reason, file_path=r["file"], line_number=r["line"],
                ))
            db.commit()

        score_contribution = max(0, min(100, coverage - 10 * len(risky)))
        return {
            "language": stack["language"],
            "framework": stack["framework"],
            "routes_found": total,
            "authenticated_routes": authed,
            "unauthenticated_routes": unauthed,
            "risky_routes": len(risky),
            "auth_coverage": coverage,
            "gemini_used": gemini_used,
            "gemini_summary": str(analysis.get("summary", "")) if analysis else "No routes discovered.",
            "score_contribution": score_contribution,
        }
