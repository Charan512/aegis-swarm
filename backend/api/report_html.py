import re
from datetime import datetime, timezone
from html import escape

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
SEV_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}

CSS = """
  @page { margin: 14mm; }
  * { box-sizing: border-box; }
  body { margin: 0; background: #ffffff; color: #1f2937; font-family: Arial, Helvetica, sans-serif; font-size: 14px; line-height: 1.55; }
  .page { max-width: 900px; margin: 0 auto; padding: 32px 28px 44px; }
  h1 { margin: 6px 0 0; font-size: 30px; line-height: 1.2; color: #111827; }
  h2 { margin: 44px 0 6px; padding-bottom: 8px; font-size: 21px; color: #111827; border-bottom: 3px solid #4f46e5; page-break-after: avoid; break-after: avoid; }
  h2 .num { color: #4f46e5; margin-right: 6px; }
  h3 { margin: 0; font-size: 16px; color: #111827; }
  .lead { margin: 6px 0 14px; color: #4b5563; font-size: 13px; }
  .brand { color: #4f46e5; font-size: 12px; font-weight: bold; letter-spacing: 2px; text-transform: uppercase; }
  .mono { font-family: Consolas, "Courier New", monospace; }
  .red { color: #dc2626; } .amber { color: #d97706; } .green { color: #16a34a; } .grey { color: #6b7280; }

  .cover { page-break-after: always; break-after: page; padding-bottom: 8px; }
  .meta-table { width: auto; margin-top: 18px; border: 0; }
  .meta-table th, .meta-table td { border: 0; padding: 3px 18px 3px 0; background: none; text-transform: none; letter-spacing: 0; font-size: 14px; color: #374151; }
  .meta-table th { color: #6b7280; font-weight: normal; width: 150px; }
  .score { display: flex; align-items: center; gap: 30px; margin-top: 26px; padding: 24px 28px; border: 2px solid #e5e7eb; border-radius: 12px; }
  .score-number { flex-shrink: 0; white-space: nowrap; font-size: 92px; font-weight: bold; line-height: 1; }
  .score-number small { font-size: 24px; font-weight: normal; color: #9ca3af; }
  .score-label { font-size: 28px; font-weight: bold; }
  .score-note { margin-top: 4px; color: #6b7280; font-size: 13px; }
  .summary-box { margin-top: 24px; padding: 18px 22px; background: #f9fafb; border-left: 5px solid #4f46e5; border-radius: 6px; font-size: 15px; line-height: 1.65; }
  .summary-box h3 { margin-bottom: 6px; font-size: 13px; color: #4f46e5; text-transform: uppercase; letter-spacing: 1px; }
  .contents { margin-top: 24px; color: #4b5563; font-size: 13px; }
  .contents ol { margin: 6px 0 0 18px; padding: 0; columns: 2; }

  table { width: 100%; border-collapse: collapse; }
  th, td { padding: 9px 11px; border: 1px solid #e5e7eb; text-align: left; vertical-align: top; }
  th { background: #f3f4f6; font-size: 12px; color: #4b5563; text-transform: uppercase; letter-spacing: 0.5px; }
  td .sub { display: block; margin-top: 1px; color: #6b7280; font-size: 12px; font-weight: normal; }
  table.cov td.status, table.cov td.count, table.cov td.sev { white-space: nowrap; }
  table.cov tr.fail td:first-child { box-shadow: inset 4px 0 0 #dc2626; }
  table.cov tr.pass td:first-child { box-shadow: inset 4px 0 0 #16a34a; }
  table.cov tr.info td:first-child { box-shadow: inset 4px 0 0 #3b82f6; }
  table.cov tr.na td:first-child { box-shadow: inset 4px 0 0 #9ca3af; }

  .badge { display: inline-block; padding: 1px 9px; border: 1px solid; border-radius: 999px; font-size: 11px; font-weight: bold; text-transform: uppercase; letter-spacing: 0.3px; white-space: nowrap; }
  .sev-critical { background: #991b1b; color: #ffffff; border-color: #991b1b; }
  .sev-high { background: #fee2e2; color: #b91c1c; border-color: #fca5a5; }
  .sev-medium { background: #ffedd5; color: #c2410c; border-color: #fdba74; }
  .sev-low { background: #dbeafe; color: #1d4ed8; border-color: #93c5fd; }
  .sev-info { background: #e0f2fe; color: #0369a1; border-color: #bae6fd; }
  .st-fail { background: #fee2e2; color: #b91c1c; border-color: #fca5a5; }
  .st-pass { background: #dcfce7; color: #15803d; border-color: #86efac; }
  .st-info { background: #dbeafe; color: #1d4ed8; border-color: #93c5fd; }
  .st-na { background: #f3f4f6; color: #4b5563; border-color: #d1d5db; }
  .tag-ok { background: #ecfdf5; color: #047857; border-color: #a7f3d0; }
  .tag-warn { background: #fffbeb; color: #b45309; border-color: #fde68a; }

  .owasp-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-top: 12px; }
  .obox { display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 11px 14px; border: 1px solid #d1d5db; border-left-width: 6px; border-radius: 8px; page-break-inside: avoid; break-inside: avoid; }
  .obox .code { font-weight: bold; color: #4f46e5; margin-right: 8px; }
  .obox .meta { color: #6b7280; font-size: 12px; margin-top: 2px; }
  .obox.vuln { background: #fef2f2; border-color: #fca5a5; border-left-color: #dc2626; }
  .obox.pass { background: #f0fdf4; border-color: #86efac; border-left-color: #16a34a; }
  .obox.nottested { background: #f9fafb; border-color: #e5e7eb; border-left-color: #9ca3af; }
  .note { margin-top: 12px; padding: 10px 14px; background: #f9fafb; border: 1px solid #e5e7eb; border-radius: 6px; color: #4b5563; font-size: 13px; }

  .fcard { margin: 16px 0; border: 1px solid #d1d5db; border-radius: 10px; overflow: hidden; page-break-inside: avoid; break-inside: avoid; }
  .fhead { padding: 12px 16px; background: #f9fafb; border-bottom: 1px solid #e5e7eb; }
  .fhead .row { display: flex; align-items: center; gap: 10px; }
  .fhead .route { margin-top: 3px; font-size: 13px; color: #4b5563; }
  .fbody { padding: 4px 16px 14px; }
  table.facts { margin: 10px 0 4px; font-size: 13px; }
  table.facts th { width: 110px; background: none; border: 0; border-bottom: 1px solid #f3f4f6; padding: 4px 8px 4px 0; text-transform: none; letter-spacing: 0; font-size: 12px; color: #6b7280; }
  table.facts td { border: 0; border-bottom: 1px solid #f3f4f6; padding: 4px 0; }
  .label { margin-top: 12px; font-size: 11px; font-weight: bold; text-transform: uppercase; letter-spacing: 0.8px; color: #6b7280; }
  .ftext { margin: 3px 0 0; font-size: 14px; color: #1f2937; }
  pre { margin: 6px 0 0; padding: 10px 12px; background: #111827; color: #e5e7eb; border-radius: 6px; font-family: Consolas, "Courier New", monospace; font-size: 12px; line-height: 1.5; white-space: pre-wrap; word-break: break-word; }
  .codelabel { margin-top: 10px; font-size: 11px; font-weight: bold; text-transform: uppercase; letter-spacing: 0.8px; }
  .codelabel.before { color: #b91c1c; } .codelabel.after { color: #15803d; }
  pre.before { background: #fef2f2; color: #7f1d1d; border: 1px solid #fecaca; border-left: 4px solid #dc2626; }
  pre.after { background: #f0fdf4; color: #14532d; border: 1px solid #bbf7d0; border-left: 4px solid #16a34a; }
  .ainote { margin: 6px 0 0; color: #6b7280; font-size: 12px; font-style: italic; }
  .detail { margin-top: 12px; padding-top: 8px; border-top: 1px dashed #e5e7eb; color: #6b7280; font-size: 12px; }

  .story { margin: 16px 0; padding: 16px 20px; border: 1px solid #fca5a5; border-radius: 10px; background: #fffafa; page-break-inside: avoid; break-inside: avoid; }
  .story .kicker { font-size: 12px; font-weight: bold; letter-spacing: 1px; text-transform: uppercase; color: #991b1b; }
  .story h3 { margin: 4px 0 6px; font-size: 18px; }
  .story hr { border: 0; border-top: 2px solid #fecaca; margin: 8px 0 10px; }
  .story .step { margin: 5px 0; padding-left: 62px; text-indent: -62px; }
  .story .step b { display: inline-block; width: 56px; text-indent: 0; color: #991b1b; }
  .story .impact { margin-top: 10px; padding: 8px 12px; background: #fee2e2; border-radius: 6px; font-size: 13px; color: #7f1d1d; }
  .story .composed { margin-top: 8px; font-size: 12px; color: #6b7280; }
  .chip { display: inline-block; margin: 2px 4px 2px 0; padding: 1px 8px; background: #f3f4f6; border: 1px solid #e5e7eb; border-radius: 4px; color: #374151; }

  .rm-group { margin: 18px 0 6px; padding: 8px 14px; border-radius: 8px; font-weight: bold; font-size: 14px; letter-spacing: 0.4px; }
  .rm-immediate { background: #fee2e2; color: #991b1b; } .rm-short { background: #ffedd5; color: #9a3412; } .rm-long { background: #dbeafe; color: #1e40af; }
  .rm-group small { font-weight: normal; letter-spacing: 0; margin-left: 6px; }
  ol.roadmap { margin: 6px 0 0 4px; padding-left: 28px; }
  ol.roadmap li { margin: 5px 0; padding-left: 4px; page-break-inside: avoid; }
  ol.roadmap li .also { display: block; color: #6b7280; font-size: 12px; }

  .callout { margin-top: 10px; padding: 12px 16px; background: #fffbeb; border: 1px solid #fde68a; border-radius: 6px; color: #92400e; font-size: 13px; }
  .empty { padding: 12px 14px; border: 1px dashed #d1d5db; border-radius: 6px; color: #6b7280; }
  ul.gaps { margin: 8px 0 0 20px; padding: 0; }
  ul.gaps li { margin: 5px 0; }
  table.tests { table-layout: fixed; font-size: 13px; }
  table.tests th:nth-child(1) { width: 29%; } table.tests th:nth-child(2) { width: 29%; }
  table.tests th:nth-child(3), table.tests th:nth-child(4) { width: 10%; }
  table.tests th:nth-child(5) { width: 10%; } table.tests th:nth-child(6) { width: 12%; }
  table.tests td.mono { word-break: break-all; font-size: 12px; }
  table.tests .badge { white-space: normal; }
  table.routes { font-size: 13px; }
  .footer { margin-top: 44px; padding-top: 12px; border-top: 2px solid #e5e7eb; color: #6b7280; font-size: 12px; text-align: center; }
  @media print {
    body { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
    .page { max-width: none; padding: 0; }
    tr { page-break-inside: avoid; break-inside: avoid; }
  }
"""


# ---------------------------------------------------------------- small helpers
def e(value) -> str:
    return escape("" if value is None else str(value), quote=True)


def safe_filename(name: str | None) -> str:
    """A header- and filesystem-safe version of the project name."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", name or "").strip("-.")
    return cleaned[:60] or "project"


def _parse_time(iso: str | None) -> str:
    if not iso:
        return "unknown"
    try:
        parsed = datetime.fromisoformat(iso)
    except ValueError:
        return e(iso)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _score_tone(score: int | None) -> tuple[str, str]:
    if score is None:
        return "grey", "Pending"
    if score <= 40:
        return "red", "Not ready"
    if score <= 70:
        return "amber", "Needs work"
    return "green", "Launch ready"


def _badge(severity: str) -> str:
    sev = severity if severity in SEV_LABEL else "info"
    return f'<span class="badge sev-{sev}">{SEV_LABEL[sev]}</span>'


def _top_severity(items: list[dict]) -> str | None:
    return max((f["severity"] for f in items), key=lambda s: SEV_RANK.get(s, 0)) if items else None


def _plural(n: int, one: str, many: str | None = None) -> str:
    return f"{n} {one if n == 1 else (many or one + 's')}"


# ---------------------------------------------------------------- classifying findings
ROUTE_TITLE = re.compile(r"^Unauthenticated sensitive route: (\S+) (.+)$")
ENDPOINT_IN_TEXT = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE)\s+(/[A-Za-z0-9_\-{}:<>\[\]./]*)")
PARAM_RE = re.compile(r"\{[^/}]*\}|<[^/>]*>|:[A-Za-z_]\w*|\[[^/\]]*\]")
ID_PARAM_RE = re.compile(r"\{[^/}]*id[^/}]*\}|:\w*id\b|<[^/>]*id[^/>]*>|\[[^/\]]*id[^/\]]*\]", re.I)
IDOR_RE = re.compile(r"idor|object-level|object level|sequential id|other users|another user", re.I)
SQL_RE = re.compile(r"sql")
CMD_RE = re.compile(r"subprocess|shell|command")
CODE_RE = re.compile(r"\beval|\bexec(?![a-z])|code-string")  # "execute" (sqlalchemy-execute-raw-query) is not exec()
XSS_RE = re.compile(r"xss|raw-html|response-write|html-format|autoescape|template-inj")
CSRF_RE = re.compile(r"csrf")
CRYPTO_RE = re.compile(r"md5|sha1|crypto|cipher|hash|weak-random|insecure-random|\bssl\b|\btls\b|bcrypt")
CONFIG_RE = re.compile(r"debug|cors|cookie|header|misconfig|permissive|bind-all|verify-false")
SECRET_RE = re.compile(r"secret|hardcod|hard-cod|password|credential|api[-_]?key|private[-_]?key|token")
DESER_RE = re.compile(r"deserial|pickle|marshal|yaml-load|unsafe-yaml")
SSRF_RE = re.compile(r"ssrf")
SPEC_ACCESS_RE = re.compile(r"auth|role|admin|manager|permission|protected|access", re.I)
SPEC_AUTHN_RE = re.compile(r"authenticat|jwt|token|login|password|credential", re.I)
SPEC_CRYPTO_RE = re.compile(r"hash|bcrypt|encrypt|plaintext|cipher|crypt", re.I)

KIND_PRIORITY = {"cmd": 0, "code": 1, "sql": 2, "xss": 3, "auth": 4, "dep": 5, "spec": 6, "other": 7}


def _rule(f: dict) -> str:
    """The Semgrep rule id of a SAST finding (it is stored inside the description)."""
    if f["agent"] != "sast":
        return ""
    m = re.search(r"\(rule: ([^;)\s]+)", f.get("description") or "")
    return (m.group(1) if m else (f.get("title") or "").split(":", 1)[-1].strip()).lower()


def _route(f: dict) -> tuple[str, str] | None:
    m = ROUTE_TITLE.match(f.get("title") or "") if f["agent"] == "recon" else None
    return (m.group(1), m.group(2)) if m else None


def _norm_path(path: str) -> str:
    return PARAM_RE.sub("{}", path or "").rstrip("/") or "/"


def _flags(f: dict) -> set[str]:
    flags: set[str] = set()
    text = f"{f.get('title') or ''} {f.get('description') or ''}"
    route = _route(f)
    if route:
        flags.add("auth")
        if ID_PARAM_RE.search(route[1]):
            flags.add("authz")
    if f["agent"] not in ("spec", "dependency") and IDOR_RE.search(text):
        flags.add("authz")
    if f["agent"] == "dependency" and f["severity"] != "info":
        flags.add("dep")
    if f["agent"] == "secrets" and f["severity"] != "info":
        flags.add("secret")
        flags.add("crypto")
    if f["agent"] == "sast":
        rule = _rule(f)
        for name, rx in (("sql", SQL_RE), ("cmd", CMD_RE), ("code", CODE_RE), ("xss", XSS_RE), ("csrf", CSRF_RE),
                         ("crypto", CRYPTO_RE), ("config", CONFIG_RE), ("deser", DESER_RE), ("ssrf", SSRF_RE)):
            if rx.search(rule):
                flags.add(name)
        if SECRET_RE.search(rule) and "csrf" not in flags:
            flags.add("secret")
    if f["agent"] == "spec" and f["severity"] != "info":
        flags.add("spec")
        for name, rx in (("spec_access", SPEC_ACCESS_RE), ("spec_authn", SPEC_AUTHN_RE), ("spec_crypto", SPEC_CRYPTO_RE)):
            if rx.search(text):
                flags.add(name)
    return flags


def _kind(f: dict) -> str:
    if _route(f):
        return "auth"
    if f["agent"] == "dependency":
        return "dep"
    if f["agent"] == "spec":
        return "spec"
    if f["agent"] == "sast":
        rule = _rule(f)
        for kind, rx in (("cmd", CMD_RE), ("code", CODE_RE), ("sql", SQL_RE), ("xss", XSS_RE)):
            if rx.search(rule):
                return kind
    return "other"


def _noun(path: str) -> str:
    segments = [s for s in re.split(r"/+", path or "") if s and not PARAM_RE.fullmatch(s)
                and s.lower() != "api" and not re.fullmatch(r"v\d+", s, re.I)]
    return " ".join(s.replace("-", " ").replace("_", " ") for s in segments[-2:]).title() or "Root"


def _where_text(f: dict | None = None, file_path: str | None = None, line: int | None = None) -> str:
    file_path = file_path if f is None else f.get("file_path")
    line = line if f is None else f.get("line_number")
    if not file_path:
        return ""
    return f"{file_path} line {line}" if line else file_path


def _group(findings: list[dict]) -> list[dict]:
    """One card per root cause: SAST rules firing on the same line are merged."""
    groups: dict[tuple, dict] = {}
    for f in findings:
        kind = _kind(f)
        key = ("sast", kind, f.get("file_path"), f.get("line_number")) if f["agent"] == "sast" else ("one", f["id"])
        g = groups.setdefault(key, {"kind": kind, "members": [], "file": f.get("file_path"), "line": f.get("line_number")})
        g["members"].append(f)
    for g in groups.values():
        g["severity"] = _top_severity(g["members"])
    return sorted(groups.values(), key=lambda g: (-SEV_RANK[g["severity"]], KIND_PRIORITY.get(g["kind"], 9), g["members"][0]["id"]))


# ---------------------------------------------------------------- plain-English content per finding type
FIX_AUTH_PY = """# FastAPI: reject requests that are not logged in
from fastapi import Depends

@router.METHOD("PATH")
def your_handler(..., user=Depends(get_current_user)):
    ...  # get_current_user must verify the token and raise 401 when it is missing"""
FIX_AUTH_ADMIN = """
    if user.get("role") != "admin":   # admin-only routes also need a role check
        raise HTTPException(status_code=403)"""
FIX_AUTH_JS = """// Express: put your authentication middleware in front of the handler
app.METHOD("PATH", authMiddleware, handler);"""
FIX_SQL = """# Unsafe: user input is pasted into the query text
conn.execute(f"SELECT * FROM users WHERE id = {user_id}")

# Safe: parameterized query, the database treats the value as data
conn.execute("SELECT * FROM users WHERE id = ?", (user_id,))"""
FIX_CMD = """# Unsafe: one string handed to a shell
subprocess.run(f"payment-cli --card {card}", shell=True)

# Safe: argument list, no shell involved
subprocess.run(["payment-cli", "--card", card], check=True)"""
FIX_CODE = """# Unsafe: input is executed as Python code
discount = eval(f"{percent} / 100")

# Safe: treat input as data
discount = int(percent) / 100        # or json.loads(...) / ast.literal_eval(...)"""
FIX_XSS = """# Unsafe: user input concatenated into HTML
return "<h1>Hello " + name + "</h1>"

# Safe: escape it (or use your template engine's auto-escaping)
import html
return "<h1>Hello " + html.escape(name) + "</h1>\""""

KIND_TEXT = {
    "sql": {
        "type": "SQL Injection Testing", "owasp": "A03 — Injection",
        "what": "User input goes directly into a database query without sanitization, allowing data theft.",
        "attack": "An attacker adds SQL commands to the input field to read or delete your entire database.",
        "fix": "Use parameterized queries or an ORM. Never build SQL strings with f-strings or % formatting.", "code": FIX_SQL,
    },
    "cmd": {
        "type": "Command Injection Testing", "owasp": "A03 — Injection",
        "what": "User input is passed to a system command, allowing full server takeover.",
        "attack": "An attacker includes shell commands in the input data. Your server executes them with full permissions.",
        "fix": "Never use shell=True with subprocess. Use a list of arguments instead: subprocess.run(['cmd', arg]).", "code": FIX_CMD,
    },
    "code": {
        "type": "Code Injection Testing (eval/exec)", "owasp": "A03 — Injection",
        "what": "User input is executed as code on your server.",
        "attack": "An attacker sends Python code as input. Your server runs it, giving complete control.",
        "fix": "Remove eval() entirely. Use safe alternatives like json.loads() or ast.literal_eval().", "code": FIX_CODE,
    },
    "xss": {
        "type": "Injection Testing (XSS)", "owasp": "A03 — Injection",
        "what": "User input is written into a web page without escaping, so attackers can run scripts in your users' browsers.",
        "attack": "An attacker crafts a link or form value containing a script. Anyone who opens it runs the attacker's code.",
        "fix": "Escape everything you put into HTML (use your template engine's auto-escaping) and never concatenate user input into markup.",
        "code": FIX_XSS,
    },
    "dep": {
        "type": "Dependency Security Testing", "owasp": "A06 — Vulnerable Components",
        "what": "Your project uses a library version that has publicly known security vulnerabilities.",
        "attack": "Attackers scan the internet for applications running vulnerable library versions and use published exploit code against them. No custom hacking is needed.",
        "fix": "Upgrade the package to a fixed version, then re-run your tests.", "code": "",
    },
    "spec": {
        "type": "Spec Conformance Testing", "owasp": "—",
        "what": "Your code does not match what your README promises.",
        "attack": "Security requirements exist only in docs, not code.",
        "fix": "Implement the stated requirement in the code.", "code": "",
    },
    "other": {
        "type": "Static Analysis", "owasp": "—",
        "what": "A static-analysis rule flagged this code as risky.",
        "attack": "An attacker supplies crafted input that reaches the flagged code.",
        "fix": "Review the flagged code and follow the rule's guidance.", "code": "",
    },
}


def _auth_text(path: str, method: str, file_path: str | None) -> dict:
    noun = _noun(path).lower()
    is_js = bool(file_path) and file_path.lower().endswith((".js", ".ts", ".mjs", ".cjs"))
    code = FIX_AUTH_JS if is_js else FIX_AUTH_PY + (FIX_AUTH_ADMIN if "admin" in path.lower() and not is_js else "")
    return {
        "type": "Authentication Testing", "owasp": "A01 — Broken Access Control",
        "what": f"Anyone on the internet can call your {noun} API without logging in.",
        "attack": f"An attacker sends a direct HTTP request to {path} without any token. The server processes it normally.",
        "fix": "Add an authentication check to this route so requests without a valid login are rejected.",
        "code": code.replace("METHOD", method.lower()).replace("PATH", path),
    }


def _dep_info(f: dict) -> dict:
    """Package, pinned spec, fix and advisory id, read back out of a dependency finding."""
    desc = f.get("description") or ""
    pinned = (f.get("title") or "").removeprefix("Vulnerable dependency: ")
    fix = re.search(r"Fix: upgrade to (\S+)", desc)
    cve = re.match(r"^([A-Za-z]+-[\w-]+):", desc)
    more = re.search(r"Also affected by (\d+) more", desc)
    return {
        "pinned": pinned, "name": re.split(r"[=<>~!]", pinned, maxsplit=1)[0], "fix": fix.group(1).rstrip(".") if fix else None,
        "cve": cve.group(1) if cve else None, "more": int(more.group(1)) if more else 0,
        "npm": (f.get("file_path") or "").endswith(("package.json", "package-lock.json")),
    }


def _display(group: dict) -> dict:
    """Headline, sub-headline and the explanatory texts for one card."""
    kind, first = group["kind"], group["members"][0]
    if kind == "auth":
        method, path = _route(first)
        text = _auth_text(path, method, first.get("file_path"))
        return {**text, "title": f"Unauthenticated {_noun(path)} Route", "sub": f"{method} {path}"}
    text = dict(KIND_TEXT[kind])
    if kind == "dep":
        info = _dep_info(first)
        count = 1 + info["more"]
        advisory = f" (for example {info['cve']})" if info["cve"] else ""
        text["what"] = f"Your project uses {info['pinned']}, which has {_plural(count, 'publicly known security vulnerability', 'publicly known security vulnerabilities')}{advisory}."
        if info["fix"]:
            text["fix"] = f"Upgrade {info['name']} to a fixed version ({info['fix']}), then re-run your tests."
            file = first.get("file_path") or "requirements.txt"
            install = f'npm install "{info["fix"].replace(">=", "@>=", 1)}"' if info["npm"] else f'pip install --upgrade "{info["fix"]}"'
            text["code"] = f"# {file}\n{info['fix']}\n\n{install}"
        else:
            text["fix"] = "No fixed version is listed. Upgrade to the latest release or replace the package."
        return {**text, "title": first["title"], "sub": info["cve"] or ""}
    rules = sorted({_rule(m).rsplit(".", 1)[-1] for m in group["members"] if _rule(m)})
    if kind == "spec":
        requirement = re.sub(r"^Spec:\s*", "", first["title"])
        if "documented as protected" in first["title"]:
            requirement = "Documentation says this endpoint is protected: " + requirement.replace(" documented as protected but has no authentication", "")
        verdict = "Violated" if (first.get("description") or "").startswith("Violated") or "documented as protected" in first["title"] else "Not implemented"
        origin = "rule-based" if "Rule-based" in (first.get("description") or "") else "AI-verified"
        if SPEC_CRYPTO_RE.search(first["title"]):
            text["owasp"] = "A02 — Cryptographic Failures"
        elif SPEC_ACCESS_RE.search(first["title"]):
            text["owasp"] = "A01 — Broken Access Control"
        return {**text, "title": requirement, "sub": f"{verdict} · {origin}"}
    if kind == "code":
        rule = rules[0] if rules else ""
        title = "Code Execution via eval()" if "eval" in rule else ("Code Execution via exec()" if "exec" in rule else "Code Injection")
    else:
        title = {"sql": "SQL Injection", "cmd": "Command Injection", "xss": "Cross-Site Scripting (XSS)"}.get(
            kind, (rules[0].replace("-", " ").capitalize() if rules else first["title"]))
    return {**text, "title": title, "sub": ", ".join(rules)}


def _tests_for(ids: list[int], tests: list[dict]) -> list[dict]:
    return [t for t in tests if t.get("finding_id") in ids and t.get("file_name") != "conftest.py"]


def _verify_text(group: dict, tests: list[dict]) -> str:
    found = _tests_for([m["id"] for m in group["members"]], tests)
    if not found and group["kind"] == "dep":
        return 'Re-run Aegis Swarm after upgrading, or run <code class="mono">pip audit</code> / <code class="mono">npm audit</code>. This finding should no longer appear.'
    if not found:
        return "Re-run Aegis Swarm on the updated code. This finding should no longer appear."
    t = found[0]
    run = f"npx jest aegis_tests/{e(t['file_name'])}" if t.get("framework") == "jest" else f"pytest aegis_tests/{e(t['file_name'])} -v"
    extra = "" if t.get("runnable", True) else " (this test needs a small change first, see Appendix A)"
    return f"Run <code class=\"mono\">{run}</code>{extra}. It should <strong>fail now</strong> and <strong>pass after the fix</strong>."


def _card(group: dict, tests: list[dict]) -> str:
    d = _display(group)
    ids = ", ".join(f"#{m['id']}" for m in group["members"])
    agents = sorted({m["agent"] for m in group["members"]})
    rules = sorted({_rule(m).rsplit(".", 1)[-1] for m in group["members"] if _rule(m)})
    detected = ", ".join(agents) + (f" (rules: {', '.join(rules)})" if rules else "")
    where = _where_text(file_path=group["file"], line=group["line"])
    sub = f'<div class="route mono">{e(d["sub"])}</div>' if d.get("sub") else ""
    code = f'<pre>{e(d["code"])}</pre>' if d.get("code") else ""
    fix = next((m for m in group["members"] if m.get("fix_before") and m.get("fix_after")), None)
    if fix:  # an AI-written change for this exact code replaces the generic example
        how = (
            f'<div class="label">How to fix (effort: {e(fix.get("fix_effort") or "unknown")})</div>'
            f'<p class="ftext">{e(fix.get("fix_explanation") or d["fix"])}</p>'
            f'<div class="codelabel before">Before (vulnerable)</div><pre class="before">{e(fix["fix_before"])}</pre>'
            f'<div class="codelabel after">After (fixed)</div><pre class="after">{e(fix["fix_after"])}</pre>'
            '<p class="ainote">AI-generated suggestion for the code shown. Review and test it before applying.</p>'
        )
    else:
        how = f'<div class="label">How to fix</div><p class="ftext">{e(d["fix"])}</p>{code}'
    detail = next((m.get("description") for m in group["members"] if m.get("description")), "")
    detail_html = f'<div class="detail"><strong>Scanner detail:</strong> {e(detail)}</div>' if detail else ""
    return (
        '<div class="fcard"><div class="fhead"><div class="row">'
        f'{_badge(group["severity"])}<h3>{e(d["title"])}</h3></div>{sub}</div><div class="fbody">'
        '<table class="facts">'
        f'<tr><th>Type</th><td>{e(d["type"])}</td></tr><tr><th>OWASP</th><td>{e(d["owasp"])}</td></tr>'
        f'<tr><th>File</th><td class="mono">{e(where) if where else "&ndash;"}</td></tr>'
        f'<tr><th>Detected by</th><td>{e(detected)} &nbsp;&middot;&nbsp; {e(ids)}</td></tr></table>'
        f'<div class="label">What this means (plain English)</div><p class="ftext">{e(d["what"])}</p>'
        f'<div class="label">Attack scenario</div><p class="ftext">{e(d["attack"])}</p>'
        f'{how}'
        f'<div class="label">How to verify the fix</div><p class="ftext">{_verify_text(group, tests)}</p>'
        f"{detail_html}</div></div>"
    )


# ---------------------------------------------------------------- the analysis shared by every section
OWASP_LIST = [
    ("A01", "Broken Access Control"), ("A02", "Cryptographic Failures"), ("A03", "Injection"), ("A04", "Insecure Design"),
    ("A05", "Security Misconfiguration"), ("A06", "Vulnerable Components"), ("A07", "Authn & Session Mgmt"),
    ("A08", "Software Integrity"), ("A09", "Logging & Monitoring"), ("A10", "SSRF"),
]
AUTO_COVERED = {"A01", "A03", "A07"}


def _analyze(project: dict, findings: list[dict], chains: list[dict], tests: list[dict]) -> dict:
    issues = [f for f in findings if f["severity"] != "info" and (f.get("status") or "open") == "open"]
    flags = {f["id"]: _flags(f) for f in issues}

    def pick(*names: str) -> list[dict]:
        return [f for f in issues if flags[f["id"]] & set(names)]

    routes = [f for f in findings if f["agent"] == "recon" and f["severity"] == "info" and (f.get("title") or "").startswith("Route: ")]
    unprotected = [r for r in routes if re.search(r"Auth: no\b", r.get("description") or "")]
    real_tests = [t for t in tests if t.get("file_name") != "conftest.py"]
    dep_scans = [f for f in findings if f["agent"] == "dependency" and (f.get("title") or "").startswith("Dependencies scanned")]
    dep_ok = bool(dep_scans)
    dep_count = re.search(r"(\d+) packages", dep_scans[0]["title"]) if dep_scans else None
    dep_packages = int(dep_count.group(1)) if dep_count else 0
    secrets_scans = [f for f in findings if f["agent"] == "secrets" and (f.get("title") or "").startswith("Secrets scanned")]
    secrets_ok = bool(secrets_scans)
    owasp_ids = {
        "A01": pick("auth", "authz", "spec_access", "csrf"), "A02": pick("crypto", "secret", "spec_crypto"), "A03": pick("sql", "cmd", "code", "xss"),
        "A05": pick("config"), "A06": pick("dep"), "A07": pick("auth", "spec_authn"), "A08": pick("deser"), "A10": pick("ssrf"),
    }
    owasp = []
    for code, name in OWASP_LIST:
        items = list({f["id"]: f for f in owasp_ids.get(code, [])}.values())
        scanned = code in AUTO_COVERED or (code == "A06" and dep_ok) or (code == "A02" and secrets_ok)
        status = "vuln" if items else ("pass" if scanned else "nottested")
        owasp.append({"code": code, "name": name, "status": status, "count": len(items), "severity": _top_severity(items)})

    def row(name, desc, items, **extra):
        top = _top_severity(items)
        return {"name": name, "desc": desc, "status": "fail" if items else "pass", "count": str(len(items)),
                "severity": top, **extra}

    pct = (100 * len(unprotected) / len(routes)) if routes else 0
    api_fail = bool(routes) and pct > 30
    rows = [
        row("Authentication Testing", "Routes that handle sensitive data without a login", pick("auth")),
        row("Authorization Testing", "Object-level access (IDOR), per-user data without checks", pick("authz")),
        row("SQL Injection Testing", "User input reaching database queries", pick("sql")),
        row("Command Injection Testing", "User input reaching shell commands", pick("cmd")),
        row("Code Injection Testing (eval/exec)", "User input executed as code", pick("code")),
    ]
    vuln_owasp = [o for o in owasp if o["status"] == "vuln"]
    rows.append({"name": "OWASP Top 10 Coverage", "desc": "Findings mapped to the OWASP Top 10 (see Section 3)",
                 "status": "fail" if vuln_owasp else "pass", "count": f"{len(vuln_owasp)} of 10 categories",
                 "severity": _top_severity([{"severity": o["severity"]} for o in vuln_owasp]) if vuln_owasp else None})
    rows.append({"name": "API Security Testing", "desc": f"{len(routes)} routes found, {len(unprotected)} without protection ({pct:.0f}%)",
                 "status": "na" if not routes else ("fail" if api_fail else "pass"),
                 "count": f"{len(unprotected)} of {len(routes)} routes", "severity": "high" if api_fail else None})
    dep_items = pick("dep")
    checked = f"{dep_packages} packages checked against the OSV vulnerability database"
    if dep_items:
        rows.append({"name": "Dependency Security", "desc": checked, "status": "fail",
                     "count": f"{_plural(len(dep_items), 'package')} vulnerable", "severity": _top_severity(dep_items)})
    elif dep_ok:
        rows.append({"name": "Dependency Security", "desc": checked, "status": "pass", "count": "0 packages vulnerable", "severity": None})
    else:
        rows.append({"name": "Dependency Security", "desc": "No dependency file with pinned versions, or the OSV database was unreachable",
                     "status": "na", "count": "Not scanned", "severity": None})
    rows.append(row("Spec Conformance Testing", "Code compared with the promises in the README", pick("spec")))
    rows.append(row("Database Security", "Raw SQL built from strings", pick("sql")))
    rows.append(row("Secrets & Config Security", "Hardcoded secrets, debug mode, CORS, cookies, CSRF", pick("secret", "config", "csrf")))
    rows.append({"name": "Regression Test Coverage", "desc": f"{_plural(len(real_tests), 'test')} ready to verify fixes", "status": "info",
                 "count": _plural(len(real_tests), "test"), "severity": None})

    high = [f for f in issues if SEV_RANK[f["severity"]] >= 3]
    return {
        "project": project, "findings": findings, "issues": issues, "high": high, "chains": chains, "tests": tests,
        "real_tests": real_tests, "dep_ok": dep_ok, "routes": routes, "unprotected": unprotected, "rows": rows, "owasp": owasp,
        "by_id": {f["id"]: f for f in findings},
        "groups": _group(issues),
    }


# ---------------------------------------------------------------- remediation roadmap
LONG_TERM = [
    ("Add rate limiting to every route", "Stops brute-force logins and abuse of expensive endpoints."),
    ("Add request logging and alerting", "You cannot investigate an attack you did not record."),
    ("Set up dependency scanning in CI/CD", "Run pip audit / npm audit on every pull request."),
    ("Run Aegis Swarm on every pull request", "Catch new issues before they reach production."),
    ("Commission a manual penetration test before a large launch", "See Section 8 for what automation does not cover."),
]


def _roadmap(ctx: dict) -> dict:
    groups = _group(ctx["issues"])
    immediate, short, used = [], [], set()
    spec_for_route: dict[tuple, list[str]] = {}
    unmatched_spec = []
    for g in groups:
        if g["kind"] != "spec":
            continue
        first = g["members"][0]
        requirement = re.sub(r"^Spec:\s*", "", first["title"])
        m = ENDPOINT_IN_TEXT.search(first["title"])
        if SEV_RANK[g["severity"]] >= 3 and m:
            spec_for_route.setdefault((m.group(1), _norm_path(m.group(2))), []).append(requirement)
            used.add(id(g))                     # shown under its route item, not again below
        elif SEV_RANK[g["severity"]] >= 3:
            unmatched_spec.append((g, requirement))
    for g in groups:
        first = g["members"][0]
        where = f"{g['file']}:{g['line']}" if g.get("file") and g.get("line") else (g.get("file") or "")
        if g["kind"] == "cmd":
            immediate.append((f"Stop passing request data to a shell command in {where}", "Use an argument list and remove shell=True.", g))
        elif g["kind"] == "code":
            immediate.append((f"Remove eval()/exec() from {where}", "Parse the input as data instead of running it.", g))
        elif g["kind"] == "sql":
            immediate.append((f"Fix SQL injection in {where}", "Use parameterized queries.", g))
    for g in groups:
        if g["kind"] == "auth":
            method, path = _route(g["members"][0])
            also = spec_for_route.pop((method, _norm_path(path)), [])
            note = ("README also requires: " + "; ".join(also)) if also else ""
            immediate.append((f"Add authentication to {method} {path}", note, g))
    for g, requirement in unmatched_spec:
        immediate.append((f"Implement: {requirement}", "Stated in the README but missing from the code.", g))
    for (method, norm), requirements in spec_for_route.items():   # README promises for routes recon did not flag
        immediate.append((f"Enforce what the README says about {method} {norm}", "; ".join(requirements), None))
    seen = {id(g) for _, _, g in immediate if g} | used
    for g in groups:
        if id(g) in seen or g["kind"] == "auth":
            continue
        first = g["members"][0]
        if g["kind"] == "dep":
            info = _dep_info(first)
            known = _plural(1 + info["more"], "known vulnerability", "known vulnerabilities") + (f", e.g. {info['cve']}" if info["cve"] else "")
            title = f"Upgrade {info['name']} to {info['fix']}" if info["fix"] else f"Replace or update {info['pinned']}"
            (immediate if SEV_RANK[g["severity"]] >= 3 else short).append((title, known, g))
        elif g["kind"] == "spec":
            requirement = re.sub(r"^Spec:\s*", "", first["title"])
            short.append((f"Implement: {requirement}", "Stated in the README but not found in the code.", g))
        elif SEV_RANK[g["severity"]] >= 3:
            immediate.append((f"Fix: {_display(g)['title']}", "", g))
        else:
            where = f"{g['file']}:{g['line']}" if g.get("file") and g.get("line") else (g.get("file") or "")
            short.append((f"Fix: {_display(g)['title']}" + (f" in {where}" if where else ""), "", g))
    return {"immediate": immediate, "short": short, "long": [(t, d, None) for t, d in LONG_TERM]}


# ---------------------------------------------------------------- attack chain stories
def _chain_parts(description: str | None) -> tuple[list[str], list[str], list[str]]:
    steps, impact, notes = [], [], []
    for raw in (description or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        numbered = re.match(r"^\d+\.\s+(.*)$", line)
        if numbered:
            steps.append(numbered.group(1))
        elif line.lower().startswith("impact:"):
            impact.append(line.split(":", 1)[1].strip())
        else:
            notes.append(line)
    return steps, impact, notes


def _story(chain: dict, by_id: dict) -> dict:
    steps, impact, notes = _chain_parts(chain.get("description"))
    members = [by_id[i] for i in chain.get("finding_ids", []) if i in by_id]
    routes = [r for r in (_route(m) for m in members) if r]
    flaws = [m for m in members if m["agent"] == "sast"]
    title, business = chain["title"], " ".join(impact)
    if any("Rule-based" in n for n in notes) and routes and flaws:   # rebuild a readable story from the findings themselves
        kind = _kind(flaws[0])
        names = ", ".join(f"{m} {p}" for m, p in routes[:3]) + (f" and {len(routes) - 3} more" if len(routes) > 3 else "")
        where = _where_text(flaws[0])
        outcome = {
            "cmd": ("Input reaches a command that your server runs in a shell.", "The attacker runs their own commands and takes over the server.",
                    "Complete server compromise, data breach, financial liability."),
            "code": ("Input reaches code that your server evaluates.", "The attacker runs their own code and takes over the server.",
                     "Complete server compromise, data breach, financial liability."),
            "sql": ("Input reaches a database query built from text.", "The attacker reads, changes or deletes records in your database.",
                    "Theft or loss of customer data, regulatory exposure, loss of trust."),
        }.get(kind)
        if outcome:
            title = {"cmd": "Complete Server Takeover", "code": "Complete Server Takeover", "sql": "Customer Database Theft or Tampering"}[kind]
            steps = [f"Discover that {names} can be called without logging in.",
                     f"Send crafted input to the exposed code path. The same file ({where}) contains the weakness, so reachability is inferred, not proven.",
                     outcome[0], outcome[1]]
            business = outcome[2]
    return {"title": title, "steps": steps, "impact": business, "members": members,
            "rule_based": any("Rule-based" in n for n in notes)}


# ---------------------------------------------------------------- section renderers
def _section(num: int, title: str, anchor: str, intro: str = "") -> str:
    lead = f'<p class="lead">{intro}</p>' if intro else ""
    return f'<h2 id="{anchor}"><span class="num">{num}.</span>{title}</h2>{lead}'


def _cover(ctx: dict, roadmap: dict) -> str:
    project, issues, high = ctx["project"], ctx["issues"], ctx["high"]
    score = project.get("launch_score")
    tone, label = _score_tone(score)
    name = project.get("name") or "Untitled project"
    fails = [r for r in ctx["rows"] if r["status"] == "fail" and r["name"] != "OWASP Top 10 Coverage"]
    tested = [r for r in ctx["rows"] if r["status"] in ("pass", "fail") and r["name"] != "OWASP Top 10 Coverage"]
    if not issues:
        summary = ("This assessment found <strong>no issues</strong> across the automated testing categories. "
                   "That does not prove the application is secure; see Section 8 for what was not tested.")
    else:
        order = sorted(ctx["groups"], key=lambda g: (-SEV_RANK[g["severity"]], KIND_PRIORITY.get(g["kind"], 9)))
        worst = _display(order[0])
        headline = worst["title"] + (f" ({worst['sub']})" if worst.get("sub") and order[0]["kind"] == "auth" else "")
        counts = f"{sum(1 for f in high if f['severity'] == 'critical')} critical and {sum(1 for f in high if f['severity'] == 'high')} high"
        summary = (f"This assessment found <strong>{len(high)} critical or high-severity issues</strong> ({counts}) across "
                   f"<strong>{len(fails)} of {len(tested)}</strong> testing categories. The most severe finding is "
                   f"<strong>{e(headline)}</strong>. Before launch, <strong>{len(roadmap['immediate'])} issues must be resolved</strong> "
                   f"(see the Remediation Roadmap). The launch readiness score is {e(score) if score is not None else 'pending'} out of 100 ({label.lower()}).")
    return (
        '<div class="cover"><div class="brand">Aegis Swarm</div><h1>Aegis Swarm Security Assessment Report</h1>'
        f'<table class="meta-table"><tr><th>Project</th><td><strong>{e(name)}</strong></td></tr>'
        f'<tr><th>Scan date</th><td>{_parse_time(project.get("created_at"))}</td></tr>'
        f'<tr><th>Report generated</th><td>{datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}</td></tr>'
        '<tr><th>Prepared by</th><td>Aegis Swarm &mdash; AI-powered security testing</td></tr></table>'
        f'<div class="score"><div class="score-number {tone}">{e(score) if score is not None else "&ndash;"}<small> / 100</small></div>'
        f'<div><div class="score-label {tone}">{label}</div><div class="score-note">Launch readiness score: 100 minus penalties per finding '
        '(critical 20, high 10, medium 5, low 2). Findings on the same line of code count once, and each testing agent can take at most 25 points. '
        '0&ndash;40 not ready, 41&ndash;70 needs work, 71&ndash;100 launch ready.</div></div></div>'
        f'<div class="summary-box"><h3>Executive summary</h3>{summary}</div>'
        '<div class="contents"><strong>In this report</strong><ol><li>Cover and executive summary</li><li>Testing coverage dashboard</li>'
        '<li>OWASP Top 10 mapping</li><li>Critical and high findings</li><li>Attack chains</li><li>Remediation roadmap</li>'
        '<li>How to verify your fixes</li><li>What was not tested</li></ol></div></div>'
    )


def _coverage(ctx: dict) -> str:
    out = [_section(2, "Testing coverage dashboard", "coverage",
                    "Which testing categories were run, and whether the application passed them."),
           '<table class="cov"><tr><th>Testing category</th><th>Status</th><th>Issues found</th><th>Severity</th></tr>']
    labels = {"fail": ("FAIL", "st-fail"), "pass": ("PASS", "st-pass"), "info": ("INFO", "st-info"), "na": ("N/A", "st-na")}
    for r in ctx["rows"]:
        text, cls = labels[r["status"]]
        sev = _badge(r["severity"]) if r.get("severity") else "&ndash;"
        out.append(f'<tr class="{r["status"]}"><td><strong>{e(r["name"])}</strong><span class="sub">{e(r["desc"])}</span></td>'
                   f'<td class="status"><span class="badge {cls}">{text}</span></td><td class="count">{e(r["count"])}</td><td class="sev">{sev}</td></tr>')
    out.append('</table><div class="note"><strong>How to read this:</strong> PASS means Aegis Swarm\'s automated checks found no issue in that area. '
               'It does not prove the area is secure, and it is not a substitute for manual testing (see Section 8).</div>')
    return "".join(out)


def _owasp(ctx: dict) -> str:
    out = [_section(3, "OWASP Top 10 mapping", "owasp", "Findings mapped to the OWASP Top 10 (2021) web application risk categories."),
           '<div class="owasp-grid">']
    for o in ctx["owasp"]:
        if o["status"] == "vuln":
            badge = '<span class="badge st-fail">Vulnerable</span>'
            meta = f'{_plural(o["count"], "finding")}' + (f" &middot; worst: {SEV_LABEL[o['severity']]}" if o.get("severity") else "")
        elif o["status"] == "pass":
            badge, meta = '<span class="badge st-pass">Pass</span>', "No issues found by automated checks"
        else:
            badge, meta = '<span class="badge st-na">Not tested</span>', "Needs manual testing or other tools"
        out.append(f'<div class="obox {o["status"]}"><div><span class="code">{o["code"]}</span><strong>{e(o["name"])}</strong>'
                   f'<div class="meta">{meta}</div></div>{badge}</div>')
    out.append('</div><div class="note">Aegis Swarm covers <strong>A01, A03, A06 and A07</strong> automatically (A06 needs a dependency file such as '
               "requirements.txt or package.json). Other categories require manual testing or additional tools; they are shown "
               "as vulnerable only when a finding happens to map to them.</div>")
    return "".join(out)


def _critical(ctx: dict) -> str:
    cards = [g for g in ctx["groups"] if SEV_RANK[g["severity"]] >= 3]
    out = [_section(4, "Critical and high findings", "findings",
                    "Every critical and high-severity finding, explained in plain English with an attack scenario and a fix. "
                    "Findings that point at the same line of code are shown as one card.")]
    if not cards:
        out.append('<div class="empty">No critical or high-severity findings.</div>')
    out += [_card(g, ctx["tests"]) for g in cards]
    rest = [f for g in ctx["groups"] if SEV_RANK[g["severity"]] < 3 for f in g["members"]]
    if rest:
        out.append('<div class="label" style="margin-top:22px">Other findings (medium and low)</div><table><tr><th>Severity</th><th>Finding</th><th>Location</th><th>Agent</th></tr>')
        for f in rest:
            out.append(f'<tr><td>{_badge(f["severity"])}</td><td>{e(f["title"])}</td><td class="mono">{e(_where_text(f)) or "&ndash;"}</td><td>{e(f["agent"])}</td></tr>')
        out.append("</table>")
    return "".join(out)


def _attack(ctx: dict) -> str:
    out = [_section(5, "Attack chains", "chains",
                    "Individual findings can combine into a worse attack. Each chain below is told as the story an attacker would follow.")]
    if not ctx["chains"]:
        out.append('<div class="empty">No attack chains detected: no findings combine into a worse attack.</div>')
    for chain in sorted(ctx["chains"], key=lambda c: -SEV_RANK.get(c["severity"], 0)):
        s = _story(chain, ctx["by_id"])
        steps = "".join(f'<div class="step"><b>Step {i}:</b> {e(t)}</div>' for i, t in enumerate(s["steps"], 1))
        chips = "".join(f'<span class="chip">#{e(m["id"])} {e(m["title"])}</span>' for m in s["members"])
        caveat = ('<div class="composed">Built by rule from the findings below (AI review was not available for this chain).</div>'
                  if s["rule_based"] else "")
        out.append(f'<div class="story"><div class="kicker">Attack scenario &middot; {_badge(chain["severity"])}</div><h3>{e(s["title"])}</h3><hr>'
                   f'<div>An attacker who finds your API can:</div>{steps}'
                   f'<div class="impact"><strong>Business impact:</strong> {e(s["impact"] or "Not stated.")}</div>'
                   f'<div class="composed"><strong>Composed of:</strong> {chips}</div>{caveat}</div>')
    return "".join(out)


def _roadmap_html(roadmap: dict) -> str:
    out = [_section(6, "Remediation roadmap", "roadmap", "What to fix first. Work from the top; every item is numbered once across the three groups.")]
    number = 1
    groups = [("immediate", "IMMEDIATE", "fix before any launch", "rm-immediate"), ("short", "SHORT TERM", "fix within 1 week", "rm-short"),
              ("long", "LONGER TERM", "hardening", "rm-long")]
    for key, title, hint, cls in groups:
        items = roadmap[key]
        out.append(f'<div class="rm-group {cls}">{title}<small>({hint})</small></div>')
        if not items:
            out.append('<div class="empty">Nothing in this group.</div>')
            continue
        out.append(f'<ol class="roadmap" start="{number}">')
        for text, detail, _ in items:
            out.append(f'<li>{e(text)}' + (f'<span class="also">{e(detail)}</span>' if detail else "") + "</li>")
        out.append("</ol>")
        number += len(items)
    return "".join(out)


def _verify(ctx: dict) -> str:
    sample = next((t for t in ctx["real_tests"] if t.get("kind") == "auth"), None) or (ctx["real_tests"][0] if ctx["real_tests"] else None)
    name = sample["file_name"] if sample else "test_auth_post_api_payment.py"
    not_ready = sum(1 for t in ctx["real_tests"] if not t.get("runnable", True))
    caveat = (f'<div class="note">{_plural(not_ready, "test")} need a small change before they can run (for example the app must be importable). '
              "See Appendix A.</div>") if not_ready else ""
    return (_section(7, "How to verify your fixes", "verify") +
            "<p>Download the generated tests (.zip) from the Aegis Swarm dashboard and unzip the <span class=\"mono\">aegis_tests</span> folder into the root of your project. "
            "After fixing each issue, run the corresponding test:</p>"
            f'<pre>pip install pytest httpx fastapi\npytest aegis_tests/{e(name)} -v\n\n# run everything\npytest aegis_tests -v\n\n'
            "# JavaScript projects\nnpm install --save-dev jest supertest\nnpx jest aegis_tests</pre>"
            '<div class="callout"><strong>A PASSING test means the fix worked.</strong> '
            "<strong>A FAILING test means the vulnerability still exists.</strong> Each test asserts the secure behaviour, so every test "
            "should fail on today's code. They were machine-generated: review them before running.</div>" + caveat)


NOT_TESTED = [
    ("UI / frontend security", "XSS in the browser, CSRF, clickjacking, insecure client-side storage."),
    ("Rate limiting and DDoS protection", "Brute-force limits, abuse of expensive endpoints, denial of service."),
    ("Business logic flaws", "Price manipulation, workflow bypasses, abuse of legitimate features."),
    ("Third-party dependency vulnerabilities", "Run <span class=\"mono\">pip audit</span> or <span class=\"mono\">npm audit</span>."),
    ("Infrastructure security", "Server and cloud configuration, TLS, network exposure, secrets management."),
    ("Penetration testing", "Manual expert review that follows leads a scanner cannot."),
]


DEPENDENCY_GAP = ("Unpinned and indirect dependencies", "Only versions pinned in dependency files were checked against the OSV database. "
                  'Unpinned and indirect Python packages were not. Run <span class="mono">pip audit</span> or <span class="mono">npm audit</span> for full coverage.')


def _gaps(ctx: dict) -> str:
    gaps = [DEPENDENCY_GAP if ctx["dep_ok"] and t.startswith("Third-party") else (t, d) for t, d in NOT_TESTED]
    items = "".join(f"<li><strong>{t}</strong> &mdash; {d}</li>" for t, d in gaps)
    return (_section(8, "What was not tested", "gaps", "Honest coverage gaps.") +
            "<p>The following security areas were <strong>not</strong> automatically tested and require manual review or additional tools:</p>"
            f'<ul class="gaps">{items}</ul><div class="callout">For a production launch, consider hiring a security professional to cover these areas.</div>')


def _appendix(ctx: dict) -> str:
    out = ['<h2 id="appendix"><span class="num">A.</span>Appendix</h2><div class="label">A. Generated tests</div>']
    if not ctx["real_tests"]:
        out.append('<div class="empty">No tests were generated: there were no testable findings for this project.</div>')
    else:
        out.append('<table class="tests"><tr><th>Test file</th><th>What it tests</th><th>Kind</th><th>Framework</th><th>Source</th><th>Ready to run</th></tr>')
        for t in ctx["real_tests"]:
            ready = ('<span class="badge tag-ok">Yes</span>' if t.get("runnable", True) else '<span class="badge tag-warn">Needs a small change</span>')
            note = f'<div style="color:#6b7280;font-size:12px;margin-top:2px">{e(t["note"])}</div>' if t.get("note") and not t.get("runnable", True) else ""
            out.append(f'<tr><td class="mono">{e(t["file_name"])}</td><td>{e(t["title"])}{note}</td><td>{e(t["kind"])}</td>'
                       f'<td>{e(t["framework"])}</td><td>{e(t["source"])}</td><td>{ready}</td></tr>')
        out.append("</table>")
    out.append('<div class="label" style="margin-top:24px">B. Route inventory</div>')
    if not ctx["routes"]:
        out.append('<div class="empty">No routes were detected.</div>')
    else:
        out.append('<table class="routes"><tr><th>Route</th><th>Authentication</th><th>Location</th></tr>')
        for r in ctx["routes"]:
            auth = re.search(r"Auth: (\w+)", r.get("description") or "")
            word = auth.group(1) if auth else "unknown"
            badge = {"yes": '<span class="badge st-pass">Protected</span>', "no": '<span class="badge st-fail">Unprotected</span>'}.get(
                word, '<span class="badge st-na">Unknown</span>')
            route_name = re.sub(r"^Route:\s*", "", r["title"])
            out.append(f'<tr><td class="mono">{e(route_name)}</td><td>{badge}</td><td class="mono">{e(_where_text(r)) or "&ndash;"}</td></tr>')
        out.append("</table>")
    return "".join(out)


def render_report(project: dict, findings: list[dict], chains: list[dict], tests: list[dict]) -> str:
    ctx = _analyze(project, findings, chains, tests)
    roadmap = _roadmap(ctx)
    name = project.get("name") or "Untitled project"
    scanned = _parse_time(project.get("created_at"))
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    body = "".join([
        _cover(ctx, roadmap), _coverage(ctx), _owasp(ctx), _critical(ctx), _attack(ctx), _roadmap_html(roadmap),
        _verify(ctx), _gaps(ctx), _appendix(ctx),
        f'<div class="footer">Generated by Aegis Swarm &mdash; AI-powered security testing<br>'
        f"Scan timestamp: {scanned} &nbsp;&middot;&nbsp; Report generated: {generated}</div>",
    ])
    return (
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>Aegis Swarm Security Assessment - {e(name)}</title><style>{CSS}</style></head>"
        f'<body><div class="page">{body}</div></body></html>'
    )
