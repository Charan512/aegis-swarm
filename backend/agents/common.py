import json
import re

from db.database import SessionLocal
from db.models import Finding


def norm_path(path: str) -> str:
    """Treat {id}, :id, <id>, <int:id> and [id] as the same route segment."""
    path = path.split("?")[0].split("#")[0]
    path = re.sub(r"\{[^/}]*\}|<[^/>]*>|:[A-Za-z_]\w*|\[[^/\]]*\]", "{}", path)
    return path.rstrip("/") or "/"


def parse_json_list(text: str, key: str) -> list:
    """Parse a model reply that should be a JSON list (optionally fenced, or wrapped in {key: [...]})."""
    text = text.strip()
    fence = re.search(r"```(?:json)?\s*(.*?)```", text, re.S)
    if fence:
        text = fence.group(1).strip()
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        start, end = text.find("["), text.rfind("]")
        if start == -1 or end <= start:
            raise
        data = json.loads(text[start:end + 1])
    if isinstance(data, dict):
        data = data.get(key) if isinstance(data.get(key), list) else [data]
    if not isinstance(data, list):
        raise ValueError(f"expected a list of {key}")
    return data


def load_recon_routes(project_id: int) -> list[dict]:
    """Every route recon found, parsed back out of its info findings."""
    routes = []
    with SessionLocal() as db:
        rows = (db.query(Finding)
                .filter(Finding.project_id == project_id, Finding.agent == "recon", Finding.severity == "info")
                .order_by(Finding.id).all())
        for f in rows:
            m = re.match(r"Route: (\S+) (.+)$", f.title or "")
            if not m:
                continue
            auth = re.search(r"Auth: (\w+)", f.description or "")
            path = m.group(2)
            routes.append({
                "key": f.id, "method": m.group(1).upper(), "path": path, "norm": norm_path(path),
                "auth": auth.group(1) if auth else "unknown", "file": f.file_path, "line": f.line_number,
            })
    return routes
