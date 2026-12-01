import json
import logging
import math
import os
import re
import tomllib
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from agents.common import is_ignored, load_aegisignore
from db.database import SessionLocal
from db.models import Finding

logger = logging.getLogger("aegis.dependency")

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"
BATCH_SIZE = 50
MAX_PACKAGES = 1000
MAX_DETAIL_LOOKUPS = 200
MAX_FINDINGS = 40  # one per vulnerable package; a huge lockfile must not bury the rest of the report
MAX_FILES = 50
SKIP_DIRS = {"node_modules", ".venv", "venv", ".git", "__pycache__", ".tox", "site-packages"}
DEP_FILES = {"requirements.txt", "Pipfile", "pyproject.toml", "package.json", "package-lock.json"}
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
SEVERITY_WORDS = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}

REQ_LINE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)$")
VERSION_TOKEN = re.compile(r"^(\^|~=|~|>=|===|==|=)?v?(\d[\w.+*-]*)$")
UNPINNABLE = re.compile(r"^(git|git\+\w+|http|https|file|link|workspace|npm|github):|^[\w.-]+/[\w.-]+$", re.I)


# ---------------------------------------------------------------- versions
def _lower_bound(spec: str, ecosystem: str) -> tuple[str | None, bool]:
    """The version to look up for a requirement string, and whether it is pinned exactly.

    A range such as ">=1.0,<2" or "^4.17.1" is checked at its lowest allowed version: that is the worst
    case the file permits. Specs with no lower bound ("*", "<2", URLs) cannot be checked.
    """
    spec = (spec or "").strip()
    if not spec or spec in {"*", "latest", "next"} or UNPINNABLE.match(spec):
        return None, False
    spec = re.sub(r"(\^|~=|~|>=|<=|===|==|=|<|>|!=)\s+", r"\1", spec.split("||")[0].split(";")[0])
    for token in spec.replace(",", " ").split():
        m = VERSION_TOKEN.match(token)
        if not m:
            continue
        op, version = m.group(1) or "", m.group(2)
        wildcard = re.search(r"\.[xX*]", version)
        if wildcard:
            version = version[:wildcard.start()]
        if not version:
            continue
        if ecosystem == "npm":
            version = ".".join((version.split("-")[0].split(".") + ["0", "0"])[:3]) + (("-" + version.split("-", 1)[1]) if "-" in version else "")
        exact = op in {"==", "===", "="} or (op == "" and ecosystem == "npm" and not wildcard and version.count(".") == 2)
        return version, exact and not wildcard
    return None, False


def _version_key(version: str):
    try:
        from packaging.version import Version
        return (0, Version(version))
    except Exception:  # noqa: BLE001 - not PEP 440 (npm prereleases etc.): compare the numbers
        return (1, tuple(int(x) for x in re.findall(r"\d+", version.split("-")[0])))


def _newer(a: str, b: str) -> bool:
    try:
        ka, kb = _version_key(a), _version_key(b)
        return ka > kb if ka[0] == kb[0] else (tuple(int(x) for x in re.findall(r"\d+", a)) > tuple(int(x) for x in re.findall(r"\d+", b)))
    except Exception:  # noqa: BLE001
        return False


def _norm_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


# ---------------------------------------------------------------- parsing dependency files
def _dep(name: str, spec: str, ecosystem: str, file: str, line: int | None) -> dict | None:
    version, exact = _lower_bound(spec, ecosystem)
    if not name:
        return None
    return {"name": name, "version": version, "exact": exact, "spec": spec.strip(), "ecosystem": ecosystem, "file": file, "line": line}


def _parse_requirements(text: str, rel: str) -> list[dict]:
    deps = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.split(" #")[0].strip()
        if not line or line.startswith(("#", "-", "http", "git+", ".", "/")):
            continue
        m = REQ_LINE.match(line)
        if m and (dep := _dep(m.group(1), m.group(2), "PyPI", rel, number)):
            deps.append(dep)
    return deps


def _parse_pipfile(text: str, rel: str) -> list[dict]:
    data = tomllib.loads(text)
    deps = []
    for section in ("packages", "dev-packages"):
        for name, value in (data.get(section) or {}).items():
            spec = value if isinstance(value, str) else (value.get("version", "") if isinstance(value, dict) else "")
            if dep := _dep(name, spec, "PyPI", rel, None):
                deps.append(dep)
    return deps


def _parse_pyproject(text: str, rel: str) -> list[dict]:
    data = tomllib.loads(text)
    deps = []
    poetry = (data.get("tool") or {}).get("poetry") or {}
    tables = [poetry.get("dependencies"), poetry.get("dev-dependencies")]
    tables += [g.get("dependencies") for g in (poetry.get("group") or {}).values() if isinstance(g, dict)]
    for table in tables:
        for name, value in (table or {}).items():
            if name.lower() == "python":
                continue
            spec = value if isinstance(value, str) else (value.get("version", "") if isinstance(value, dict) else "")
            if dep := _dep(name, spec, "PyPI", rel, None):
                deps.append(dep)
    project = data.get("project") or {}
    pep621 = list(project.get("dependencies") or [])
    for extra in (project.get("optional-dependencies") or {}).values():
        pep621 += list(extra)
    for requirement in pep621:
        m = REQ_LINE.match(str(requirement).strip())
        if m and (dep := _dep(m.group(1), m.group(2), "PyPI", rel, None)):
            deps.append(dep)
    return deps


def _line_of(text: str, name: str) -> int | None:
    needle = f'"{name}"'
    for number, line in enumerate(text.splitlines(), 1):
        if needle in line:
            return number
    return None


def _parse_package_json(text: str, rel: str) -> list[dict]:
    data = json.loads(text)
    deps = []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in (data.get(section) or {}).items():
            if isinstance(spec, str) and (dep := _dep(name, spec, "npm", rel, _line_of(text, name))):
                deps.append(dep)
    return deps


def _parse_package_lock(text: str, rel: str) -> list[dict]:
    data = json.loads(text)
    found: dict[tuple, dict] = {}

    def add(name: str, version) -> None:
        if isinstance(version, str) and re.match(r"^\d", version) and name:
            found.setdefault((name, version), {"name": name, "version": version, "exact": True, "spec": version,
                                               "ecosystem": "npm", "file": rel, "line": None})

    for key, info in (data.get("packages") or {}).items():  # lockfile v2/v3
        if key and isinstance(info, dict) and not info.get("link"):
            add(key.rsplit("node_modules/", 1)[-1], info.get("version"))

    def walk(tree: dict) -> None:  # lockfile v1 (and the v2 compatibility section)
        for name, info in (tree or {}).items():
            if isinstance(info, dict):
                add(name, info.get("version"))
                walk(info.get("dependencies") or {})

    walk(data.get("dependencies") or {})
    return list(found.values())


PARSERS = {
    "requirements.txt": _parse_requirements, "Pipfile": _parse_pipfile, "pyproject.toml": _parse_pyproject,
    "package.json": _parse_package_json, "package-lock.json": _parse_package_lock,
}


def find_dependency_files(root: Path) -> list[Path]:
    found: list[Path] = []
    for current, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        found += [Path(current) / f for f in sorted(files) if f in DEP_FILES]
        if len(found) >= MAX_FILES:
            break
    return found[:MAX_FILES]


def collect_packages(root: Path, files: list[Path]) -> tuple[list[dict], int]:
    """Every checkable package once, plus the number of requirements whose version could not be determined."""
    by_dir_lock: dict[Path, set[str]] = {}
    parsed: list[tuple[Path, list[dict]]] = []
    for path in files:
        rel = path.relative_to(root).as_posix()
        try:
            deps = PARSERS[path.name](path.read_text(encoding="utf-8", errors="replace"), rel)
        except Exception as exc:  # noqa: BLE001 - a malformed file must not stop the others
            logger.warning("Could not parse %s: %s", rel, exc)
            continue
        if path.name == "package-lock.json":
            by_dir_lock[path.parent] = {d["name"] for d in deps}
        parsed.append((path, deps))

    unique: dict[tuple, dict] = {}
    unpinned = 0
    for path, deps in parsed:
        for dep in deps:
            if path.name == "package.json" and dep["name"] in by_dir_lock.get(path.parent, set()):
                continue  # the lockfile has the exact installed version
            if not dep["version"]:
                unpinned += 1
                continue
            name = _norm_pypi(dep["name"]) if dep["ecosystem"] == "PyPI" else dep["name"]
            unique.setdefault((dep["ecosystem"], name, dep["version"]), dep)
    return list(unique.values())[:MAX_PACKAGES], unpinned


# ---------------------------------------------------------------- OSV
def _post_json(url: str, payload: dict, timeout: int = 20) -> dict:
    request = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                     headers={"Content-Type": "application/json", "User-Agent": "aegis-swarm"})
    with urllib.request.urlopen(request, timeout=timeout) as resp:
        return json.loads(resp.read())


def _get_json(url: str, timeout: int = 10) -> dict:
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "aegis-swarm"}), timeout=timeout) as resp:
        return json.loads(resp.read())


def _query_batch(packages: list[dict]) -> list[list[str]]:
    """OSV vulnerability ids per package (same order as the input). Raises when OSV cannot be reached."""
    ids: list[list[str]] = []
    for start in range(0, len(packages), BATCH_SIZE):
        chunk = packages[start:start + BATCH_SIZE]
        queries = [{"package": {"name": p["query_name"], "ecosystem": p["ecosystem"]}, "version": p["version"]} for p in chunk]
        results = _post_json(OSV_BATCH_URL, {"queries": queries}).get("results", [])
        if len(results) != len(chunk):
            raise ValueError("OSV returned an unexpected number of results")
        for query, result in zip(queries, results):
            found = [v["id"] for v in result.get("vulns", [])]
            token = result.get("next_page_token")
            for _ in range(3):  # a package with very many advisories is paginated
                if not token:
                    break
                page = _post_json(OSV_BATCH_URL, {"queries": [{**query, "page_token": token}]}).get("results", [{}])[0]
                found += [v["id"] for v in page.get("vulns", [])]
                token = page.get("next_page_token")
            ids.append(found)
    return ids


def _cvss3_score(vector: str) -> float | None:
    try:
        parts = dict(p.split(":") for p in vector.split("/")[1:])
        scope_changed = parts["S"] == "C"
        weights = {
            "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[parts["AV"]], "AC": {"L": 0.77, "H": 0.44}[parts["AC"]],
            "PR": {"N": 0.85, "L": 0.68 if scope_changed else 0.62, "H": 0.5 if scope_changed else 0.27}[parts["PR"]],
            "UI": {"N": 0.85, "R": 0.62}[parts["UI"]],
        }
        cia = [{"H": 0.56, "L": 0.22, "N": 0.0}[parts[k]] for k in ("C", "I", "A")]
    except (KeyError, ValueError):
        return None
    iss = 1 - (1 - cia[0]) * (1 - cia[1]) * (1 - cia[2])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * weights["AV"] * weights["AC"] * weights["PR"] * weights["UI"]
    total = min((1.08 if scope_changed else 1.0) * (impact + exploitability), 10)
    return math.ceil(total * 10) / 10


def _severity(vuln: dict) -> str | None:
    """OSV advisory severity, mapped to ours. None when the advisory carries none we can read."""
    candidates = [(vuln.get("database_specific") or {}).get("severity")]
    candidates += [(a.get("ecosystem_specific") or {}).get("severity") for a in vuln.get("affected", [])]
    candidates += [(a.get("database_specific") or {}).get("severity") for a in vuln.get("affected", [])]
    for word in candidates:
        if isinstance(word, str) and word.upper() in SEVERITY_WORDS:
            return SEVERITY_WORDS[word.upper()]
    for entry in vuln.get("severity", []):
        if str(entry.get("type", "")).startswith("CVSS_V3"):
            score = _cvss3_score(str(entry.get("score", "")))
            if score is not None:
                return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
    return None


def _fixed_version(vuln: dict, package: dict) -> str | None:
    """The lowest fixed version above the one in use, per this advisory."""
    best = None
    name = package["query_name"].lower()
    for affected in vuln.get("affected", []):
        info = affected.get("package") or {}
        if info.get("ecosystem") != package["ecosystem"] or (package["ecosystem"] == "PyPI" and _norm_pypi(info.get("name", "")) != name) \
                or (package["ecosystem"] == "npm" and info.get("name") != package["query_name"]):
            continue
        for rng in affected.get("ranges", []):
            for event in rng.get("events", []):
                fixed = event.get("fixed")
                if fixed and _newer(fixed, package["version"]) and (best is None or _newer(best, fixed)):
                    best = fixed
    return best


def _summary(vuln: dict) -> str:
    text = (vuln.get("summary") or (vuln.get("details") or "").strip().split("\n")[0] or "No description provided").strip()
    return text[:220].rstrip(". ") or "No description provided"


def _merge_advisories(vulns: list[dict], package: dict) -> list[dict]:
    """One entry per real vulnerability: OSV lists the same flaw under several ids (GHSA, PYSEC, CVE) that alias each other.

    Returned worst first, each as {label, severity, rated, summary, fix}.
    """
    parent = list(range(len(vulns)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    seen: dict[str, int] = {}
    for index, vuln in enumerate(vulns):
        for name in [vuln.get("id", f"#{index}"), *vuln.get("aliases", [])]:
            if name in seen:
                parent[find(index)] = find(seen[name])
            else:
                seen[name] = index

    groups: dict[int, list[dict]] = {}
    for index, vuln in enumerate(vulns):
        groups.setdefault(find(index), []).append(vuln)

    merged = []
    for members in groups.values():
        rated = [s for s in (_severity(v) for v in members) if s]
        cve = next((a for v in members for a in [v.get("id", ""), *v.get("aliases", [])] if a.startswith("CVE-")), None)
        best = next((v for v in members if v.get("summary")), members[0])
        fixes = [f for f in (_fixed_version(v, package) for v in members) if f]
        fix = None
        for candidate in fixes:  # the earliest fix any source reports
            fix = candidate if fix is None or _newer(fix, candidate) else fix
        merged.append({
            "label": cve or members[0].get("id", "unknown"), "summary": _summary(best), "fix": fix, "rated": bool(rated),
            "severity": max(rated, key=lambda s: SEVERITY_RANK[s]) if rated else "medium",
        })
    return sorted(merged, key=lambda a: (-SEVERITY_RANK[a["severity"]], a["label"]))


def _fetch_details(ids: list[str]) -> dict[str, dict]:
    def one(vuln_id: str) -> tuple[str, dict | None]:
        try:
            return vuln_id, _get_json(OSV_VULN_URL + vuln_id)
        except Exception as exc:  # noqa: BLE001 - one advisory failing must not lose the others
            logger.warning("OSV detail lookup failed for %s: %s", vuln_id, exc)
            return vuln_id, None

    with ThreadPoolExecutor(max_workers=8) as pool:
        return {i: d for i, d in pool.map(one, ids) if d}


# ---------------------------------------------------------------- the agent
class DependencyAgent:
    def __init__(self, project_id: int, repo_path: str):
        self.project_id = project_id
        self.root = Path(repo_path)

    def _save(self, findings: list[dict]) -> None:
        with SessionLocal() as db:
            for f in findings:
                db.add(Finding(project_id=self.project_id, agent="dependency", **f))
            db.commit()

    def _skipped(self, reason: str, files: int, packages: int = 0) -> dict:
        self._save([{"severity": "info", "title": f"Dependency scan skipped ({reason})", "description": None,
                     "file_path": None, "line_number": None}])
        return {"files_found": files, "packages_scanned": packages, "vulnerable_packages": 0, "findings_saved": 1, "skipped": True}

    def run(self) -> dict:
        patterns = load_aegisignore(self.root)
        files = [f for f in find_dependency_files(self.root) if not is_ignored(f.relative_to(self.root).as_posix(), patterns)]
        if not files:
            return self._skipped("no dependency files found", 0)

        packages, unpinned = collect_packages(self.root, files)
        for p in packages:
            p["query_name"] = _norm_pypi(p["name"]) if p["ecosystem"] == "PyPI" else p["name"]
        if not packages:
            return self._skipped("no pinned versions to check", len(files))

        try:
            per_package_ids = _query_batch(packages)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError, KeyError) as exc:
            logger.warning("OSV unreachable: %s", exc)
            return self._skipped("OSV API unreachable", len(files), len(packages))

        vulnerable = [(p, ids) for p, ids in zip(packages, per_package_ids) if ids]
        wanted: list[str] = []
        for _, ids in vulnerable:
            for vuln_id in ids:
                if vuln_id not in wanted and len(wanted) < MAX_DETAIL_LOOKUPS:
                    wanted.append(vuln_id)
        details = _fetch_details(wanted)

        built = []
        for package, ids in vulnerable:
            known = _merge_advisories([details[i] for i in ids if i in details], package)
            missing = [i for i in ids if i not in details]  # advisories whose details could not be fetched
            severity = known[0]["severity"] if known else "medium"
            fix = None
            for candidate in (a["fix"] for a in known if a["fix"]):
                fix = candidate if fix is None or _newer(candidate, fix) else fix
            unfixed = sum(1 for a in known if not a["fix"])

            pinned = f"{package['name']}=={package['version']}" if package["exact"] else f"{package['name']}>={package['version']}"
            total = len(known) + len(missing)
            parts = [f"{known[0]['label']}: {known[0]['summary']}." if known else f"{ids[0]}: advisory details could not be fetched."]
            if total > 1:
                others = [a["label"] for a in known[1:6]]
                listing = f" ({', '.join(others)}{', ...' if total - 1 > len(others) else ''})" if others else ""
                parts.append(f"Also affected by {total - 1} more known vulnerabilities{listing}.")
            if known and not any(a["rated"] for a in known):
                parts.append("OSV gives no severity for these advisories; treated as medium.")
            if not package["exact"]:
                parts.append(f"The file allows \"{package['spec']}\"; the lowest permitted version was checked.")
            if fix:
                parts.append(f"Fix: upgrade to {package['name']}>={fix}" + (f" ({unfixed} advisories have no fixed version)." if unfixed else "."))
            else:
                parts.append("Fix: no fixed version is listed; upgrade to the latest release or replace the package.")
            built.append({
                "severity": severity, "title": f"Vulnerable dependency: {pinned}", "description": " ".join(parts),
                "file_path": package["file"], "line_number": package["line"],
            })

        built.sort(key=lambda f: (-SEVERITY_RANK[f["severity"]], f["title"]))
        saved = built[:MAX_FINDINGS]
        summary = (f"{len(packages)} packages checked against OSV; {len(vulnerable)} vulnerable"
                   + (f"; {unpinned} requirements without a usable version were not checked" if unpinned else "")
                   + (f"; showing the {MAX_FINDINGS} most severe" if len(built) > MAX_FINDINGS else "") + ".")
        saved.append({"severity": "info", "title": f"Dependencies scanned: {len(packages)} packages", "description": summary,
                      "file_path": None, "line_number": None})
        self._save(saved)
        return {
            "files_found": len(files), "packages_scanned": len(packages), "vulnerable_packages": len(vulnerable),
            "findings_saved": len(saved), "skipped": False, "unpinned_not_checked": unpinned,
        }
