import re

SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}
SARIF_RANK = {
    "critical": "9.5",
    "high": "8.0",
    "medium": "5.5",
    "low": "3.0",
    "info": "1.0",
}


def _rule_id(finding: dict) -> str:
    agent = re.sub(r"[^a-z0-9]+", "-", (finding.get("agent") or "aegis").lower()).strip("-")
    title = (finding.get("title") or "finding").split(":", 1)[0]
    slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:48] or "finding"
    return f"aegis/{agent}/{slug}"


def render_sarif(project: dict, findings: list[dict]) -> dict:
    """Convert Aegis Swarm project findings into a SARIF 2.1.0 report."""
    rules_by_id: dict[str, dict] = {}
    results: list[dict] = []

    for f in findings:
        if f.get("severity") == "info" or (f.get("status") or "open") != "open":
            continue
        rid = _rule_id(f)
        sev = (f.get("severity") or "medium").lower()
        if rid not in rules_by_id:
            rules_by_id[rid] = {
                "id": rid,
                "name": (f.get("title") or rid)[:120],
                "shortDescription": {"text": (f.get("title") or rid)[:160]},
                "defaultConfiguration": {"level": SARIF_LEVEL.get(sev, "warning")},
                "properties": {
                    "tags": ["security", f.get("agent") or "aegis"],
                    "security-severity": SARIF_RANK.get(sev, "5.0"),
                },
            }

        msg_parts = [f.get("title") or "Security finding"]
        if f.get("description"):
            msg_parts.append(f["description"])
        if f.get("fix_explanation"):
            msg_parts.append(f"Suggested fix ({f.get('fix_effort') or 'unknown'} effort): {f['fix_explanation']}")

        entry: dict = {
            "ruleId": rid,
            "level": SARIF_LEVEL.get(sev, "warning"),
            "message": {"text": " — ".join(msg_parts)},
            "properties": {
                "agent": f.get("agent"),
                "severity": sev,
                "finding_id": f.get("id"),
            },
        }
        if f.get("file_path"):
            region = {"startLine": max(1, int(f.get("line_number") or 1))}
            entry["locations"] = [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f["file_path"]},
                    "region": region,
                }
            }]
        results.append(entry)

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Aegis Swarm",
                    "version": "0.2.0",
                    "informationUri": "https://github.com/aegis-swarm/aegis-swarm",
                    "rules": list(rules_by_id.values()),
                }
            },
            "automationDetails": {
                "id": f"aegis-swarm/project-{project.get('id')}",
            },
            "results": results,
        }],
    }
