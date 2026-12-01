import logging
from typing import TypedDict

from langgraph.graph import END, START, StateGraph

from agents.chain_agent import ChainAgent
from agents.dependency_agent import DependencyAgent
from agents.recon_agent import ReconAgent
from agents.remediation_agent import RemediationAgent
from agents.sast_agent import SastAgent
from agents.secrets_agent import SecretsAgent
from agents.spec_agent import SpecAgent
from agents.testgen_agent import TestGenAgent
from db.database import SessionLocal
from db.models import Finding, Project
from queue_client import publish_progress

logger = logging.getLogger("aegis.graph")

SCORE_PENALTIES = {"critical": 20, "high": 10, "medium": 5, "low": 2}
SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}
AGENT_PENALTY_CAP = 25  # no single agent can take more than this off the score, however many findings it reports


class AegisState(TypedDict):
    project_id: int
    repo_path: str
    findings: list
    dep_result: dict
    secrets_result: dict
    recon_result: dict
    sast_result: dict
    spec_result: dict
    chain_result: dict
    testgen_result: dict
    remediation_result: dict
    errors: list
    status: str


def _set_stage(project_id: int, stage: str, status: str = "scanning", message: str | None = None) -> None:
    with SessionLocal() as db:
        project = db.get(Project, project_id)
        if project is not None:
            project.status = status
            project.current_stage = stage
            project.progress_message = message
            db.commit()
    publish_progress(project_id, stage=stage, status=status, message=message)


def _load_findings(project_id: int) -> list:
    with SessionLocal() as db:
        rows = db.query(Finding).filter(Finding.project_id == project_id).all()
        return [{"id": f.id, "agent": f.agent, "severity": f.severity, "title": f.title} for f in rows]


def dependency_node(state: AegisState) -> dict:
    _set_stage(state["project_id"], "dependency", message="Scanning dependencies against OSV")
    try:
        result = DependencyAgent(state["project_id"], state["repo_path"]).run()
    except Exception as exc:  # noqa: BLE001 - a dependency-scan failure must never fail the whole scan
        logger.exception("Dependency agent failed")
        return {"dep_result": {"error": str(exc)}}
    return {"dep_result": result, "findings": _load_findings(state["project_id"])}


def secrets_node(state: AegisState) -> dict:
    _set_stage(state["project_id"], "secrets", message="Scanning repository for hardcoded secrets")
    try:
        result = SecretsAgent(state["project_id"], state["repo_path"]).run()
    except Exception as exc:  # noqa: BLE001 - a secrets-scan failure must never fail the whole scan
        logger.exception("Secrets agent failed")
        return {"secrets_result": {"error": str(exc)}}
    return {"secrets_result": result, "findings": _load_findings(state["project_id"])}


def recon_node(state: AegisState) -> dict:
    _set_stage(state["project_id"], "recon", message="Mapping routes and authentication")
    try:
        result = ReconAgent(state["project_id"], state["repo_path"]).run()
    except Exception as exc:  # noqa: BLE001
        logger.exception("Recon agent failed")
        return {"errors": state["errors"] + [f"recon: {exc}"], "status": "failed"}

    return {"recon_result": result, "findings": _load_findings(state["project_id"]), "status": "scanning"}


def sast_node(state: AegisState) -> dict:
    if state["errors"]:
        return {}
    _set_stage(state["project_id"], "sast", message="Running static analysis and AI triage")
    try:
        result = SastAgent(state["project_id"], state["repo_path"]).run()
    except Exception as exc:  # noqa: BLE001 - a SAST failure must never fail the whole scan
        logger.exception("SAST agent failed")
        return {"sast_result": {"error": str(exc)}}
    return {"sast_result": result, "findings": _load_findings(state["project_id"])}


def spec_node(state: AegisState) -> dict:
    if state["errors"]:
        return {}
    _set_stage(state["project_id"], "spec", message="Checking code against documentation")
    try:
        result = SpecAgent(state["project_id"], state["repo_path"]).run()
    except Exception as exc:  # noqa: BLE001 - a spec failure must never fail the whole scan
        logger.exception("Spec agent failed")
        return {"spec_result": {"error": str(exc)}}
    return {"spec_result": result, "findings": _load_findings(state["project_id"])}


def chain_node(state: AegisState) -> dict:
    if state["errors"]:
        return {}
    _set_stage(state["project_id"], "chain", message="Analysing exploit chains")
    try:
        result = ChainAgent(state["project_id"], state["repo_path"]).run()
    except Exception as exc:  # noqa: BLE001 - a chain failure must never fail the whole scan
        logger.exception("Chain agent failed")
        return {"chain_result": {"error": str(exc)}}
    return {"chain_result": result}


def testgen_node(state: AegisState) -> dict:
    if state["errors"]:
        return {}
    _set_stage(state["project_id"], "testgen", message="Generating security regression tests")
    try:
        result = TestGenAgent(state["project_id"], state["repo_path"]).run()
    except Exception as exc:  # noqa: BLE001 - test generation must never fail the whole scan
        logger.exception("Test-gen agent failed")
        return {"testgen_result": {"error": str(exc)}}
    return {"testgen_result": result}


def remediation_node(state: AegisState) -> dict:
    if state["errors"]:
        return {}
    _set_stage(state["project_id"], "remediation", message="Generating code fix suggestions")
    try:
        result = RemediationAgent(state["project_id"], state["repo_path"]).run()
    except Exception as exc:  # noqa: BLE001 - fix suggestions are optional; a failure must never fail the scan
        logger.exception("Remediation agent failed")
        result = {"error": str(exc)}
    _set_stage(state["project_id"], "complete", status="complete", message="Scan complete")
    return {"remediation_result": result, "status": "complete"}


def compute_score(findings: list) -> int:
    """Launch readiness 0-100 from non-info findings (rows with agent/severity/file_path/line_number).

    Findings that point at the same file and line are one problem reported by several agents (or several rules), so
    only the worst of them is counted; without a file and line there is nothing to match on and each counts.
    Each agent's penalties are then capped at AGENT_PENALTY_CAP, so one noisy agent (spec checks code recon and SAST
    already checked) cannot zero the score alone. Attack chains do not cost points: they restate their member
    findings, which are already counted, and are shown separately.
    """
    worst: dict = {}
    for f in findings:
        if getattr(f, "status", "open") not in (None, "open"):
            continue
        if f.severity not in SCORE_PENALTIES:
            continue
        key = (f.file_path, f.line_number) if f.file_path and f.line_number else ("finding", f.id)
        # on a tie prefer the non-spec finding, so the duplicate does not eat into spec's cap
        rank = (SEVERITY_ORDER[f.severity], f.agent != "spec")
        if key not in worst or rank > worst[key][0]:
            worst[key] = (rank, f)

    per_agent: dict[str, int] = {}
    for _, f in worst.values():
        per_agent[f.agent] = per_agent.get(f.agent, 0) + SCORE_PENALTIES[f.severity]
    return max(0, 100 - sum(min(points, AGENT_PENALTY_CAP) for points in per_agent.values()))


def score_node(state: AegisState) -> dict:
    with SessionLocal() as db:
        project = db.get(Project, state["project_id"])
        if project is None:
            return {"status": "failed"}
        if state["errors"]:
            project.status = "failed"
            project.current_stage = "failed"
            project.progress_message = "; ".join(state["errors"])[:300]
            db.commit()
            publish_progress(state["project_id"], stage="failed", status="failed", message=project.progress_message)
            return {"status": "failed"}

        _set_stage(state["project_id"], "score", message="Computing launch readiness score")
        findings = (
            db.query(Finding.id, Finding.agent, Finding.severity, Finding.file_path, Finding.line_number, Finding.status)
            .filter(Finding.project_id == state["project_id"], Finding.severity != "info")
            .all()
        )
        score = compute_score(findings)
        project.launch_score = score
        db.commit()
    return {"status": "scanning"}


def build_graph():
    graph = StateGraph(AegisState)
    graph.add_node("dependency_node", dependency_node)
    graph.add_node("secrets_node", secrets_node)
    graph.add_node("recon_node", recon_node)
    graph.add_node("sast_node", sast_node)
    graph.add_node("spec_node", spec_node)
    graph.add_node("chain_node", chain_node)
    graph.add_node("testgen_node", testgen_node)
    graph.add_node("score_node", score_node)
    graph.add_node("remediation_node", remediation_node)
    graph.add_edge(START, "dependency_node")  # first, so its findings are there for the chain agent
    graph.add_edge("dependency_node", "secrets_node")
    graph.add_edge("secrets_node", "recon_node")
    graph.add_edge("recon_node", "sast_node")
    graph.add_edge("sast_node", "spec_node")
    graph.add_edge("spec_node", "chain_node")
    graph.add_edge("chain_node", "testgen_node")
    graph.add_edge("testgen_node", "score_node")
    graph.add_edge("score_node", "remediation_node")  # after scoring: fixes are advice, they never change the score
    graph.add_edge("remediation_node", END)
    return graph.compile()


aegis_graph = build_graph()


def run_scan(project_id: int, repo_path: str) -> dict:
    return aegis_graph.invoke({
        "project_id": project_id,
        "repo_path": repo_path,
        "findings": [],
        "dep_result": {},
        "secrets_result": {},
        "recon_result": {},
        "sast_result": {},
        "spec_result": {},
        "chain_result": {},
        "testgen_result": {},
        "remediation_result": {},
        "errors": [],
        "status": "pending",
    })
