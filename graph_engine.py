"""
graph_engine.py - SentinelGuard AI Multi-Agent Cybersecurity Engine (LangGraph + Groq gpt-oss-120b)

Architecture (4 Multi-Agent Patterns Combined):
  1. Router + 2nd-Level Specialists (Lab 05 / 10):
       triage_router classifies incident domain & severity, and later routes
       remediation to one of 4 specialized Fix & Implementation Engineers.
  2. Orchestrator-Worker Parallel Fan-Out (Lab 06):
       triage_router spawns 3 concurrent forensic investigators via LangGraph `Send`,
       each receiving an isolated state slice and forensic tools.
  3. Tool Specialization & Context Isolation (Lab 03 / 10):
       Forensic workers only get intel/MITRE/CMDB tools; Implementation Engineers
       only get playbook & safety-guardrail validation tools.
  4. Maker-Checker / Reflection Loop (Lab 09 / 12):
       safety_auditor inspects the proposed implementation for destructive commands,
       missing rollback/verification, and completeness—looping back up to MAX_REVISIONS
       times until safe & approved.
"""

import operator
import random
import re
import time
from typing import Annotated, Literal

import groq
from langchain.agents import create_agent
from langchain_core.messages import HumanMessage
from langgraph.graph import END, START, StateGraph
from langgraph.types import Send
from pydantic import BaseModel, Field
from typing_extensions import TypedDict

from cyber_tools import (
    check_threat_intel,
    fetch_remediation_playbook,
    lookup_mitre_attack,
    query_cve_and_assets,
    validate_safety_guardrails,
)
from model_config import get_groq_model, structured_llm

MAX_REVISIONS = 2


def _invoke_resilient(callable_fn):
    """Invoke a Groq LLM/agent call with rate-limit-aware backoff for free-tier TPM limits."""
    for attempt in range(5):
        try:
            return callable_fn()
        except groq.RateLimitError as exc:
            if attempt == 4:
                raise
            match = re.search(r"try again in (\d+(?:\.\d+)?)s", str(exc), re.IGNORECASE)
            wait_s = float(match.group(1)) + 1.5 if match else (6.0 * (attempt + 1))
            time.sleep(min(wait_s, 22.0) + random.uniform(0.3, 1.2))


# ---------------------------------------------------------------------------
# Structured Schemas (all fields required for Groq strict json_schema mode)
# ---------------------------------------------------------------------------
class ForensicTask(BaseModel):
    track_name: str = Field(description="Short name of the forensic track (2-4 words)")
    focus: str = Field(description="Which tool/angle to investigate and exact entities to check")


class TriageDecision(BaseModel):
    reason: str = Field(description="One sentence explaining the classification and severity")
    domain: Literal[
        "cloud_iam",
        "endpoint_malware",
        "web_app_exploit",
        "identity_phishing",
    ] = Field(description="Primary cybersecurity incident domain")
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] = Field(
        description="Incident severity level"
    )
    iocs: list[str] = Field(
        description="Extracted IOCs: IPs, domains, hashes, user accounts, access keys, hosts, or CVEs"
    )
    tasks: list[ForensicTask] = Field(
        description="Exactly 3 parallel forensic investigation tracks: Threat Intel/IOCs, MITRE ATT&CK TTPs, and Asset/CVE Blast Radius"
    )


class IncidentIdentification(BaseModel):
    incident_title: str = Field(description="Concise executive title of the incident")
    root_cause: str = Field(description="Technical root cause in 2-3 clear sentences")
    attack_chain: list[str] = Field(
        description="Ordered step-by-step reconstruction of the attack timeline"
    )
    mitre_techniques: list[str] = Field(
        description="Confirmed MITRE ATT&CK technique IDs and names (e.g. T1530 - Data from Cloud Storage)"
    )
    affected_assets: list[str] = Field(
        description="Impacted hosts, cloud accounts, identities, or services with criticality"
    )
    business_impact: str = Field(description="Data, availability, or compliance impact summary")


class RemediationPackage(BaseModel):
    summary: str = Field(description="2-sentence executive summary of the remediation strategy")
    containment_steps: list[str] = Field(
        description="Immediate containment actions (minutes) to stop active bleeding"
    )
    fix_architecture: list[str] = Field(
        description="Permanent eradication & hardening fixes addressing the root cause"
    )
    implementation_script: str = Field(
        description="Ready-to-run CLI / Bash / PowerShell / AWS CLI / Nginx / IaC implementation commands or script with comments"
    )
    verification_checks: list[str] = Field(
        description="Concrete commands or checks to prove the fix worked and attacker access is gone"
    )
    rollback_plan: str = Field(
        description="Step-by-step rollback procedure and pre-change backup instructions"
    )


class AuditVerdict(BaseModel):
    passed: bool = Field(
        description="True ONLY if the remediation has containment, root-cause fix, concrete script, verification checks, rollback plan, and passes safety guardrails"
    )
    safety_score: int = Field(
        description="Score from 1 to 100 reflecting production safety, least privilege, and completeness"
    )
    findings: str = Field(
        description="Specific gaps or risks to fix, or 'All SecOps safety & completeness checks passed.'"
    )


# ---------------------------------------------------------------------------
# Graph States
# ---------------------------------------------------------------------------
class IncidentState(TypedDict):
    raw_alert: str
    domain: str
    severity: str
    triage_reason: str
    iocs: list[str]
    forensic_plan: list[dict]
    investigations: Annotated[list[str], operator.add]
    identification: dict
    remediation: dict
    audit_passed: bool
    audit_score: int
    audit_feedback: str
    revisions: int
    trace: Annotated[list[str], operator.add]


class WorkerPacket(TypedDict):
    raw_alert: str
    iocs: list[str]
    track_name: str
    focus: str


# ---------------------------------------------------------------------------
# Lazy Agent / Model Builders (ensures st.secrets is read at runtime)
# ---------------------------------------------------------------------------
def _get_forensic_worker_agent():
    model = get_groq_model(temperature=0.0, max_tokens=300)
    return create_agent(
        model=model,
        tools=[check_threat_intel, lookup_mitre_attack, query_cve_and_assets],
        system_prompt=(
            "You are a Tier-3 SOC Forensic Investigator. Call the single most relevant tool for your track once, "
            "then write 3-4 concise bullet points citing exact IOCs, MITRE IDs, and asset facts. No fluff."
        ),
    )


def _get_specialist_agent(domain: str):
    domain_personas = {
        "cloud_iam": (
            "You are a Principal Cloud Security & AWS IAM Remediation Engineer. "
            "Specialize in AWS CLI / IAM least-privilege policies, STS session revocation, "
            "S3 bucket policy conditions, and zero-downtime key rotation."
        ),
        "endpoint_malware": (
            "You are a Principal EDR & Windows/AD Incident Containment Engineer. "
            "Specialize in EDR host isolation, PowerShell/AD account containment, "
            "SMB lateral-movement blocking, scheduled-task eradication, and immutable backup recovery."
        ),
        "web_app_exploit": (
            "You are a Principal AppSec & WAF Remediation Engineer. "
            "Specialize in Nginx/ModSecurity WAF virtual patching, parameterized SQL fixes, "
            "webshell eradication, read-only upload hardening, and DB credential rotation."
        ),
        "identity_phishing": (
            "You are a Principal Identity & M365/Entra SOC Engineer. "
            "Specialize in Microsoft Graph PowerShell token/session revocation, OAuth enterprise "
            "app consent cleanup, Exchange inbox rule removal, and FIDO2 MFA enforcement."
        ),
    }
    persona = domain_personas.get(domain, domain_personas["cloud_iam"])
    model = get_groq_model(temperature=0.0, max_tokens=900)
    return create_agent(
        model=model,
        tools=[fetch_remediation_playbook, validate_safety_guardrails],
        system_prompt=(
            f"{persona}\n"
            "First call `fetch_remediation_playbook` for your domain to anchor on approved procedures. "
            "Draft concrete containment steps, permanent root-cause fix, a concise executable implementation "
            "script (15-25 lines of focused, least-privilege CLI/IaC commands—never use wildcard `Action: *` or `iam:*` Allow rules), "
            "verification checks, and an explicit pre-change backup & rollback plan. "
            "Before finalizing, call `validate_safety_guardrails` on your proposed commands and fix any warnings."
        ),
    )


# ---------------------------------------------------------------------------
# Graph Nodes
# ---------------------------------------------------------------------------
def triage_router(state: IncidentState) -> dict:
    """Router + Planner: Classifies domain/severity, extracts IOCs, plans 3 parallel tracks."""
    model = get_groq_model(temperature=0.0, max_tokens=450)
    decider = structured_llm(model, TriageDecision)
    decision: TriageDecision = _invoke_resilient(
        lambda: decider.invoke(
            "Triage this cybersecurity incident alert. Classify the primary domain "
            "('cloud_iam', 'endpoint_malware', 'web_app_exploit', or 'identity_phishing'), "
            "assign severity, extract key IOCs (IPs, domains, hashes, users, keys, hosts, CVEs), "
            "and define exactly 3 parallel forensic investigation tracks:\n"
            "  1. Threat Intel & IOC Enrichment\n"
            "  2. MITRE ATT&CK TTP Mapping\n"
            "  3. Asset & CVE Blast-Radius Analysis\n\n"
            f"ALERT:\n{state['raw_alert']}"
        )
    )
    return {
        "domain": decision.domain,
        "severity": decision.severity,
        "triage_reason": decision.reason,
        "iocs": decision.iocs,
        "forensic_plan": [t.model_dump() for t in decision.tasks],
        "trace": [
            f"[Triage Router] Classified as {decision.domain.upper()} ({decision.severity}) | "
            f"Extracted {len(decision.iocs)} IOC(s) | Spawning {len(decision.tasks)} parallel forensic workers"
        ],
    }


def fan_out_forensics(state: IncidentState) -> list[Send]:
    """Orchestrator Fan-Out: Launches parallel forensic workers with isolated packets."""
    return [
        Send(
            "forensic_worker",
            {
                "raw_alert": state["raw_alert"],
                "iocs": state["iocs"],
                "track_name": item["track_name"],
                "focus": item["focus"],
            },
        )
        for item in state["forensic_plan"]
    ]


def forensic_worker(state: WorkerPacket) -> dict:
    """Parallel Worker Agent: Executes one isolated forensic track using specialized tools."""
    agent = _get_forensic_worker_agent()
    alert_excerpt = state["raw_alert"][:700]
    prompt = (
        f"Track: {state['track_name']}\n"
        f"Focus: {state['focus']}\n"
        f"IOCs: {', '.join(state['iocs'])}\n"
        f"Alert Excerpt:\n{alert_excerpt}"
    )
    result = _invoke_resilient(lambda: agent.invoke({"messages": [HumanMessage(content=prompt)]}))
    finding = result["messages"][-1].content.strip()
    return {
        "investigations": [f"### {state['track_name']}\n{finding}"],
        "trace": [f"[Parallel Worker] Completed track: {state['track_name']}"],
    }


def incident_identifier(state: IncidentState) -> dict:
    """Combiner: Synthesizes all parallel forensic tracks into Incident Identification."""
    model = get_groq_model(temperature=0.0, max_tokens=700)
    identifier = structured_llm(model, IncidentIdentification)
    combined_notes = "\n\n".join(state["investigations"])
    report: IncidentIdentification = _invoke_resilient(
        lambda: identifier.invoke(
            "Synthesize these parallel forensic investigation reports into a concise "
            "Incident Identification report. Only cite evidence observed in the alert or reports.\n\n"
            f"Domain: {state['domain']} | Severity: {state['severity']}\n"
            f"Raw Alert:\n{state['raw_alert']}\n\n"
            f"Forensic Investigation Tracks:\n{combined_notes}"
        )
    )
    return {
        "identification": report.model_dump(),
        "trace": [
            f"[Incident Identifier] Synthesized {len(state['investigations'])} tracks -> "
            f"Identified '{report.incident_title}' ({len(report.mitre_techniques)} MITRE TTPs)"
        ],
    }


def route_to_specialist(state: IncidentState) -> str:
    """2nd-Level Specialist Router: Selects the domain-aligned engineering node."""
    valid = {"cloud_iam", "endpoint_malware", "web_app_exploit", "identity_phishing"}
    return state["domain"] if state["domain"] in valid else "cloud_iam"


def _run_specialist_engineer(state: IncidentState, domain: str, label: str) -> dict:
    """Shared execution helper for the 4 domain-specialized implementation engineers."""
    agent = _get_specialist_agent(domain)
    ident = state["identification"]
    revision_context = ""
    if state.get("revisions", 0) > 0 and state.get("audit_feedback"):
        revision_context = (
            f"\n\nCRITICAL AUDIT FEEDBACK TO FIX (Revision #{state['revisions']}):\n"
            f"{state['audit_feedback']}\n"
            "Address every point raised by the SecOps Safety Auditor."
        )

    prompt = (
        f"Incident Title: {ident.get('incident_title', '')}\n"
        f"Severity: {state['severity']} | Domain: {domain}\n"
        f"Root Cause: {ident.get('root_cause', '')}\n"
        f"Affected Assets: {', '.join(ident.get('affected_assets', []))}\n"
        f"IOCs: {', '.join(state['iocs'])}\n"
        f"Attack Chain: {' -> '.join(ident.get('attack_chain', []))}\n"
        f"{revision_context}\n\n"
        "Use `fetch_remediation_playbook` and `validate_safety_guardrails`, then produce a complete "
        "containment, permanent fix, executable implementation script, verification, and rollback plan."
    )
    agent_res = _invoke_resilient(lambda: agent.invoke({"messages": [HumanMessage(content=prompt)]}))
    raw_draft = agent_res["messages"][-1].content.strip()

    # Structure the specialist's verified engineering output into RemediationPackage
    struct_model = structured_llm(get_groq_model(temperature=0.0, max_tokens=1800), RemediationPackage)
    package: RemediationPackage = _invoke_resilient(
        lambda: struct_model.invoke(
            "Convert this engineering remediation draft into the structured RemediationPackage schema. "
            "Keep `implementation_script` concise (15-25 lines of focused commands) while preserving exact CLI commands, "
            "verification steps, and rollback instructions.\n\n"
            f"{raw_draft}"
        )
    )
    attempt = state.get("revisions", 0) + 1
    return {
        "remediation": package.model_dump(),
        "trace": [f"[{label}] Generated solution & implementation package (v{attempt})"],
    }


def cloud_iam_engineer(state: IncidentState) -> dict:
    return _run_specialist_engineer(state, "cloud_iam", "Cloud IAM Engineer")


def endpoint_edr_engineer(state: IncidentState) -> dict:
    return _run_specialist_engineer(state, "endpoint_malware", "Endpoint/EDR Engineer")


def appsec_waf_engineer(state: IncidentState) -> dict:
    return _run_specialist_engineer(state, "web_app_exploit", "AppSec/WAF Engineer")


def identity_soc_engineer(state: IncidentState) -> dict:
    return _run_specialist_engineer(state, "identity_phishing", "Identity/M365 Engineer")


def safety_auditor(state: IncidentState) -> dict:
    """Maker-Checker / Reflection Gate: Validates safety, rollback, and completeness."""
    rem = state["remediation"]
    script_text = rem.get("implementation_script", "")
    # Deterministic static guardrail pre-check
    guardrail_report = validate_safety_guardrails.invoke(
        {
            "proposed_commands": (
                f"{script_text}\n"
                f"Rollback: {rem.get('rollback_plan', '')}\n"
                f"Verification: {' '.join(rem.get('verification_checks', []))}"
            )
        }
    )

    auditor_model = structured_llm(get_groq_model(temperature=0.0, max_tokens=350), AuditVerdict)
    verdict: AuditVerdict = _invoke_resilient(
        lambda: auditor_model.invoke(
            "You are an independent Principal SecOps Safety & Change-Control Auditor.\n"
            "Review this remediation package against the identified incident and automated guardrail report.\n"
            "Pass ONLY if:\n"
            "  1. Containment stops active IOCs/compromised accounts immediately.\n"
            "  2. Fix eliminates the technical root cause (not just symptoms).\n"
            "  3. Implementation script contains concrete, safe, least-privilege commands.\n"
            "  4. Post-fix verification checks and pre-change backup/rollback plan are explicit.\n"
            "  5. No unresolved HIGH/CRITICAL guardrail alerts exist.\n\n"
            f"Incident: {state['identification']}\n"
            f"IOCs: {state['iocs']}\n"
            f"Remediation Package: {rem}\n\n"
            f"Automated Guardrail Check:\n{guardrail_report}"
        )
    )

    mark = "PASS" if verdict.passed else "FAIL"
    new_revisions = state["revisions"] if verdict.passed else state["revisions"] + 1
    return {
        "audit_passed": verdict.passed,
        "audit_score": verdict.safety_score,
        "audit_feedback": verdict.findings,
        "revisions": new_revisions,
        "trace": [
            f"[Safety Auditor] {mark} (Score: {verdict.safety_score}/100) — {verdict.findings}"
        ],
    }


def after_audit(state: IncidentState) -> str:
    """Reflection loop edge: finish if passed or max revisions reached; else revise."""
    if state["audit_passed"] or state["revisions"] > MAX_REVISIONS:
        return "done"
    return route_to_specialist(state)


# ---------------------------------------------------------------------------
# Graph Compilation
# ---------------------------------------------------------------------------
def build_graph():
    builder = StateGraph(IncidentState)

    builder.add_node("triage_router", triage_router)
    builder.add_node("forensic_worker", forensic_worker)
    builder.add_node("incident_identifier", incident_identifier)
    builder.add_node("cloud_iam_engineer", cloud_iam_engineer)
    builder.add_node("endpoint_edr_engineer", endpoint_edr_engineer)
    builder.add_node("appsec_waf_engineer", appsec_waf_engineer)
    builder.add_node("identity_soc_engineer", identity_soc_engineer)
    builder.add_node("safety_auditor", safety_auditor)

    builder.add_edge(START, "triage_router")
    builder.add_conditional_edges("triage_router", fan_out_forensics, ["forensic_worker"])
    builder.add_edge("forensic_worker", "incident_identifier")
    builder.add_conditional_edges(
        "incident_identifier",
        route_to_specialist,
        {
            "cloud_iam": "cloud_iam_engineer",
            "endpoint_malware": "endpoint_edr_engineer",
            "web_app_exploit": "appsec_waf_engineer",
            "identity_phishing": "identity_soc_engineer",
        },
    )
    for specialist in (
        "cloud_iam_engineer",
        "endpoint_edr_engineer",
        "appsec_waf_engineer",
        "identity_soc_engineer",
    ):
        builder.add_edge(specialist, "safety_auditor")

    builder.add_conditional_edges(
        "safety_auditor",
        after_audit,
        {
            "cloud_iam": "cloud_iam_engineer",
            "endpoint_malware": "endpoint_edr_engineer",
            "web_app_exploit": "appsec_waf_engineer",
            "identity_phishing": "identity_soc_engineer",
            "done": END,
        },
    )
    return builder.compile()


def initial_state(raw_alert: str) -> dict:
    return {
        "raw_alert": raw_alert,
        "domain": "",
        "severity": "",
        "triage_reason": "",
        "iocs": [],
        "forensic_plan": [],
        "investigations": [],
        "identification": {},
        "remediation": {},
        "audit_passed": False,
        "audit_score": 0,
        "audit_feedback": "",
        "revisions": 0,
        "trace": [],
    }
