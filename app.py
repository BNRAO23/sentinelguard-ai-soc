"""
app.py - SentinelGuard AI: Multi-Agent Cybersecurity Incident Identification,
Remediation Solution & Implementation Command Center.

Powered by LangGraph + Groq (`openai/gpt-oss-120b`).
Run locally:
    streamlit run app.py
"""

import json
from datetime import datetime, timezone

import streamlit as st

from graph_engine import MAX_REVISIONS, build_graph, initial_state
from model_config import GROQ_MODEL, has_groq_key
from scenarios import INCIDENT_SCENARIOS

# ---------------------------------------------------------------------------
# Page Config & Custom Styling
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="SentinelGuard AI — Multi-Agent SOC",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    .hero-box {
        background: linear-gradient(135deg, #10192b 0%, #16243d 100%);
        border: 1px solid #243656;
        border-left: 5px solid #00E5A8;
        border-radius: 10px;
        padding: 18px 22px;
        margin-bottom: 18px;
    }
    .hero-title {
        font-size: 1.75rem;
        font-weight: 700;
        color: #F0F6FC;
        margin: 0 0 6px 0;
    }
    .hero-sub {
        color: #A8B8D0;
        font-size: 0.96rem;
        margin: 0;
    }
    .badge {
        display: inline-block;
        padding: 4px 10px;
        border-radius: 999px;
        font-size: 0.78rem;
        font-weight: 700;
        letter-spacing: 0.04em;
        margin-right: 6px;
    }
    .sev-CRITICAL { background: #4c1119; color: #ff6b7d; border: 1px solid #ff4d63; }
    .sev-HIGH     { background: #4a260c; color: #ffa94d; border: 1px solid #ff922b; }
    .sev-MEDIUM   { background: #3f360d; color: #ffd43b; border: 1px solid #fcc419; }
    .sev-LOW      { background: #0f3a2e; color: #38d9a9; border: 1px solid #20c997; }
    .domain-pill  { background: #162c46; color: #74c0fc; border: 1px solid #339af0; }
    .audit-pass   { background: #0e3b2e; color: #00E5A8; border: 1px solid #00E5A8; }
    .audit-fail   { background: #4c1119; color: #ff6b7d; border: 1px solid #ff4d63; }
    .ioc-chip {
        display: inline-block;
        background: #172338;
        border: 1px solid #2c4166;
        color: #93c5fd;
        padding: 3px 9px;
        border-radius: 6px;
        font-family: monospace;
        font-size: 0.82rem;
        margin: 3px 5px 3px 0;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_resource
def get_compiled_graph():
    return build_graph()


def build_markdown_report(result: dict) -> str:
    ident = result.get("identification", {})
    rem = result.get("remediation", {})
    lines = [
        f"# SentinelGuard AI Incident Report: {ident.get('incident_title', 'Incident')}",
        f"- **Generated (UTC):** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"- **Model:** Groq `{GROQ_MODEL}`",
        f"- **Domain:** `{result.get('domain', '')}` | **Severity:** `{result.get('severity', '')}`",
        f"- **Safety Audit:** {'PASS' if result.get('audit_passed') else 'FLAGGED'} "
        f"(Score: {result.get('audit_score', 0)}/100, Revisions: {result.get('revisions', 0)})",
        "",
        "## 1. Incident Identification",
        f"**Root Cause:** {ident.get('root_cause', '')}",
        f"\n**Business Impact:** {ident.get('business_impact', '')}",
        "\n### Extracted IOCs",
        *[f"- `{ioc}`" for ioc in result.get("iocs", [])],
        "\n### MITRE ATT&CK Techniques",
        *[f"- {t}" for t in ident.get("mitre_techniques", [])],
        "\n### Attack Chain",
        *[f"{idx + 1}. {step}" for idx, step in enumerate(ident.get("attack_chain", []))],
        "\n### Affected Assets",
        *[f"- {a}" for a in ident.get("affected_assets", [])],
        "",
        "## 2. Solution & Implementation",
        f"**Strategy:** {rem.get('summary', '')}",
        "\n### Immediate Containment",
        *[f"- {s}" for s in rem.get("containment_steps", [])],
        "\n### Permanent Fix Architecture",
        *[f"- {s}" for s in rem.get("fix_architecture", [])],
        "\n### Implementation Script / Commands",
        "```bash",
        rem.get("implementation_script", ""),
        "```",
        "\n### Post-Fix Verification Checks",
        *[f"- {v}" for v in rem.get("verification_checks", [])],
        "\n### Pre-Change Backup & Rollback Plan",
        rem.get("rollback_plan", ""),
        "",
        "## 3. Multi-Agent Execution Trace",
        *[f"- {t}" for t in result.get("trace", [])],
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------
with st.sidebar:
    st.markdown("## 🛡️ SentinelGuard AI")
    st.caption("Autonomous Multi-Agent SOC Engine")

    if has_groq_key():
        st.success(f"Groq Connected · `{GROQ_MODEL}`", icon="✅")
    else:
        st.error(
            "Missing `GROQ_API_KEY`. Add it in `.streamlit/secrets.toml` or Streamlit Cloud Secrets.",
            icon="🔑",
        )

    st.divider()
    st.markdown("### 📡 Load Incident Scenario")
    scenario_names = ["Custom Incident Input"] + list(INCIDENT_SCENARIOS.keys())
    selected_scenario = st.selectbox(
        "Choose a simulated SOC alert",
        scenario_names,
        index=1,
    )

    if st.button("Load Selected Scenario", use_container_width=True):
        if selected_scenario == "Custom Incident Input":
            st.session_state["alert_input"] = ""
        else:
            st.session_state["alert_input"] = INCIDENT_SCENARIOS[selected_scenario]

    st.divider()
    st.markdown("### 🧩 Patterns Implemented")
    st.markdown(
        "- **Router + 2nd-Level Specialists**\n"
        "- **Orchestrator-Worker (`Send` Parallel Fan-Out)**\n"
        "- **Tool & Context Isolation**\n"
        "- **Maker-Checker Reflection Loop**"
    )

    with st.expander("View LangGraph Topology", expanded=False):
        graph = get_compiled_graph()
        try:
            png_bytes = graph.get_graph().draw_mermaid_png()
            st.image(png_bytes, caption="SentinelGuard Multi-Agent Graph", use_container_width=True)
        except Exception:
            st.code(graph.get_graph().draw_mermaid(), language="mermaid")


# ---------------------------------------------------------------------------
# Hero Header
# ---------------------------------------------------------------------------
st.markdown(
    f"""
    <div class="hero-box">
      <div class="hero-title">🛡️ SentinelGuard AI — Multi-Agent Cybersecurity Incident Response</div>
      <p class="hero-sub">
        End-to-end <b>Incident Identification</b>, <b>Remediation Architecture</b>, and
        <b>Safety-Audited Implementation</b> powered by LangGraph + Groq <code>{GROQ_MODEL}</code>.
      </p>
    </div>
    """,
    unsafe_allow_html=True,
)

# Initialize default alert text
if "alert_input" not in st.session_state:
    first_key = list(INCIDENT_SCENARIOS.keys())[0]
    st.session_state["alert_input"] = INCIDENT_SCENARIOS[first_key]

alert_text = st.text_area(
    "SIEM / EDR / CloudTrail / WAF Alert Telemetry",
    key="alert_input",
    height=185,
    placeholder="Paste raw SIEM logs, CloudTrail events, EDR process trees, or WAF alerts here...",
)

col_run, col_clear = st.columns([3, 1])
with col_run:
    run_clicked = st.button(
        "🚀 Run Multi-Agent Incident Response",
        type="primary",
        use_container_width=True,
        disabled=not has_groq_key(),
    )
with col_clear:
    if st.button("Clear Output", use_container_width=True):
        st.session_state.pop("ir_result", None)
        st.rerun()

# ---------------------------------------------------------------------------
# Streaming Multi-Agent Execution
# ---------------------------------------------------------------------------
if run_clicked:
    if not alert_text.strip():
        st.warning("Please enter or load an incident alert first.")
    else:
        graph = get_compiled_graph()
        merged_state = initial_state(alert_text.strip())

        with st.status("Running SentinelGuard Multi-Agent Pipeline...", expanded=True) as status_box:
            try:
                for event in graph.stream(initial_state(alert_text.strip()), stream_mode="updates"):
                    for node_name, delta in event.items():
                        # Merge updates locally so we have the complete final state
                        for k, v in delta.items():
                            if k in ("investigations", "trace") and isinstance(v, list):
                                merged_state[k].extend(v)
                            else:
                                merged_state[k] = v

                        for msg in delta.get("trace", []):
                            st.write(f"• **{node_name}**: {msg}")

                st.session_state["ir_result"] = merged_state
                if merged_state.get("audit_passed"):
                    status_box.update(
                        label="Incident Identified, Remediated & Safety-Approved!",
                        state="complete",
                        expanded=False,
                    )
                else:
                    status_box.update(
                        label="Completed with SecOps Auditor notes attached.",
                        state="complete",
                        expanded=False,
                    )
            except Exception as exc:
                status_box.update(label="Pipeline failed", state="error", expanded=True)
                st.error(f"Execution error: {exc}")

# ---------------------------------------------------------------------------
# Results Dashboard
# ---------------------------------------------------------------------------
result = st.session_state.get("ir_result")

if result:
    ident = result.get("identification", {})
    rem = result.get("remediation", {})
    sev = result.get("severity", "HIGH")
    domain = result.get("domain", "cloud_iam")
    passed = result.get("audit_passed", False)
    score = result.get("audit_score", 0)

    # Top KPI Banner
    audit_cls = "audit-pass" if passed else "audit-fail"
    audit_txt = "AUDIT PASSED" if passed else "AUDIT FLAGGED"
    st.markdown(
        f"""
        <div style="margin: 8px 0 14px 0;">
            <span class="badge sev-{sev}">SEVERITY: {sev}</span>
            <span class="badge domain-pill">SPECIALIST: {domain.upper()}</span>
            <span class="badge {audit_cls}">{audit_txt} · {score}/100</span>
        </div>
        """,
        unsafe_allow_html=True,
    )

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Extracted IOCs", len(result.get("iocs", [])))
    m2.metric("Parallel Tracks", len(result.get("investigations", [])))
    m3.metric("MITRE TTPs", len(ident.get("mitre_techniques", [])))
    m4.metric("Audit Revisions", result.get("revisions", 0))

    tab1, tab2, tab3, tab4 = st.tabs(
        [
            "🔍 1. Incident Identification",
            "🛠️ 2. Solution & Implementation",
            "✅ 3. Safety Audit & Export",
            "🧠 4. Multi-Agent Architecture",
        ]
    )

    # --- TAB 1: Identification ---
    with tab1:
        st.subheader(ident.get("incident_title", "Identified Incident"))
        st.caption(f"Triage Router Rationale: {result.get('triage_reason', '')}")

        c_left, c_right = st.columns([1.2, 1])
        with c_left:
            st.markdown("#### 🎯 Technical Root Cause")
            st.info(ident.get("root_cause", ""))

            st.markdown("#### ⛓️ Reconstructed Attack Chain")
            for idx, step in enumerate(ident.get("attack_chain", []), 1):
                st.markdown(f"**{idx}.** {step}")

            st.markdown("#### 💼 Business & Compliance Impact")
            st.warning(ident.get("business_impact", ""))

        with c_right:
            st.markdown("#### 🧬 Extracted IOCs")
            chips = "".join(f'<span class="ioc-chip">{ioc}</span>' for ioc in result.get("iocs", []))
            st.markdown(chips or "_None extracted_", unsafe_allow_html=True)

            st.markdown("#### 🎭 MITRE ATT&CK Techniques")
            for t in ident.get("mitre_techniques", []):
                st.markdown(f"- `{t}`")

            st.markdown("#### 🖥️ Affected Assets & Blast Radius")
            for asset in ident.get("affected_assets", []):
                st.markdown(f"- {asset}")

        with st.expander("🔬 View Parallel Forensic Worker Reports (3 Concurrent Tracks)", expanded=False):
            for inv in result.get("investigations", []):
                st.markdown(inv)
                st.divider()

    # --- TAB 2: Solution & Implementation ---
    with tab2:
        st.subheader("Remediation Strategy & Executable Implementation")
        st.write(rem.get("summary", ""))

        col_c, col_f = st.columns(2)
        with col_c:
            st.markdown("#### 🚨 Phase 1: Immediate Containment (Minutes)")
            for step in rem.get("containment_steps", []):
                st.markdown(f"- {step}")
        with col_f:
            st.markdown("#### 🔧 Phase 2: Permanent Fix & Hardening")
            for step in rem.get("fix_architecture", []):
                st.markdown(f"- {step}")

        st.markdown("#### 💻 Phase 3: Implementation Script / Commands")
        st.code(rem.get("implementation_script", "# No script generated"), language="bash")

        col_v, col_r = st.columns(2)
        with col_v:
            st.markdown("#### ✔️ Post-Fix Verification Checks")
            for chk in rem.get("verification_checks", []):
                st.markdown(f"- {chk}")
        with col_r:
            st.markdown("#### ↩️ Pre-Change Backup & Rollback Plan")
            st.info(rem.get("rollback_plan", ""))

    # --- TAB 3: Audit & Export ---
    with tab3:
        st.subheader("SecOps Safety Auditor (Maker-Checker Gate)")
        st.progress(min(max(score, 0), 100) / 100.0, text=f"Production Safety & Completeness Score: {score}/100")
        if passed:
            st.success(f"**PASS** (Revisions used: {result.get('revisions', 0)}/{MAX_REVISIONS}) — {result.get('audit_feedback', '')}")
        else:
            st.warning(f"**FLAGGED** (Max revisions reached: {result.get('revisions', 0)}) — {result.get('audit_feedback', '')}")

        st.markdown("#### 📜 Complete Multi-Agent Execution Trace")
        for idx, line in enumerate(result.get("trace", []), 1):
            st.markdown(f"`{idx:02d}` {line}")

        st.divider()
        md_report = build_markdown_report(result)
        json_report = json.dumps(result, indent=2)
        dl1, dl2 = st.columns(2)
        with dl1:
            st.download_button(
                "⬇️ Download Incident Report (.md)",
                data=md_report,
                file_name="sentinelguard_incident_report.md",
                mime="text/markdown",
                use_container_width=True,
            )
        with dl2:
            st.download_button(
                "⬇️ Download Raw Telemetry & State (.json)",
                data=json_report,
                file_name="sentinelguard_incident_state.json",
                mime="application/json",
                use_container_width=True,
            )

    # --- TAB 4: Architecture ---
    with tab4:
        st.subheader("Why Multi-Agent Beats a Single LLM for Cybersecurity Incident Response")
        st.markdown(
            """
            1. **Parallel Forensic Speed (Orchestrator-Worker + `Send`)**: Threat Intel lookup, MITRE ATT&CK mapping,
               and CMDB/CVE blast-radius analysis run concurrently in isolated worker contexts instead of one bloated prompt.
            2. **Tool & Prompt Specialization (2nd-Level Domain Engineers)**: Cloud IAM, Endpoint/EDR, AppSec/WAF, and
               Identity/M365 incidents each route to a dedicated engineer with domain-specific playbooks and tools.
            3. **Production Safety via Maker-Checker Reflection (`safety_auditor`)**: A separate SecOps Safety Auditor
               runs deterministic guardrail checks + structured review, forcing revisions whenever rollback plans,
               verification checks, or least-privilege rules are missing.
            4. **Zero-Hallucination Grounding**: Every agent is restricted to evidence from the raw alert and specialized tools.
            """
        )
        st.code(get_compiled_graph().get_graph().draw_mermaid(), language="mermaid")
else:
    st.info(
        "Select a realistic SOC incident scenario in the sidebar (or paste your own SIEM/EDR/CloudTrail log) "
        "and click **Run Multi-Agent Incident Response** to watch the agents collaborate in real time."
    )
