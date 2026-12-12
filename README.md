# 🛡️ SentinelGuard AI — Multi-Agent Cybersecurity Incident Response

An interactive **Streamlit + LangGraph + Groq (`openai/gpt-oss-120b`)** multi-agent system for **Cybersecurity Incident Identification, Solution Design, and Safe Implementation**.

## Multi-Agent Architecture
1. **Triage Router (`triage_router`)**: Classifies incident domain (`cloud_iam`, `endpoint_malware`, `web_app_exploit`, `identity_phishing`), severity, IOCs, and plans 3 parallel investigation tracks.
2. **Parallel Forensic Workers (`Send` Fan-Out)**: Three isolated workers investigate Threat Intel, MITRE ATT&CK TTPs, and Asset/CVE blast radius concurrently.
3. **Incident Identifier (`incident_identifier`)**: Synthesizes all forensic evidence into root cause, attack chain, MITRE mapping, and affected assets.
4. **2nd-Level Domain Specialist Engineers**: Routes to `cloud_iam_engineer`, `endpoint_edr_engineer`, `appsec_waf_engineer`, or `identity_soc_engineer` with specialized playbooks and guardrail tools.
5. **SecOps Safety Auditor (Maker-Checker Loop)**: Validates least privilege, containment completeness, verification commands, and rollback plans—looping back for revisions if safety checks fail.

## Run Locally
```bash
pip install -r requirements.txt
# Copy .streamlit/secrets.toml.example to .streamlit/secrets.toml and add GROQ_API_KEY
streamlit run app.py
```

## Deploy to Streamlit Community Cloud
1. Push this repository to GitHub (`.streamlit/secrets.toml` is git-ignored).
2. Go to [share.streamlit.io](https://share.streamlit.io) -> **New app**.
3. Select this repository, branch `main`, and main file path `app.py`.
4. Open **Advanced settings -> Secrets** and paste your `GROQ_API_KEY = "gsk_..."`.
5. Click **Deploy**.
