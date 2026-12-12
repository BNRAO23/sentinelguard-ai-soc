"""
cyber_tools.py - Specialized Cybersecurity Tools for the Multi-Agent SOC Team.

Each specialist agent receives only the tools relevant to its role (context &
privilege isolation):
  - Forensic Workers: check_threat_intel, lookup_mitre_attack, query_cve_and_assets
  - Implementation Engineers: fetch_remediation_playbook, validate_safety_guardrails
"""

import re
from langchain_core.tools import tool

# ---------------------------------------------------------------------------
# Simulated Threat Intelligence Feed
# ---------------------------------------------------------------------------
THREAT_INTEL_DB = {
    "185.220.101.47": {
        "verdict": "MALICIOUS",
        "confidence": "96%",
        "category": "Tor Exit Node / Cloud Credential Exfiltration C2",
        "campaigns": "Scattered Spider / Cloud-IAM-Harvester",
        "first_seen": "2026-08-14",
        "recommended_action": "Block outbound/inbound at perimeter & WAF; revoke any IAM sessions originating from this IP.",
    },
    "45.155.205.91": {
        "verdict": "MALICIOUS",
        "confidence": "94%",
        "category": "Cobalt Strike / Ransomware Staging C2",
        "campaigns": "Akira / BlackBasta Affiliate Infra",
        "first_seen": "2026-09-02",
        "recommended_action": "Isolate communicating host via EDR immediately; block IP on firewall and inspect SMB/WinRM lateral movement.",
    },
    "91.214.124.88": {
        "verdict": "MALICIOUS",
        "confidence": "91%",
        "category": "Automated SQLi & Webshell Dropper Scanner",
        "campaigns": "Mass-Exploit Botnet",
        "first_seen": "2026-10-19",
        "recommended_action": "Block IP at WAF/Cloudflare, rotate DB credentials, audit webroot for newly dropped PHP/JSP/Python shells.",
    },
    "login-microsoftonline-verify.com": {
        "verdict": "MALICIOUS",
        "confidence": "99%",
        "category": "AiTM Phishing Kit / OAuth Consent Hijack",
        "campaigns": "Evilginx3 BEC Kit",
        "first_seen": "2026-11-05",
        "recommended_action": "Sinkhole domain in DNS, purge phishing emails, revoke OAuth app grants and refresh tokens.",
    },
    "a3f8c2d9e1047b56f91a2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f": {
        "verdict": "MALICIOUS",
        "confidence": "98%",
        "category": "LockBit-variant Encryptor Payload (lock_svc.exe)",
        "campaigns": "Enterprise Ransomware",
        "first_seen": "2026-11-28",
        "recommended_action": "Quarantine hash organization-wide in EDR, verify immutable backups, kill persistence scheduled tasks.",
    },
}

# ---------------------------------------------------------------------------
# MITRE ATT&CK Knowledge Base
# ---------------------------------------------------------------------------
MITRE_ATTACK_DB = {
    "iam": "T1078.004 (Valid Accounts: Cloud Accounts), T1098.001 (Additional Cloud Credentials), T1530 (Data from Cloud Storage). "
           "Detection: Unusual CreateAccessKey / AssumeRole / GetObject burst from new ASN or Tor IP. "
           "Mitigation: Deactivate compromised access keys, enforce MFA & IP condition keys, apply least-privilege S3 bucket policies.",
    "s3": "T1530 (Data from Cloud Storage), T1567.002 (Exfiltration to Cloud Storage). "
          "Mitigation: Block public access, enforce aws:SourceIp / VPC endpoint conditions, enable S3 Object Lock and Macie/GuardDuty.",
    "ransomware": "T1486 (Data Encrypted for Impact), T1490 (Inhibit System Recovery - vssadmin delete shadows), T1053.005 (Scheduled Task). "
                  "Mitigation: Network-isolate host via EDR, preserve volatile memory, kill malicious processes, restore from offline immutable snapshots.",
    "lateral": "T1021.002 (SMB/Windows Admin Shares), T1021.006 (Windows Remote Management), T1003.001 (LSASS Memory Dump). "
               "Mitigation: Disable NTLM/restrict SMB 445 between workstations, enable Credential Guard, rotate KRBTGT/local admin passwords.",
    "vpn": "T1133 (External Remote Services), T1078 (Valid Accounts). "
           "Mitigation: Terminate active VPN sessions, enforce phishing-resistant MFA (FIDO2/WebAuthn), patch VPN edge gateway.",
    "sqli": "T1190 (Exploit Public-Facing Application), T1505.003 (Server Software Component: Web Shell), T1059 (Command & Scripting Interpreter). "
            "Mitigation: Deploy WAF virtual patch (CRS 942xxx), parameterize SQL queries, remove webshell files, rotate DB & API secrets.",
    "webshell": "T1505.003 (Web Shell), T1059.004 (Unix Shell). "
                "Mitigation: Inspect webroot mtime/hashes, mount webroot read-only, isolate container/pod, capture forensics before rebuild.",
    "phishing": "T1566.002 (Spearphishing Link), T1528 (Steal Application Access Token / OAuth), T1114.003 (Email Forwarding Rule). "
                "Mitigation: Revoke all refresh tokens & OAuth enterprise app consent, remove suspicious inbox rules, reset password + re-enroll MFA.",
    "oauth": "T1528 (Steal Application Access Token), T1550.001 (Use Alternate Authentication Material: Application Access Token). "
             "Mitigation: Revoke OAuth grants in Entra ID / Google Workspace, restrict user consent to admin-verified apps only.",
}

# ---------------------------------------------------------------------------
# Simulated CMDB & Vulnerability Inventory
# ---------------------------------------------------------------------------
CMDB_ASSETS = {
    "fin-aws-prod": {
        "owner": "Cloud Platform & Finance Eng",
        "criticality": "TIER-1 (PCI/PII)",
        "environment": "AWS Account 4829-1104-9921 (ap-south-1)",
        "services": "S3 bucket `fin-payroll-exports-prod`, IAM role `ci-deploy-bot`, RDS Aurora",
        "known_gaps": "Legacy IAM user `svc-etl-legacy` lacks MFA and IP restriction; S3 bucket lacks VPC-only condition.",
    },
    "ws-fin-019": {
        "owner": "Finance Operations (Priya Nair)",
        "criticality": "TIER-2 Corporate Endpoint",
        "os": "Windows 11 Enterprise 23H2 (EDR Agent v7.14)",
        "services": "ERP Client, VPN Client (CVE-2024-21887 unpatched on vpn-gw-edge)",
        "known_gaps": "Local admin group contains Domain Users; SMBv3 lateral access open to `srv-file-02`.",
    },
    "srv-file-02": {
        "owner": "Infrastructure Ops",
        "criticality": "TIER-1 File & Backup Relay",
        "os": "Windows Server 2022",
        "services": "SMB Share `\\Finance`, Veeam Agent (Immutable S3 Repo enabled)",
        "known_gaps": "Shadow copies enabled locally; must verify Veeam immutable S3 backup integrity before restore.",
    },
    "prod-api-gw-01": {
        "owner": "Payments & Core API Team",
        "criticality": "TIER-1 Customer-Facing",
        "os": "Ubuntu 22.04 LTS / Nginx 1.24 + Python FastAPI + PostgreSQL 15",
        "services": "`/api/v2/invoices/search`, `/uploads/` static directory",
        "known_gaps": "CVE-2024-38077 / raw f-string SQL query in `invoice_search.py:42`; WAF currently in Detection-Only mode.",
    },
    "entra-tenant-corp": {
        "owner": "Identity & Workplace IT",
        "criticality": "TIER-1 Identity Plane",
        "services": "Microsoft Entra ID + Exchange Online (M365)",
        "known_gaps": "Users allowed to consent to unverified third-party OAuth apps; legacy IMAP/POP not blocked.",
    },
}

# ---------------------------------------------------------------------------
# Remediation Playbook Templates
# ---------------------------------------------------------------------------
REMEDIATION_PLAYBOOKS = {
    "cloud_iam": (
        "1. CONTAINMENT: Immediately deactivate/delete compromised IAM access keys (`aws iam update-access-key --status Inactive`), "
        "attach explicit DenyAll inline policy or revoke active STS sessions (`aws iam put-user-policy` with DateLessThan revoke). "
        "Block source IP in AWS WAF / Network ACL.\n"
        "2. ERADICATION & FIX: Delete unauthorized IAM users/roles/keys created during blast window; enforce MFA + `aws:SourceIp` / `aws:SourceVpce` "
        "condition on S3 bucket policy; enable AWS GuardDuty & S3 Block Public Access; migrate `svc-etl-legacy` to short-lived OIDC/IAM Roles.\n"
        "3. VERIFICATION: Run `aws iam get-access-key-last-used`, CloudTrail lookup for `GetObject` from attacker IP returning AccessDenied, and `aws s3api get-bucket-policy-status`.\n"
        "4. ROLLBACK: Export prior IAM/S3 JSON policies before applying changes (`aws s3api get-bucket-policy > backup-s3-policy.json`) so legitimate CI/CD pipelines can be restored safely."
    ),
    "endpoint_malware": (
        "1. CONTAINMENT: Network-contain affected host(s) via EDR API/console (preserving forensics); terminate active VPN session; "
        "block C2 IP/domain at perimeter firewall and DNS sinkhole; disable compromised AD user account (`Disable-ADAccount`).\n"
        "2. ERADICATION & FIX: Capture volatile memory/triage logs, kill malicious scheduled task/service, quarantine payload hash across all endpoints, "
        "patch VPN gateway vulnerability, enforce Credential Guard and host firewall blocking SMB 445 workstation-to-workstation, restore clean files from immutable backups.\n"
        "3. VERIFICATION: Confirm host isolated/clean in EDR, verify zero outbound connections to C2 IP (`netstat` / firewall logs), validate clean AV/EDR full scan and integrity of restored backups.\n"
        "4. ROLLBACK: Keep pre-remediation VM snapshot / AD attribute export and document EDR un-isolation command after clean verification."
    ),
    "web_app_exploit": (
        "1. CONTAINMENT: Switch WAF from Detection to Blocking mode and add emergency virtual patch rule for SQLi + block attacker IP; "
        "cordon/isolate compromised app server from east-west DB/internal subnets while preserving container/disk snapshot.\n"
        "2. ERADICATION & FIX: Remove webshell(s) from webroot and rebuild container/AMI from clean CI artifact; fix vulnerable SQL query using parameterized queries "
        "(e.g., SQLAlchemy bind params / psycopg `%s`); rotate PostgreSQL credentials, JWT signing keys, and API tokens; mount uploads directory `noexec`.\n"
        "3. VERIFICATION: Re-run SQLi regression test payload against staging/WAF (expect HTTP 403 / safe empty result), verify file integrity monitoring (FIM) clean, check DB audit logs.\n"
        "4. ROLLBACK: Backup Nginx/WAF config (`cp /etc/nginx/nginx.conf /etc/nginx/nginx.conf.bak`) and test with `nginx -t`; use blue-green/canary rollout for patched app build."
    ),
    "identity_phishing": (
        "1. CONTAINMENT: Revoke all active refresh tokens and sessions (`Revoke-MgUserSignInSession`), reset user password, "
        "revoke suspicious OAuth enterprise app consent (`Remove-MgServicePrincipal` / OAuth2PermissionGrant), disable malicious inbox forwarding rules.\n"
        "2. ERADICATION & FIX: Purge phishing emails across all mailboxes using threat explorer/search-and-purge; sinkhole phishing domain; "
        "re-enroll user in phishing-resistant MFA (FIDO2); restrict Entra ID user consent so only admin-approved apps can request Mail.Read/Files.Read.\n"
        "3. VERIFICATION: Query Entra sign-in & audit logs confirming 0 active tokens for attacker IP/app, confirm `Get-InboxRule` shows no external forwarding, validate MFA method enforced.\n"
        "4. ROLLBACK: Export current OAuth grants and inbox rules (`ConvertTo-Json`) before removal so legitimate business integrations can be selectively re-authorized."
    ),
}


@tool
def check_threat_intel(indicator: str) -> str:
    """Look up an IP address, domain, or SHA256 file hash in the Threat Intelligence feed."""
    cleaned = indicator.strip().lower()
    for key, info in THREAT_INTEL_DB.items():
        if key.lower() in cleaned or cleaned in key.lower():
            return (
                f"IOC Match [{key}]: Verdict={info['verdict']} ({info['confidence']}), "
                f"Category={info['category']}, Campaign={info['campaigns']}, "
                f"Action={info['recommended_action']}"
            )
    return (
        f"No exact static threat-feed hit for '{indicator}'. Treat external unknown IPs/domains "
        f"exhibiting anomalous auth, scanning, or data egress as suspicious pending firewall/SIEM correlation."
    )


@tool
def lookup_mitre_attack(behavior_keyword: str) -> str:
    """Map an attack behavior (e.g., iam, s3, ransomware, lateral, vpn, sqli, webshell, phishing, oauth) to MITRE ATT&CK TTPs."""
    q = behavior_keyword.strip().lower()
    matches = [f"[{k.upper()}] {v}" for k, v in MITRE_ATTACK_DB.items() if k in q]
    if not matches:
        return (
            "No exact keyword match. Available ATT&CK domains: "
            + ", ".join(MITRE_ATTACK_DB.keys())
        )
    return "\n".join(matches)


@tool
def query_cve_and_assets(asset_or_keyword: str) -> str:
    """Look up impacted host, cloud account, owner, criticality, and known security gaps in the CMDB."""
    q = asset_or_keyword.strip().lower()
    hits = []
    for asset_id, meta in CMDB_ASSETS.items():
        blob = (asset_id + " " + " ".join(meta.values())).lower()
        if any(tok in blob for tok in q.split() if len(tok) > 2):
            details = ", ".join(f"{k}={v}" for k, v in meta.items())
            hits.append(f"Asset [{asset_id}]: {details}")
    if not hits:
        return (
            f"Asset '{asset_or_keyword}' not in static CMDB snapshot. "
            f"Known tracked assets: {', '.join(CMDB_ASSETS.keys())}."
        )
    return "\n".join(hits)


@tool
def fetch_remediation_playbook(incident_domain: str) -> str:
    """Fetch verified Containment, Eradication, Verification, and Rollback playbook for:
    cloud_iam, endpoint_malware, web_app_exploit, or identity_phishing."""
    q = incident_domain.strip().lower()
    for key, text in REMEDIATION_PLAYBOOKS.items():
        if key in q or q in key:
            return text
    return (
        "Unknown domain. Choose one of: " + ", ".join(REMEDIATION_PLAYBOOKS.keys())
    )


@tool
def validate_safety_guardrails(proposed_commands: str) -> str:
    """Run automated SecOps safety checks on proposed CLI commands, policies, or scripts."""
    warnings = []
    text = proposed_commands

    if re.search(r"rm\s+-rf\s+/\b", text):
        warnings.append("CRITICAL: Destructive `rm -rf /` pattern detected.")
    if re.search(r'"Resource"\s*:\s*"\*"\s*,\s*"Effect"\s*:\s*"Allow"', text) or (
        '"Action": "*"' in text and '"Effect": "Allow"' in text
    ):
        warnings.append("HIGH: Overly permissive IAM wildcard Allow (`Action: *`) detected; violate least privilege.")
    if "0.0.0.0/0" in text and ("allow" in text.lower() or "ingress" in text.lower()):
        warnings.append("HIGH: Wide-open `0.0.0.0/0` ingress rule detected.")
    if "rollback" not in text.lower() and "backup" not in text.lower() and ".bak" not in text.lower():
        warnings.append("MEDIUM: No explicit backup or rollback step detected alongside remediation commands.")
    if "verify" not in text.lower() and "check" not in text.lower() and "test" not in text.lower():
        warnings.append("MEDIUM: No post-fix verification command detected.")

    if not warnings:
        return "SAFETY GUARDRAILS PASSED: No destructive patterns, wildcards, or missing rollback/verification gaps flagged."
    return "SAFETY GUARDRAIL ALERTS:\n- " + "\n- ".join(warnings)
