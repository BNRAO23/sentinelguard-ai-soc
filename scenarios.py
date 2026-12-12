"""
scenarios.py - Realistic multi-source SOC incident scenarios for 1-click testing.
"""

INCIDENT_SCENARIOS = {
    "1. Cloud IAM Compromise & S3 Data Exfiltration": """[ALERT: AWS GuardDuty + CloudTrail SIEM]
Timestamp: 2026-12-12T04:18:22Z | Environment: fin-aws-prod (ap-south-1)
1. GuardDuty Finding: UnauthorizedAccess:IAMUser/TorIPCaller
   - Principal: IAM User `svc-etl-legacy` (AccessKey AKIAIOSFODNN7EXAMPLE)
   - Source IP: 185.220.101.47 (ASN AS205100, anomalous geolocation)
2. CloudTrail Sequence (within 6 minutes):
   - 04:12:09Z `iam:CreateAccessKey` for user `svc-etl-legacy` (new key AKIA4492BACKUPKEY99)
   - 04:13:41Z `iam:AttachUserPolicy` -> `arn:aws:iam::aws:policy/ReadOnlyAccess`
   - 04:14:15Z `s3:ListBuckets` -> targeted `s3://fin-payroll-exports-prod`
   - 04:15:02Z - 04:18:10Z: 1,420 `s3:GetObject` calls downloading Q4 payroll & tax CSVs (2.8 GB egress)
3. Business Context: Payroll data contains PII/PAN/bank account numbers under RBI/DPDP rules. Must contain immediately without breaking legitimate overnight ETL jobs permanently.""",

    "2. Ransomware Staging & Lateral Movement via VPN": """[ALERT: CrowdStrike/EDR + Firewall + AD SIEM]
Timestamp: 2026-12-12T02:41:09Z | Host: ws-fin-019 (10.20.14.88) -> srv-file-02 (10.20.2.15)
1. VPN Gateway (`vpn-gw-edge`): Login by user `priya.nair` from unknown IP 45.155.205.91 at 02:19Z (MFA prompt bypassed/stale session).
2. EDR Process Tree on `ws-fin-019`:
   - `powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQ...` spawned `rundll32.exe` dumping `lsass.exe` memory.
   - Dropped binary `C:\\Users\\Public\\lock_svc.exe` (SHA256: a3f8c2d9e1047b56f91a2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f).
   - Scheduled task `WindowsUpdateSync` created for persistence.
3. Lateral Movement & Impact:
   - SMB port 445 connection from `ws-fin-019` to `srv-file-02` (`\\Finance` share).
   - `vssadmin.exe delete shadows /all /quiet` attempted on `ws-fin-019`; 43 files renamed `.locked` on `srv-file-02` share.""",

    "3. Production API SQL Injection & Webshell Drop": """[ALERT: Nginx WAF (Detection Mode) + App Telemetry]
Timestamp: 2026-12-12T06:05:11Z | Target: prod-api-gw-01 (api.company.internal)
1. WAF / Nginx Access Logs from Source IP 91.214.124.88:
   - `GET /api/v2/invoices/search?vendor=acme' UNION SELECT username,password_hash,api_secret FROM users--` -> HTTP 200 (24 KB payload returned!)
   - Followed by `POST /api/v2/uploads` uploading `healthz_helper.py` into `/var/www/app/uploads/`
   - Subsequent request `GET /uploads/healthz_helper.py?cmd=cat+/etc/passwd` returned HTTP 200.
2. Code Snippet flagged in `invoice_search.py` line 42:
   `cur.execute(f"SELECT id, amount FROM invoices WHERE vendor = '{vendor}'")`
3. Business Context: Payments API is Tier-1 customer-facing; cannot take the entire cluster offline without safe canary/WAF virtual patch and DB credential rotation.""",

    "4. Executive Spearphishing -> OAuth Token Hijack -> BEC": """[ALERT: Entra ID Identity Protection + Exchange Audit]
Timestamp: 2026-12-12T08:11:45Z | Tenant: entra-tenant-corp | User: cfo@company.com
1. User clicked link to `https://login-microsoftonline-verify.com/auth` from fake DocuSign email.
2. Entra ID Audit Log:
   - AiTM session replay logged in from unexpected IP 185.220.101.47.
   - User consented to unverified OAuth app `DocuSignPDFViewerPro` requesting `Mail.ReadWrite`, `Mail.Send`, `Files.Read.All`.
3. Exchange Online Audit:
   - Hidden inbox rule created: `if subject contains 'wire' or 'invoice' -> move to RSS Subscriptions & forward to external-audit@proton.me`.
   - 14 outbound emails sent from CFO mailbox asking AP team to update vendor bank details.""",
}
