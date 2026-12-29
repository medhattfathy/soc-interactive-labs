# Lab 3 Walkthrough (Expert / Hard) — *Operation Glass Shell*

## Difficulty: **Expert / Hard**
- **Dataset Size:** **`7,222` raw events** across **10 tables** (`WafLogs`, `WebServerLogs`, `FirewallLogs`, `DnsLogs`, **`ProxyLogs`**, **`DatabaseAuditLogs`**, **`CloudStorageLogs`**, `DeviceProcessEvents`, `DeviceFileEvents`, `AuthLogs`).
- **Challenges:** **`22`** (`web-1` through `web-22`)

### Intentional Decoys (Red Herrings)
1. **`198.51.100.144` (`Nikto/2.5.0`)**: Noisy `403`/`404` background web scanner (`68+` 404 hits).
2. **`198.51.100.201` (`nuclei/3.3.2`)**: 60 blocked CVE probes (`CVE-2023-34362`, `CVE-2024-4577`, `CVE-2024-21626`, `CVE-2023-4966`) — **all `block` in WAF**.
3. **`10.30.1.99` (`UptimeRobot-Internal`)**: 96 routine `/health` checks.
4. **`WS-DEVOPS-01` (`devops.ci`)**: Legitimate `nightly.7z` backup + **220 MB** upload to `198.51.100.250` (`PolicyName: Approved-DR-Backup`) — tricks naive `order by SentBytes desc` sorting without `sum(SentBytes)`.

---

## Full Attack Chain
1. **Monitor-mode CVE bypass (`CVE-2025-24813`):** Attacker `203.0.113.210` bypassed `WAF-EDGE-01` because the rule was set to `allow_monitor`.
2. **IP rotation (linked by User-Agent):** `203.0.113.219` (same **`Firefox/130.0`** Linux User-Agent) uploaded **`cache_handler.aspx`** spoofing `ContentType: image/jpeg` (`HTTP 201`).
3. **Base64 UTF-16LE staging command:** Decoding `-enc` reveals `STAGE_HOST=telemetry-sync.example.invalid;FILE=metrics_agent.exe;TARGET=C:\ProgramData\SysCache`.
4. **Proxy staging (`ProxyLogs`):** 3 **`TCP_TUNNELED`** requests from `SRV-ECOM-WEB01` hit **`telemetry-sync.example.invalid`** using User-Agent **`SyncAgentFetcher/2.1`**.
5. **Defender exclusion + Service persistence:** Added exclusion for `C:\ProgramData\SysCache` and created service **`WinMetricsSync`**.
6. **3-Hop Pivot + SQL brute force (`DatabaseAuditLogs`):** `SRV-ECOM-WEB01` → **`SRV-JUMP-02` (RDP / NTLM)** → `SRV-ECOM-DB01` using **`svc_ecom_ops`** after **7 failed SQL logins**, dumping **`482,910` rows** from **`customer_orders_pii`**.
7. **S3 bucket enumeration & exfiltration (`CloudStorageLogs`):** 6 anonymous `ListBucket` **`403 AccessDenied`** probes hit `ecom-finance-exports` from `203.0.113.219`, followed by **`PutObject`** uploading **`sync/q4_orders_bundle_enc.7z`** (`455,200,000` bytes) to `ext-drop-staging`.
8. **Database pull & archive staging:** **`680,200,000` bytes** pulled from `10.30.10.50:1433` via jump host; `metrics_agent.exe` archived **`cust_orders_q4.7z`** (`SHA256` prefix `f31657f70168`).
9. **Chunked firewall egress:** **12 flows = `455,200,000` bytes** to **`203.0.113.215:8443`** (exceeds the 220 MB DevOps backup decoy!).
10. **DNS TXT tunneling:** **18 long `TXT` queries** sent to **`exf-dns.example.invalid`**.
11. **Defense evasion:** `wevtutil.exe cl Application` cleared the Application event log.

---

## Key KQL Queries for the New Schemas
```kusto
// 1) Proxy TCP_TUNNELED staging
ProxyLogs
| where Action == "TCP_TUNNELED"
| project Timestamp, SourceHost, DestinationHost, UrlPath, UserAgent, ReceivedBytes

// 2) SQL brute force & PII bulk read
DatabaseAuditLogs
| where Status == "Failed" or RowsReturned > 1000
| project Timestamp, AccountName, ClientHost, ObjectName, RowsReturned, Status

// 3) S3 enumeration (403) & unauthorized uploads
CloudStorageLogs
| where HttpStatus == 403 or (Operation == "PutObject" and AccountName != "devops.ci")
| project Timestamp, BucketName, Operation, ObjectKey, AccountName, SourceIP, BytesTransferred
```
