"""Expand soc-interactive-labs with 7 new schemas, ~5,000+ realistic events, and 16 new challenges (50 total!).
100% synthetic RFC 5737 IPs & .example.invalid domains. Zero real tenant data. Idempotent!
Author: Medhat Fathy (medhattfathy)
"""
import json, os, random
from datetime import datetime, timedelta, timezone

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DATA = os.path.join(ROOT, "data")
rng = random.Random(20261229)

def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

def rand_ts(start_iso, hours=8):
    base = datetime.fromisoformat(start_iso.replace("Z", "+00:00"))
    return iso(base + timedelta(seconds=rng.randint(0, hours * 3600)))

def fake_sha256(seed_str):
    import hashlib
    return hashlib.sha256(seed_str.encode()).hexdigest()

def strip_v2(rows, id_key="ReportId"):
    return [r for r in rows if not str(r.get(id_key, "")).startswith("v2-")]

# ==============================================================================
# 1. MDE LAB EXPANSION (+EmailEvents, +DeviceLogonEvents, +noise, +4 challenges)
# ==============================================================================
mde_path = os.path.join(DATA, "mde_logs.json")
mde = strip_v2(json.load(open(mde_path, encoding="utf-8")), "ReportId")

mde_hosts = [
    ("WS-FIN-014", "10.10.20.44", "sara.hassan"),
    ("WS-IT-007", "10.10.10.22", "kareem.nabil"),
    ("WS-HR-003", "10.10.20.11", "nadia.kamal"),
    ("WS-SALES-021", "10.10.20.61", "omar.adel"),
    ("WS-ENG-009", "10.10.30.19", "tariq.salem"),
    ("WS-FIN-019", "10.10.20.49", "mona.fathi"),
    ("SRV-FILE-01", "10.10.100.12", "svc_files"),
    ("SRV-SQL-01", "10.10.100.25", "svc_sql"),
]

# NEW Schema: EmailEvents (180 benign + 3 ClickFix phishing lure emails)
benign_senders = [
    ("newsletter@updates.example.invalid", "Weekly Engineering Digest", "Delivered"),
    ("hr-team@corp.example.invalid", "Q4 Leave Policy Reminder", "Delivered"),
    ("alerts@monitoring.example.invalid", "Scheduled Health Report", "Delivered"),
    ("billing@saas-vendor.example.invalid", "Monthly Subscription Invoice", "Delivered"),
    ("promo@marketing-ads.example.invalid", "50% Off Webinar Pass", "Blocked"),
]
recipients = [
    "sara.hassan@corp.example.invalid", "kareem.nabil@corp.example.invalid",
    "nadia.kamal@corp.example.invalid", "omar.adel@corp.example.invalid",
    "tariq.salem@corp.example.invalid", "mona.fathi@corp.example.invalid",
    "youssef.ali@corp.example.invalid", "layla.mansour@corp.example.invalid",
]
for i in range(180):
    snd, subj, act = rng.choice(benign_senders)
    rcpt = rng.choice(recipients)
    mde.append({
        "Timestamp": rand_ts("2026-12-27T08:00:00Z", 8),
        "Table": "EmailEvents",
        "ReportId": f"v2-em-{i:04d}",
        "NetworkMessageId": f"msg-benign-{i:04d}@corp.example.invalid",
        "SenderFromAddress": snd,
        "SenderIPv4": f"198.51.100.{rng.randint(10, 90)}",
        "RecipientEmailAddress": rcpt,
        "Subject": subj,
        "DeliveryAction": act,
        "DeliveryLocation": "Quarantine" if act == "Blocked" else "Inbox",
        "ThreatTypes": "Spam" if act == "Blocked" else "",
        "AttachmentCount": rng.choice([0, 0, 0, 1]),
        "UrlCount": rng.randint(0, 3),
        "AuthenticationDetails": "SPF=pass; DKIM=pass; DMARC=pass" if act == "Delivered" else "SPF=softfail; DKIM=none; DMARC=fail",
    })

# Attack chain: 3 users received the ClickFix lure email BEFORE sara.hassan ran PowerShell at 09:42Z
for idx, (ts, rcpt) in enumerate([
    ("2026-12-27T09:38:12.000Z", "sara.hassan@corp.example.invalid"),
    ("2026-12-27T09:38:14.000Z", "omar.adel@corp.example.invalid"),
    ("2026-12-27T09:38:15.000Z", "nadia.kamal@corp.example.invalid"),
]):
    mde.append({
        "Timestamp": ts,
        "Table": "EmailEvents",
        "ReportId": f"v2-em-atk-{idx}",
        "NetworkMessageId": "msg-clickfix-20261227@notice-mail.example.invalid",
        "SenderFromAddress": "docs-verify@notice-mail.example.invalid",
        "SenderIPv4": "203.0.113.77",
        "RecipientEmailAddress": rcpt,
        "Subject": "Action Required: Verify Q4 Finance Document Access",
        "DeliveryAction": "Delivered",
        "DeliveryLocation": "Inbox",
        "ThreatTypes": "",
        "AttachmentCount": 0,
        "UrlCount": 1,
        "AuthenticationDetails": "SPF=fail; DKIM=none; DMARC=fail",
    })

# NEW Schema: DeviceLogonEvents (170 benign + 2 anomalous Network logons from WS-FIN-014 -> SRV-FILE-01)
for i in range(170):
    host, ip, usr = rng.choice(mde_hosts)
    lt = rng.choice(["Interactive", "Interactive", "Network", "Unlock", "Service"])
    res = "LogonSuccess" if rng.random() > 0.08 else "LogonFailed"
    mde.append({
        "Timestamp": rand_ts("2026-12-27T08:00:00Z", 8),
        "Table": "DeviceLogonEvents",
        "ReportId": f"v2-dl-{i:04d}",
        "DeviceName": host,
        "AccountName": usr,
        "AccountDomain": "CORP",
        "ActionType": res,
        "LogonType": lt,
        "Protocol": "Kerberos" if lt != "Interactive" else "Negotiate",
        "RemoteIP": f"10.10.20.{rng.randint(10, 80)}" if lt == "Network" else ip,
        "RemoteDeviceName": rng.choice(["WS-IT-007", "WS-FIN-019", host]),
        "IsLocalAdmin": usr == "kareem.nabil",
        "FailureReason": "WrongPassword" if res == "LogonFailed" else "",
    })

mde.append({
    "Timestamp": "2026-12-27T09:46:11.000Z",
    "Table": "DeviceLogonEvents",
    "ReportId": "v2-dl-atk-0",
    "DeviceName": "SRV-FILE-01",
    "AccountName": "sara.hassan",
    "AccountDomain": "CORP",
    "ActionType": "LogonSuccess",
    "LogonType": "Network",
    "Protocol": "NTLM",
    "RemoteIP": "10.10.20.44",
    "RemoteDeviceName": "WS-FIN-014",
    "IsLocalAdmin": False,
    "FailureReason": "",
})
mde.append({
    "Timestamp": "2026-12-27T09:46:18.000Z",
    "Table": "DeviceLogonEvents",
    "ReportId": "v2-dl-atk-1",
    "DeviceName": "SRV-FILE-01",
    "AccountName": "sara.hassan",
    "AccountDomain": "CORP",
    "ActionType": "LogonSuccess",
    "LogonType": "Network",
    "Protocol": "NTLM",
    "RemoteIP": "10.10.20.44",
    "RemoteDeviceName": "WS-FIN-014",
    "IsLocalAdmin": False,
    "FailureReason": "",
})

# Extra benign noise across existing MDE tables (avoiding WS-FIN-014 hidden powershell / Temp / Signin DE/AE!)
benign_procs = [
    ("chrome.exe", "explorer.exe", '"chrome.exe" --type=renderer'),
    ("msedge.exe", "explorer.exe", '"msedge.exe" --no-startup-window'),
    ("Teams.exe", "explorer.exe", '"Teams.exe" --process-start-args="--system-initiated"'),
    ("EXCEL.EXE", "explorer.exe", '"EXCEL.EXE" /dde'),
    ("conhost.exe", "svchost.exe", "conhost.exe 0xffffffff -ForceV1"),
    ("svchost.exe", "services.exe", "svchost.exe -k netsvcs -p"),
    ("SearchIndexer.exe", "services.exe", "SearchIndexer.exe /Embedding"),
]
for i in range(420):
    host, ip, usr = rng.choice(mde_hosts)
    fn, par, cmd = rng.choice(benign_procs)
    mde.append({
        "Timestamp": rand_ts("2026-12-27T08:00:00Z", 8),
        "Table": "DeviceProcessEvents",
        "ReportId": f"v2-mproc-{i:04d}",
        "DeviceId": f"dev-{host.lower()}",
        "DeviceName": host,
        "DeviceCategory": "Server" if host.startswith("SRV") else "Workstation",
        "OSPlatform": "WindowsServer2022" if host.startswith("SRV") else "Windows11",
        "AccountDomain": "CORP",
        "AccountName": usr,
        "AccountUpn": f"{usr}@corp.example.invalid",
        "ActionType": "ProcessCreated",
        "FileName": fn,
        "FolderPath": f"C:\\Windows\\System32\\{fn}" if fn in ("conhost.exe", "svchost.exe", "SearchIndexer.exe") else f"C:\\Program Files\\App\\{fn}",
        "ProcessCommandLine": cmd,
        "InitiatingProcessFileName": par,
        "InitiatingProcessCommandLine": par,
        "InitiatingProcessAccountName": usr,
        "ProcessId": rng.randint(1000, 19000),
        "InitiatingProcessId": rng.randint(500, 999),
        "IsElevated": False,
        "ProcessIntegrityLevel": "Medium",
        "SignatureStatus": "Valid",
        "SHA256": fake_sha256(f"mde-benign-{fn}-{i}"),
    })

for i in range(360):
    host, ip, usr = rng.choice(mde_hosts)
    proc = rng.choice(["chrome.exe", "msedge.exe", "Teams.exe", "OneDrive.exe", "svchost.exe"])
    dom = rng.choice(["cdn.office.example.invalid", "telemetry.windows.example.invalid", "updates.vendor.example.invalid", "api.corp.example.invalid"])
    mde.append({
        "Timestamp": rand_ts("2026-12-27T08:00:00Z", 8),
        "Table": "DeviceNetworkEvents",
        "ReportId": f"v2-mnet-{i:04d}",
        "DeviceId": f"dev-{host.lower()}",
        "DeviceName": host,
        "DeviceCategory": "Server" if host.startswith("SRV") else "Workstation",
        "OSPlatform": "Windows11",
        "AccountName": usr,
        "ActionType": "ConnectionSuccess",
        "InitiatingProcessFileName": proc,
        "InitiatingProcessId": rng.randint(1000, 15000),
        "LocalIP": ip,
        "LocalPort": rng.randint(49152, 65000),
        "RemoteIP": f"198.51.100.{rng.randint(2, 40)}",
        "RemoteIPType": "Public",
        "RemotePort": 443,
        "RemoteUrl": dom,
        "Protocol": "Tcp",
        "SentBytes": rng.randint(800, 95000),
        "ReceivedBytes": rng.randint(1200, 240000),
    })

for i in range(120):
    host, ip, usr = rng.choice(mde_hosts)
    mde.append({
        "Timestamp": rand_ts("2026-12-27T08:00:00Z", 8),
        "Table": "SigninLogs",
        "ReportId": f"v2-msi-{i:04d}",
        "TenantId": "tenant-demo-0001",
        "UserPrincipalName": f"{usr}@corp.example.invalid",
        "IPAddress": f"198.51.100.{rng.randint(10, 25)}",
        "Country": "EG",
        "City": "Cairo",
        "ASN": 8452,
        "AppDisplayName": rng.choice(["Microsoft Teams", "Outlook Web", "SharePoint Online"]),
        "ClientAppUsed": "Browser",
        "ResultType": "0",
        "ConditionalAccessStatus": "success",
        "IsManagedDevice": True,
        "IsCompliantDevice": True,
        "RiskLevelDuringSignIn": "none",
        "DeviceOS": "Windows11",
    })

mde.sort(key=lambda r: r.get("Timestamp", ""))
json.dump(mde, open(mde_path, "w", encoding="utf-8"), separators=(",", ":"))
print(f"MDE_TOTAL: {len(mde)}")

# ==============================================================================
# 2. FALCON LAB EXPANSION (+ServiceInstalled, +DetectionSummaryEvent, +noise, +4 challenges)
# ==============================================================================
fal_path = os.path.join(DATA, "falcon_logs.json")
fal = strip_v2(json.load(open(fal_path, encoding="utf-8")), "id")

fal_hosts = [
    ("SRV-WEB-02", "10.20.10.22"),
    ("SRV-APP-04", "10.20.10.44"),
    ("SRV-DC-01", "10.20.1.10"),
    ("SRV-SQL-02", "10.20.10.60"),
    ("SRV-FILE-03", "10.20.10.33"),
    ("WS-IT-11", "10.20.50.11"),
    ("WS-FIN-08", "10.20.50.28"),
    ("WS-DEV-05", "10.20.50.45"),
]

# NEW Schema: ServiceInstalled (45 benign + 1 malicious IronSync on SRV-APP-04)
benign_svcs = [
    ("Windows Update Health Service", "C:\\Program Files\\Microsoft Update Health Tools\\uhssvc.exe", "Auto"),
    ("CrowdStrike Falcon Sensor Service", "C:\\Program Files\\CrowdStrike\\CSFalconService.exe", "Auto"),
    ("Microsoft Defender Antivirus Service", "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\MsMpEng.exe", "Auto"),
    ("Print Spooler", "C:\\Windows\\System32\\spoolsv.exe", "Auto"),
    ("SQL Server Telemetry", "C:\\Program Files\\Microsoft SQL Server\\MSSQL\\Binn\\sqlceip.exe", "Manual"),
]
for i in range(45):
    h, ip = rng.choice(fal_hosts)
    dn, sp, st = rng.choice(benign_svcs)
    fal.append({
        "_time": rand_ts("2026-12-27T08:00:00Z", 8),
        "event_simpleName": "ServiceInstalled",
        "id": f"v2-svc-{i:04d}",
        "cid": "cid-demo-ironvault",
        "aid": f"aid-{h.lower()}",
        "aip": ip,
        "event_platform": "Win",
        "ComputerName": h,
        "LocalAddressIP4": ip,
        "UserName": "SYSTEM",
        "ServiceDisplayName": dn,
        "ServiceImagePath": sp,
        "ServiceType": "Win32OwnProcess",
        "ServiceStartType": st,
    })

fal.append({
    "_time": "2026-12-27T11:19:44.000Z",
    "event_simpleName": "ServiceInstalled",
    "id": "v2-svc-atk-0",
    "cid": "cid-demo-ironvault",
    "aid": "aid-srv-app-04",
    "aip": "10.20.10.44",
    "event_platform": "Win",
    "ComputerName": "SRV-APP-04",
    "LocalAddressIP4": "10.20.10.44",
    "UserName": "svc_app",
    "ServiceDisplayName": "IronSync",
    "ServiceImagePath": "C:\\Windows\\Temp\\svc_check.exe --daemon",
    "ServiceType": "Win32OwnProcess",
    "ServiceStartType": "Auto",
})

# NEW Schema: DetectionSummaryEvent (8 low/info benign + 2 high/crit real alerts)
for i in range(8):
    h, ip = rng.choice(fal_hosts[4:])
    fal.append({
        "_time": rand_ts("2026-12-27T08:00:00Z", 8),
        "event_simpleName": "DetectionSummaryEvent",
        "id": f"v2-det-{i:04d}",
        "cid": "cid-demo-ironvault",
        "aid": f"aid-{h.lower()}",
        "aip": ip,
        "event_platform": "Win",
        "ComputerName": h,
        "LocalAddressIP4": ip,
        "UserName": "corp_user",
        "DetectName": "PUA / Adware Policy Match",
        "DetectDescription": "Low-severity informational policy check on approved admin utility.",
        "SeverityName": "Low",
        "Tactic": "Execution",
        "Technique": "T1059",
        "ParentBaseFileName": "explorer.exe",
        "FileName": "util_helper.exe",
        "CommandLine": "util_helper.exe --status",
        "PatternDispositionDescription": "Detection, standard detection (not blocked)",
    })

fal.append({
    "_time": "2026-12-27T11:16:09.000Z",
    "event_simpleName": "DetectionSummaryEvent",
    "id": "v2-det-atk-0",
    "cid": "cid-demo-ironvault",
    "aid": "aid-srv-web-02",
    "aip": "10.20.10.22",
    "event_platform": "Win",
    "ComputerName": "SRV-WEB-02",
    "LocalAddressIP4": "10.20.10.22",
    "UserName": "IIS APPPOOL\\DefaultAppPool",
    "DetectName": "Credential Access — LSASS Memory Read",
    "DetectDescription": "Unsigned binary executed from Temp accessed LSASS memory handle.",
    "SeverityName": "Critical",
    "Tactic": "Credential Access",
    "Technique": "T1003.001",
    "ParentBaseFileName": "cmd.exe",
    "FileName": "svc_check.exe",
    "CommandLine": "C:\\Windows\\Temp\\svc_check.exe --daemon",
    "PatternDispositionDescription": "Detect-Only (process NOT killed by policy)",
})
fal.append({
    "_time": "2026-12-27T11:22:12.000Z",
    "event_simpleName": "DetectionSummaryEvent",
    "id": "v2-det-atk-1",
    "cid": "cid-demo-ironvault",
    "aid": "aid-srv-app-04",
    "aip": "10.20.10.44",
    "event_platform": "Win",
    "ComputerName": "SRV-APP-04",
    "LocalAddressIP4": "10.20.10.44",
    "UserName": "svc_app",
    "DetectName": "Defense Evasion — Event Log Cleared",
    "DetectDescription": "Security event log cleared via wevtutil.exe.",
    "SeverityName": "High",
    "Tactic": "Defense Evasion",
    "Technique": "T1070.001",
    "ParentBaseFileName": "cmd.exe",
    "FileName": "wevtutil.exe",
    "CommandLine": "wevtutil.exe cl Security",
    "PatternDispositionDescription": "Detect-Only (alert logged)",
})

# Extra benign noise across Falcon tables (do NOT touch w3wp, sc.exe, wevtutil, svc_check, 192.0.2.88, 203.0.113.55!)
for i in range(420):
    h, ip = rng.choice(fal_hosts)
    proc = rng.choice(["svchost.exe", "conhost.exe", "taskhostw.exe", "explorer.exe", "MsMpEng.exe", "dllhost.exe"])
    fal.append({
        "_time": rand_ts("2026-12-27T08:00:00Z", 8),
        "event_simpleName": "ProcessRollup2",
        "id": f"v2-fp-{i:04d}",
        "cid": "cid-demo-ironvault",
        "aid": f"aid-{h.lower()}",
        "aip": ip,
        "event_platform": "Win",
        "ComputerName": h,
        "LocalAddressIP4": ip,
        "UserName": rng.choice(["SYSTEM", "svc_monitor", "kareem.admin"]),
        "ParentBaseFileName": "services.exe" if proc in ("svchost.exe", "MsMpEng.exe") else "explorer.exe",
        "GrandParentBaseFileName": "wininit.exe",
        "ImageFileName": f"C:\\Windows\\System32\\{proc}",
        "CommandLine": f"{proc} --normal",
        "SHA256HashData": fake_sha256(f"fal-benign-{proc}-{i}"),
        "TargetProcessId": rng.randint(1000, 30000),
        "ParentProcessId": rng.randint(400, 999),
    })

for i in range(360):
    h, ip = rng.choice(fal_hosts)
    fal.append({
        "_time": rand_ts("2026-12-27T08:00:00Z", 8),
        "event_simpleName": "NetworkConnectIP4",
        "id": f"v2-fn-{i:04d}",
        "cid": "cid-demo-ironvault",
        "aid": f"aid-{h.lower()}",
        "aip": ip,
        "event_platform": "Win",
        "ComputerName": h,
        "LocalAddressIP4": ip,
        "UserName": "SYSTEM",
        "ContextBaseFileName": rng.choice(["svchost.exe", "MsMpEng.exe", "CSFalconService.exe"]),
        "RemoteAddressIP4": f"198.51.100.{rng.randint(5, 30)}" if rng.random() > 0.4 else f"10.20.10.{rng.randint(10, 60)}",
        "RemotePort": 443,
        "Protocol": 6,
    })

for i in range(200):
    h, ip = rng.choice(fal_hosts)
    fal.append({
        "_time": rand_ts("2026-12-27T08:00:00Z", 8),
        "event_simpleName": "DnsRequest",
        "id": f"v2-fd-{i:04d}",
        "cid": "cid-demo-ironvault",
        "aid": f"aid-{h.lower()}",
        "aip": ip,
        "event_platform": "Win",
        "ComputerName": h,
        "LocalAddressIP4": ip,
        "UserName": "SYSTEM",
        "ContextBaseFileName": rng.choice(["svchost.exe", "MsMpEng.exe", "chrome.exe"]),
        "DomainName": rng.choice(["windowsupdate.example.invalid", "crl.pki.example.invalid", "intranet.corp.example.invalid", "metrics.cloud.example.invalid"]),
        "RequestType": "A",
        "IP4Records": f"198.51.100.{rng.randint(5, 30)}",
        "QueryStatus": "NOERROR",
    })

fal.sort(key=lambda r: r.get("_time", ""))
json.dump(fal, open(fal_path, "w", encoding="utf-8"), separators=(",", ":"))
print(f"FALCON_TOTAL: {len(fal)}")

# ==============================================================================
# 3. WEB COMPROMISE HARD LAB (+ProxyLogs, +DatabaseAuditLogs, +CloudStorageLogs, +heavy noise, +8 challenges!)
# ==============================================================================
web_path = os.path.join(DATA, "web_logs.json")
web = strip_v2(json.load(open(web_path, encoding="utf-8")), "EventId")

web_hosts = [
    ("SRV-ECOM-WEB01", "10.30.10.15"),
    ("SRV-JUMP-02", "10.30.1.52"),
    ("SRV-ECOM-DB01", "10.30.10.50"),
    ("WS-DEVOPS-01", "10.30.20.88"),
    ("SRV-API-02", "10.30.10.25"),
]

# NEW Schema 1: ProxyLogs (380 benign + 3 suspicious staging requests from SRV-ECOM-WEB01)
benign_proxy = [
    ("updates.microsoft.example.invalid", "198.51.100.5", "Technology/Updates", "TCP_ACCELERATED", "200"),
    ("cdn.vendor.example.invalid", "198.51.100.6", "Content Delivery", "TCP_HIT", "200"),
    ("registry.devops.example.invalid", "198.51.100.18", "Developer Tools", "TCP_ACCELERATED", "200"),
    ("backup-dr.example.invalid", "198.51.100.250", "Cloud Storage", "TCP_ACCELERATED", "200"),
    ("ads-tracker.example.invalid", "198.51.100.99", "Advertisements", "TCP_DENIED", "403"),
]
for i in range(380):
    h, cip = rng.choice(web_hosts)
    dh, dip, cat, act, st = rng.choice(benign_proxy)
    web.append({
        "Timestamp": rand_ts("2026-12-27T12:00:00Z", 8),
        "Table": "ProxyLogs",
        "EventId": f"v2-px-{i:04d}",
        "DeviceName": "PROXY-EDGE-01",
        "SourceHost": h,
        "ClientIP": cip,
        "DestinationHost": dh,
        "DestinationIP": dip,
        "DestinationPort": 443,
        "Method": "GET" if st != "403" else "CONNECT",
        "UrlPath": rng.choice(["/packages/index.json", "/v2/manifest", "/health", "/patches/meta.xml"]),
        "StatusCode": int(st),
        "Action": act,
        "Category": cat,
        "UserAgent": rng.choice(["Windows-Update-Agent/10.0", "Docker-Client/24.0", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"]),
        "SentBytes": rng.randint(400, 12000),
        "ReceivedBytes": rng.randint(1500, 95000),
    })

for idx, (ts, path, ua, bytes_rx) in enumerate([
    ("2026-12-27T14:06:12.000Z", "/agent/metrics_agent.exe", "SyncAgentFetcher/2.1", 482400),
    ("2026-12-27T14:06:18.000Z", "/agent/config.dat", "SyncAgentFetcher/2.1", 4096),
    ("2026-12-27T14:15:40.000Z", "/beacon/checkin", "SyncAgentFetcher/2.1", 512),
]):
    web.append({
        "Timestamp": ts,
        "Table": "ProxyLogs",
        "EventId": f"v2-px-atk-{idx}",
        "DeviceName": "PROXY-EDGE-01",
        "SourceHost": "SRV-ECOM-WEB01",
        "ClientIP": "10.30.10.15",
        "DestinationHost": "telemetry-sync.example.invalid",
        "DestinationIP": "203.0.113.215",
        "DestinationPort": 443,
        "Method": "CONNECT" if idx == 2 else "GET",
        "UrlPath": path,
        "StatusCode": 200,
        "Action": "TCP_TUNNELED",
        "Category": "Newly Observed Domain",
        "UserAgent": ua,
        "SentBytes": rng.randint(600, 2200),
        "ReceivedBytes": bytes_rx,
    })

# NEW Schema 2: DatabaseAuditLogs (210 benign + 7 failed SQL logins + 1 massive bulk read on customer_orders_pii)
db_tables = ["product_catalog", "site_settings", "session_cache", "shipping_zones", "audit_heartbeat"]
for i in range(210):
    web.append({
        "Timestamp": rand_ts("2026-12-27T12:00:00Z", 8),
        "Table": "DatabaseAuditLogs",
        "EventId": f"v2-db-{i:04d}",
        "DeviceName": "SRV-ECOM-DB01",
        "DatabaseName": "ecom_prod",
        "SchemaName": "dbo",
        "AccountName": rng.choice(["ecom_app_ro", "reporting_svc", "devops.ci"]),
        "SourceIP": rng.choice(["10.30.10.15", "10.30.10.25", "10.30.20.88"]),
        "ClientHost": rng.choice(["SRV-ECOM-WEB01", "SRV-API-02", "WS-DEVOPS-01"]),
        "ActionType": "SELECT",
        "ObjectName": rng.choice(db_tables),
        "RowsReturned": rng.randint(1, 850),
        "Status": "Success",
        "DurationMs": rng.randint(4, 180),
    })

# Exactly 7 failed SQL logins from SRV-JUMP-02 before svc_ecom_ops succeeded and dumped customer_orders_pii
for i in range(7):
    web.append({
        "Timestamp": f"2026-12-27T14:17:{10 + i * 3:02d}.000Z",
        "Table": "DatabaseAuditLogs",
        "EventId": f"v2-db-fail-{i}",
        "DeviceName": "SRV-ECOM-DB01",
        "DatabaseName": "ecom_prod",
        "SchemaName": "dbo",
        "AccountName": rng.choice(["sa", "db_admin", "sql_backup", "svc_ecom_ops"]),
        "SourceIP": "10.30.1.52",
        "ClientHost": "SRV-JUMP-02",
        "ActionType": "LOGON",
        "ObjectName": "master",
        "RowsReturned": 0,
        "Status": "Failed",
        "DurationMs": rng.randint(12, 40),
    })

web.append({
    "Timestamp": "2026-12-27T14:17:42.000Z",
    "Table": "DatabaseAuditLogs",
    "EventId": "v2-db-atk-0",
    "DeviceName": "SRV-ECOM-DB01",
    "DatabaseName": "ecom_prod",
    "SchemaName": "dbo",
    "AccountName": "svc_ecom_ops",
    "SourceIP": "10.30.1.52",
    "ClientHost": "SRV-JUMP-02",
    "ActionType": "LOGON",
    "ObjectName": "ecom_prod",
    "RowsReturned": 0,
    "Status": "Success",
    "DurationMs": 22,
})
web.append({
    "Timestamp": "2026-12-27T14:18:55.000Z",
    "Table": "DatabaseAuditLogs",
    "EventId": "v2-db-atk-1",
    "DeviceName": "SRV-ECOM-DB01",
    "DatabaseName": "ecom_prod",
    "SchemaName": "dbo",
    "AccountName": "svc_ecom_ops",
    "SourceIP": "10.30.1.52",
    "ClientHost": "SRV-JUMP-02",
    "ActionType": "SELECT",
    "ObjectName": "customer_orders_pii",
    "RowsReturned": 482910,
    "Status": "Success",
    "DurationMs": 14820,
})

# NEW Schema 3: CloudStorageLogs (150 benign + 6 unauthorized ListBucket 403s + 1 exfil PutObject!)
for i in range(150):
    is_backup = i % 10 == 0
    web.append({
        "Timestamp": rand_ts("2026-12-27T12:00:00Z", 8),
        "Table": "CloudStorageLogs",
        "EventId": f"v2-s3-{i:04d}",
        "DeviceName": "OBJ-STORE-01",
        "BucketName": "corp-dr-backups" if is_backup else "ecom-static-assets",
        "Operation": "PutObject" if is_backup else rng.choice(["GetObject", "HeadObject"]),
        "ObjectKey": f"dr/nightly-{i:03d}.7z" if is_backup else f"media/prod_{rng.randint(100,999)}.jpg",
        "AccountName": "devops.ci" if is_backup else "ecom_cdn_ro",
        "SourceIP": "10.30.20.88" if is_backup else "10.30.10.15",
        "HttpStatus": 200,
        "ErrorCode": "",
        "BytesTransferred": rng.randint(500000, 9000000) if is_backup else rng.randint(4000, 220000),
        "UserAgent": "aws-cli/2.15" if is_backup else "CDN-Origin-Fetch/1.4",
    })

for i in range(6):
    web.append({
        "Timestamp": f"2026-12-27T14:09:{10 + i * 4:02d}.000Z",
        "Table": "CloudStorageLogs",
        "EventId": f"v2-s3-enum-{i}",
        "DeviceName": "OBJ-STORE-01",
        "BucketName": "ecom-finance-exports",
        "Operation": "ListBucket",
        "ObjectKey": "/",
        "AccountName": "anonymous",
        "SourceIP": "203.0.113.219",
        "HttpStatus": 403,
        "ErrorCode": "AccessDenied",
        "BytesTransferred": 243,
        "UserAgent": "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/130.0",
    })

web.append({
    "Timestamp": "2026-12-27T14:21:04.000Z",
    "Table": "CloudStorageLogs",
    "EventId": "v2-s3-exfil-0",
    "DeviceName": "OBJ-STORE-01",
    "BucketName": "ext-drop-staging",
    "Operation": "PutObject",
    "ObjectKey": "sync/q4_orders_bundle_enc.7z",
    "AccountName": "svc_ecom_ops",
    "SourceIP": "10.30.10.15",
    "HttpStatus": 200,
    "ErrorCode": "",
    "BytesTransferred": 455200000,
    "UserAgent": "SyncAgentFetcher/2.1",
})

# Heavy realistic noise across WebServerLogs, WafLogs (all 'block' decoys!), FirewallLogs (small sizes!), DnsLogs (no TXT!)
norm_paths = ["/index.html", "/api/v1/products", "/api/v1/cart", "/assets/app.js", "/assets/style.css", "/health", "/api/v1/reviews", "/checkout/summary"]
norm_uas = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 Safari/18.0",
    "UptimeMonitor/2.1",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)",
]
for i in range(950):
    st = rng.choices([200, 200, 200, 304, 301, 404, 502], weights=[60, 15, 10, 8, 4, 2, 1])[0]
    web.append({
        "Timestamp": rand_ts("2026-12-27T12:00:00Z", 8),
        "Table": "WebServerLogs",
        "EventId": f"v2-ws-{i:04d}",
        "DeviceName": "SRV-ECOM-WEB01",
        "ServerIP": "10.30.10.15",
        "ClientIP": f"198.51.100.{rng.randint(10, 95)}",
        "Method": "GET" if rng.random() > 0.15 else "POST",
        "UriPath": rng.choice(norm_paths),
        "UriQuery": "" if rng.random() > 0.3 else f"page={rng.randint(1,5)}",
        "StatusCode": st,
        "RequestBytes": rng.randint(180, 1800),
        "ResponseBytes": rng.randint(400, 48000),
        "TimeTakenMs": rng.randint(8, 220),
        "ContentType": "application/json" if "/api/" in norm_paths[0] else "text/html",
        "UserAgent": rng.choice(norm_uas),
        "Username": "-",
    })

# Extra blocked WAF decoy alerts (NEVER allow_monitor so web-1 stays unique!)
decoy_waf = [
    ("WAF-941100", "XSS Filter Match (Blocked)", "CVE-2023-29489", "/search"),
    ("WAF-930100", "Path Traversal Probe (Blocked)", "CVE-2021-41773", "/static/theme"),
    ("WAF-942100", "SQLi Keyword Filter (Blocked)", "CVE-2022-26134", "/api/v1/filter"),
]
for i in range(60):
    rid, sig, cve, uri = rng.choice(decoy_waf)
    web.append({
        "Timestamp": rand_ts("2026-12-27T12:00:00Z", 8),
        "Table": "WafLogs",
        "EventId": f"v2-wf-{i:04d}",
        "DeviceName": "WAF-EDGE-01",
        "Host": "shop.example.invalid",
        "ClientIP": f"198.51.100.{rng.randint(180, 195)}",
        "Action": "block",
        "Severity": rng.choice(["Medium", "High"]),
        "RuleId": rid,
        "Signature": sig,
        "CveRef": cve,
        "UriPath": uri,
    })

for i in range(380):
    h, cip = rng.choice(web_hosts)
    web.append({
        "Timestamp": rand_ts("2026-12-27T12:00:00Z", 8),
        "Table": "FirewallLogs",
        "EventId": f"v2-fw-{i:04d}",
        "DeviceName": "FW-DMZ-01",
        "SourceIP": cip,
        "DestinationIP": f"198.51.100.{rng.randint(5, 30)}",
        "DestinationHost": rng.choice(["cdn.vendor.example.invalid", "updates.microsoft.example.invalid", "api.payment.example.invalid"]),
        "DestinationPort": 443,
        "Protocol": "TCP",
        "Action": "Allow",
        "PolicyName": "DMZ_OUTBOUND_ALLOW",
        "SentBytes": rng.randint(500, 15000),
        "ReceivedBytes": rng.randint(1000, 45000),
    })

for i in range(250):
    h, cip = rng.choice(web_hosts)
    web.append({
        "Timestamp": rand_ts("2026-12-27T12:00:00Z", 8),
        "Table": "DnsLogs",
        "EventId": f"v2-dns-{i:04d}",
        "DeviceName": "DNS-INT-01",
        "ClientIP": cip,
        "QueryName": rng.choice(["cdn.vendor.example.invalid", "shop.example.invalid", "api.payment.example.invalid", "updates.microsoft.example.invalid"]),
        "QueryType": rng.choice(["A", "AAAA"]),
        "ResolvedIP": f"198.51.100.{rng.randint(5, 30)}",
        "ResponseCode": "NOERROR",
    })

web.sort(key=lambda r: r.get("Timestamp", ""))
json.dump(web, open(web_path, "w", encoding="utf-8"), separators=(",", ":"))
print(f"WEB_TOTAL: {len(web)}")

# ==============================================================================
# 4. UPDATE labs.json (new schemas, quickQueries, and 16 NEW challenges -> 50 total!)
# ==============================================================================
labs_path = os.path.join(DATA, "labs.json")
doc = json.load(open(labs_path, encoding="utf-8"))

def add_unique(lst, items, key=None):
    existing = set(x[key] if key else x for x in lst)
    for it in items:
        k = it[key] if key else it
        if k not in existing:
            lst.append(it)
            existing.add(k)

for lab in doc["labs"]:
    if lab["id"] == "mde":
        lab["briefing_en"] = "Full enterprise telemetry (3,300+ events across 10 tables: MDE, Entra ID, M365, EmailEvents, and DeviceLogonEvents). Investigate from the initial ClickFix phishing lure through hidden PowerShell, persistence, AD discovery, staging, MFA fatigue, OAuth consent, inbox rule abuse, SharePoint download, and lateral network logon."
        lab["briefing_ar"] = "أكثر من 3,300 لوج عبر 10 جداول (MDE و Entra ID و M365 و EmailEvents و DeviceLogonEvents). حقق من أول إيميل التصيد (ClickFix) لحد الـ PowerShell المخفي والـ Persistence والـ Recon والـ MFA Fatigue و OAuth Consent والـ Inbox Rule والـ Lateral Logon."
        add_unique(lab["tables"], ["EmailEvents", "DeviceLogonEvents"])
        add_unique(lab["quickQueries"], [
            {"label": "Phishing Emails", "query": "EmailEvents\n| where AuthenticationDetails contains \"fail\"\n| project Timestamp, SenderFromAddress, RecipientEmailAddress, Subject, DeliveryAction"},
            {"label": "Network Logons", "query": "DeviceLogonEvents\n| where LogonType == \"Network\" and Protocol == \"NTLM\"\n| project Timestamp, DeviceName, AccountName, RemoteIP, RemoteDeviceName"},
        ], key="label")
        add_unique(lab["challenges"], [
            {
                "id": "mde-11", "tactic": "initial-access",
                "title": "Identify the ClickFix phishing sender",
                "question_en": "Which `SenderFromAddress` delivered an email with `SPF=fail; DKIM=none; DMARC=fail` and `DeliveryAction == \"Delivered\"` in `EmailEvents`?",
                "question_ar": "إيه الـ `SenderFromAddress` اللي وصل إيميله للـ Inbox رغم إن `SPF=fail` و `DMARC=fail` في `EmailEvents`؟",
                "hint_en": "Filter `EmailEvents` where `DeliveryAction == \"Delivered\"` and `AuthenticationDetails contains \"DMARC=fail\"`.",
                "hint_ar": "فلتر `EmailEvents` حيث `DeliveryAction == \"Delivered\"` و `DMARC=fail`.",
                "answers": ["docs-verify@notice-mail.example.invalid"],
                "placeholder": "sender@domain.example.invalid",
                "solutionQuery": "EmailEvents\n| where DeliveryAction == \"Delivered\" and AuthenticationDetails contains \"DMARC=fail\"\n| project Timestamp, SenderFromAddress, RecipientEmailAddress, Subject, AuthenticationDetails",
                "explain_en": "`docs-verify@notice-mail.example.invalid` bypassed delivery filtering with failing SPF/DKIM/DMARC, delivering the ClickFix lure directly to the inbox.",
                "explain_ar": "الإيميل `docs-verify@notice-mail.example.invalid` عدّى للـ Inbox رغم فشل كل فحوصات SPF/DKIM/DMARC."
            },
            {
                "id": "mde-12", "tactic": "initial-access",
                "title": "Scope how many mailboxes received the lure",
                "question_en": "How many distinct recipients (`RecipientEmailAddress`) received the phishing email from `docs-verify@notice-mail.example.invalid`?",
                "question_ar": "كام مستخدم مختلف استقبل إيميل التصيد من `docs-verify@notice-mail.example.invalid`؟",
                "hint_en": "Use `summarize Victims = dcount(RecipientEmailAddress)` on `EmailEvents`.",
                "hint_ar": "استخدم `summarize Victims = dcount(RecipientEmailAddress)` في `EmailEvents`.",
                "answers": ["3"],
                "placeholder": "number",
                "solutionQuery": "EmailEvents\n| where SenderFromAddress == \"docs-verify@notice-mail.example.invalid\"\n| summarize Victims = dcount(RecipientEmailAddress), List = make_set(RecipientEmailAddress)",
                "explain_en": "3 users received the same `NetworkMessageId` lure: `sara.hassan`, `omar.adel`, and `nadia.kamal` — all require purge + verification.",
                "explain_ar": "3 مستخدمين استقبلوا نفس الحملة: `sara.hassan` و `omar.adel` و `nadia.kamal`."
            },
            {
                "id": "mde-13", "tactic": "lateral-movement",
                "title": "Spot the lateral NTLM logon from WS-FIN-014",
                "question_en": "In `DeviceLogonEvents`, which server accepted `NTLM` `Network` logons from `10.10.20.44` (`WS-FIN-014`) using `sara.hassan`?",
                "question_ar": "في `DeviceLogonEvents`، أنهي سيرفر قبل دخول `NTLM` `Network` من `10.10.20.44` (`WS-FIN-014`) بحساب `sara.hassan`؟",
                "hint_en": "Filter `DeviceLogonEvents` where `RemoteIP == \"10.10.20.44\"` and `Protocol == \"NTLM\"`.",
                "hint_ar": "فلتر `DeviceLogonEvents` على `RemoteIP == \"10.10.20.44\"` و `Protocol == \"NTLM\"`.",
                "answers": ["srv-file-01"],
                "placeholder": "SRV-XXXX-00",
                "solutionQuery": "DeviceLogonEvents\n| where RemoteIP == \"10.10.20.44\" and Protocol == \"NTLM\"\n| project Timestamp, DeviceName, AccountName, LogonType, Protocol, RemoteDeviceName",
                "explain_en": "`WS-FIN-014` authenticated twice over NTLM to `SRV-FILE-01` at 09:46Z — matching the staging timeline.",
                "explain_ar": "حساب `sara.hassan` دخل مرتين بـ NTLM على `SRV-FILE-01` الساعة 09:46Z."
            },
            {
                "id": "mde-14", "tactic": "persistence",
                "title": "Identify the Run Key persistence value name",
                "question_en": "Which `RegistryValueName` on `WS-FIN-014` launches `inv_helper.ps1` via `CurrentVersion\\Run`?",
                "question_ar": "إيه اسم الـ `RegistryValueName` على `WS-FIN-014` اللي بيشغّل `inv_helper.ps1` من `CurrentVersion\\Run`؟",
                "hint_en": "Query `DeviceRegistryEvents` where `DeviceName == \"WS-FIN-014\"` and `RegistryValueData contains \"inv_helper\"`.",
                "hint_ar": "ابحث في `DeviceRegistryEvents` عن `inv_helper` على `WS-FIN-014`.",
                "answers": ["financesynchelper"],
                "placeholder": "ValueName",
                "solutionQuery": "DeviceRegistryEvents\n| where DeviceName == \"WS-FIN-014\" and RegistryValueData contains \"inv_helper\"\n| project Timestamp, DeviceName, RegistryKey, RegistryValueName, RegistryValueData",
                "explain_en": "`FinanceSyncHelper` runs hidden PowerShell pointing to `inv_helper.ps1` on user logon alongside the `\\FinanceSyncUpdate` scheduled task.",
                "explain_ar": "`FinanceSyncHelper` بيشغّل `inv_helper.ps1` مخفي كل ما المستخدم يسجّل دخول."
            },
        ], key="id")

    elif lab["id"] == "falcon":
        lab["briefing_en"] = "CrowdStrike Falcon collected 3,100+ raw events across 11 event schemas (including ServiceInstalled and DetectionSummaryEvent) on 8 endpoints. Trace the intrusion from password spraying and IIS webshell execution through scheduled task, Registry Run key, LSASS access, remote service lateral movement, C2 beaconing, and Security event log clearing."
        lab["briefing_ar"] = "أكثر من 3,100 حدث في CrowdStrike Falcon عبر 11 نوع حدث (منهم ServiceInstalled و DetectionSummaryEvent). تتبع الاختراق من أول Password Spraying و IIS Webshell لحد الـ Scheduled Task والـ Registry والـ LSASS والـ Remote Service والـ C2 Beaconing ومسح Security Log."
        add_unique(lab["tables"], ["ServiceInstalled", "DetectionSummaryEvent"])
        add_unique(lab["quickQueries"], [
            {"label": "High Detections", "query": "event_simpleName=DetectionSummaryEvent\n| where SeverityName IN (\"High\", \"Critical\")\n| table _time, ComputerName, SeverityName, DetectName, FileName, PatternDispositionDescription"},
            {"label": "New Services", "query": "event_simpleName=ServiceInstalled\n| where UserName!=\"SYSTEM\"\n| table _time, ComputerName, UserName, ServiceDisplayName, ServiceImagePath"},
        ], key="label")
        add_unique(lab["challenges"], [
            {
                "id": "cs-11", "tactic": "lateral-movement",
                "title": "Spot the unauthorized service installed on SRV-APP-04",
                "question_en": "In `ServiceInstalled`, excluding `UserName=\"SYSTEM\"`, what `ServiceDisplayName` was installed on `SRV-APP-04`?",
                "question_ar": "في `ServiceInstalled` وبعد استبعاد `SYSTEM`، إيه اسم `ServiceDisplayName` اللي اتثبتت على `SRV-APP-04`؟",
                "hint_en": "Run `event_simpleName=ServiceInstalled UserName!=SYSTEM`.",
                "hint_ar": "شغّل `event_simpleName=ServiceInstalled UserName!=SYSTEM`.",
                "answers": ["ironsync"],
                "placeholder": "ServiceName",
                "solutionQuery": "event_simpleName=ServiceInstalled\n| where UserName!=\"SYSTEM\"\n| table _time, ComputerName, UserName, ServiceDisplayName, ServiceImagePath, ServiceStartType",
                "explain_en": "`IronSync` points to `C:\\Windows\\Temp\\svc_check.exe --daemon` — confirming remote `sc.exe` deployment landed on `SRV-APP-04`.",
                "explain_ar": "الخدمة `IronSync` بتأكد إن نشر `svc_check.exe` عبر `sc.exe` نجح فعلاً على `SRV-APP-04`."
            },
            {
                "id": "cs-12", "tactic": "credential-access",
                "title": "Verify whether Falcon blocked or detected svc_check.exe",
                "question_en": "In `DetectionSummaryEvent` for `svc_check.exe`, was the process killed/blocked or `Detect-Only`?",
                "question_ar": "في `DetectionSummaryEvent` بتاعة `svc_check.exe`، هل العملية اتعملها Block ولا كانت `Detect-Only`؟",
                "hint_en": "Filter `event_simpleName=DetectionSummaryEvent FileName=svc_check.exe` and inspect `PatternDispositionDescription`.",
                "hint_ar": "فلتر `DetectionSummaryEvent` على `svc_check.exe` وراجع `PatternDispositionDescription`.",
                "answers": ["detect-only", "not killed"],
                "placeholder": "e.g. Detect-Only",
                "solutionQuery": "event_simpleName=DetectionSummaryEvent FileName=svc_check.exe\n| table _time, ComputerName, SeverityName, DetectName, PatternDispositionDescription",
                "explain_en": "`Detect-Only (process NOT killed by policy)` — a critical triage finding meaning containment and live remediation are still required!",
                "explain_ar": "الحدث كان `Detect-Only` وماتمنعش! ده معناه لازم تعمل Contain للجهاز فورًا."
            },
            {
                "id": "cs-13", "tactic": "initial-access",
                "title": "Identify the compromised account after the password spray",
                "question_en": "Which `UserName` succeeded in `UserLogon` from the spraying IP `192.0.2.88`?",
                "question_ar": "إيه الـ `UserName` اللي نجح يدخل في `UserLogon` من نفس IP الـ Password Spray (`192.0.2.88`)؟",
                "hint_en": "Query `event_simpleName=UserLogon RemoteAddressIP4=192.0.2.88`.",
                "hint_ar": "ابحث في `event_simpleName=UserLogon RemoteAddressIP4=192.0.2.88`.",
                "answers": ["svc_app"],
                "placeholder": "username",
                "solutionQuery": "event_simpleName=UserLogon RemoteAddressIP4=192.0.2.88\n| table _time, ComputerName, UserName, LogonType, AuthenticationPackage, Result",
                "explain_en": "`svc_app` was compromised after 10 failed sprays across `emp01`–`emp10` and later reused for lateral movement to `SRV-APP-04`.",
                "explain_ar": "الحساب `svc_app` اتخترق بعد 10 محاولات فاشلة واتستخدم للتحرك الجانبي."
            },
            {
                "id": "cs-14", "tactic": "defense-evasion",
                "title": "Confirm the DetectionSummaryEvent severity for log clearing",
                "question_en": "What `SeverityName` was assigned to `wevtutil.exe` in `DetectionSummaryEvent` on `SRV-APP-04`?",
                "question_ar": "إيه الـ `SeverityName` اللي اتسجل لـ `wevtutil.exe` في `DetectionSummaryEvent` على `SRV-APP-04`؟",
                "hint_en": "Filter `event_simpleName=DetectionSummaryEvent FileName=wevtutil.exe`.",
                "hint_ar": "فلتر `DetectionSummaryEvent` على `wevtutil.exe`.",
                "answers": ["high"],
                "placeholder": "e.g. High / Critical",
                "solutionQuery": "event_simpleName=DetectionSummaryEvent FileName=wevtutil.exe\n| table _time, ComputerName, SeverityName, DetectName, CommandLine, PatternDispositionDescription",
                "explain_en": "Falcon flagged the `T1070.001` Security log clearing as `High` severity, also in `Detect-Only` mode.",
                "explain_ar": "اتصنف مسح الـ Security Log كـ `High` (تقنية `T1070.001`)."
            },
        ], key="id")

    elif lab["id"] == "web":
        lab["briefing_en"] = "EXPERT MULTI-LAYER INCIDENT (7,200+ raw events across 10 tables: WafLogs, WebServerLogs, FirewallLogs, DnsLogs, ProxyLogs, DatabaseAuditLogs, CloudStorageLogs, AuthLogs, DeviceProcessEvents, DeviceFileEvents). Expect realistic enterprise noise & 4 decoys (Nikto, Nuclei, uptime monitor, legitimate 220 MB DR backup). Trace WAF monitor-mode bypass, IP rotation, Base64 decoding, proxy staging, SQL auth brute force & PII bulk read, 3-hop pivot, S3 bucket enumeration & exfiltration, chunked firewall egress, and DNS TXT tunneling!"
        lab["briefing_ar"] = "حادثة متقدمة صعبة (أكتر من 7,200 لوج خام عبر 10 جداول تشمل ProxyLogs و DatabaseAuditLogs و CloudStorageLogs!). فيها 4 فخوخ واقعية + هجوم متعدد المراحل: تخطي WAF على وضع monitor، تبديل IP، فك Base64، تحميل أداة عبر Proxy، سحب بيانات DB ضخمة، رفع على Cloud Storage، تسريب مقسّم (455 ميجا)، و DNS TXT Tunneling."
        add_unique(lab["tables"], ["ProxyLogs", "DatabaseAuditLogs", "CloudStorageLogs"])
        add_unique(lab["quickQueries"], [
            {"label": "Proxy Tunneled", "query": "ProxyLogs\n| where Action == \"TCP_TUNNELED\"\n| project Timestamp, SourceHost, ClientIP, DestinationHost, UrlPath, UserAgent, ReceivedBytes"},
            {"label": "DB Bulk Reads", "query": "DatabaseAuditLogs\n| where RowsReturned > 1000\n| project Timestamp, AccountName, ClientHost, ObjectName, RowsReturned, DurationMs"},
            {"label": "S3 Errors & Uploads", "query": "CloudStorageLogs\n| where HttpStatus == 403 or Operation == \"PutObject\"\n| project Timestamp, BucketName, Operation, ObjectKey, AccountName, SourceIP, HttpStatus, BytesTransferred"},
        ], key="label")
        add_unique(lab["challenges"], [
            {
                "id": "web-15", "tactic": "command-and-control",
                "title": "Spot the tunneled staging domain in ProxyLogs",
                "question_en": "In `ProxyLogs`, which `DestinationHost` received `TCP_TUNNELED` staging requests from `SRV-ECOM-WEB01` (`10.30.10.15`)?",
                "question_ar": "في `ProxyLogs`، إيه الـ `DestinationHost` اللي استقبل طلبات `TCP_TUNNELED` من `SRV-ECOM-WEB01` (`10.30.10.15`)؟",
                "hint_en": "Filter `ProxyLogs` where `Action == \"TCP_TUNNELED\"`.",
                "hint_ar": "فلتر `ProxyLogs` حيث `Action == \"TCP_TUNNELED\"`.",
                "answers": ["telemetry-sync.example.invalid"],
                "placeholder": "domain.example.invalid",
                "solutionQuery": "ProxyLogs\n| where Action == \"TCP_TUNNELED\"\n| project Timestamp, SourceHost, ClientIP, DestinationHost, UrlPath, UserAgent, ReceivedBytes",
                "explain_en": "All 3 staging/beacon events bypassed normal HTTP inspection via `TCP_TUNNELED` to `telemetry-sync.example.invalid` (matching the decoded Base64 command!).",
                "explain_ar": "الدومين `telemetry-sync.example.invalid` اتطابق مع الأمر المشفّر اللي فكّيناه في السؤال 4!"
            },
            {
                "id": "web-16", "tactic": "command-and-control",
                "title": "Extract the malicious staging User-Agent",
                "question_en": "What exact `UserAgent` string did `metrics_agent.exe` use across both `ProxyLogs` and `CloudStorageLogs`?",
                "question_ar": "إيه الـ `UserAgent` بالظبط اللي استخدمته `metrics_agent.exe` في `ProxyLogs` و `CloudStorageLogs`؟",
                "hint_en": "Check `UserAgent` on the `TCP_TUNNELED` rows in `ProxyLogs`.",
                "hint_ar": "شوف `UserAgent` في صفوف `TCP_TUNNELED` في `ProxyLogs`.",
                "answers": ["syncagentfetcher/2.1"],
                "placeholder": "Agent/x.y",
                "solutionQuery": "ProxyLogs\n| where DestinationHost == \"telemetry-sync.example.invalid\"\n| project Timestamp, UrlPath, UserAgent, ReceivedBytes",
                "explain_en": "`SyncAgentFetcher/2.1` is a high-signal hunting pivot linking proxy staging directly to cloud storage exfiltration.",
                "explain_ar": "`SyncAgentFetcher/2.1` مؤشر ربط قوي جدًا بين التحميل عبر البروكسي والرفع على الـ Cloud Storage."
            },
            {
                "id": "web-17", "tactic": "collection",
                "title": "Identify the database table dumped by svc_ecom_ops",
                "question_en": "In `DatabaseAuditLogs`, which `ObjectName` returned over `100,000` rows to `svc_ecom_ops`?",
                "question_ar": "في `DatabaseAuditLogs`، إيه اسم الجدول (`ObjectName`) اللي رجّع أكتر من `100,000` صف لحساب `svc_ecom_ops`؟",
                "hint_en": "Filter `DatabaseAuditLogs` where `RowsReturned > 100000`.",
                "hint_ar": "فلتر `DatabaseAuditLogs` حيث `RowsReturned > 100000`.",
                "answers": ["customer_orders_pii"],
                "placeholder": "table_name",
                "solutionQuery": "DatabaseAuditLogs\n| where RowsReturned > 1000\n| project Timestamp, AccountName, ClientHost, SourceIP, ActionType, ObjectName, RowsReturned, DurationMs",
                "explain_en": "`customer_orders_pii` returned `482,910` rows in a single `14.8s` query from `SRV-JUMP-02` — confirming PII data impact!",
                "explain_ar": "جدول `customer_orders_pii` اتسحب منه `482,910` صف مرة واحدة — تسريب بيانات عملاء مؤكد."
            },
            {
                "id": "web-18", "tactic": "credential-access",
                "title": "Count failed SQL logins from the jump host",
                "question_en": "How many failed SQL logins (`Status == \"Failed\"`) happened on `SRV-ECOM-DB01` before `svc_ecom_ops` succeeded?",
                "question_ar": "كام محاولة دخول SQL فاشلة (`Status == \"Failed\"`) حصلت على `SRV-ECOM-DB01` قبل ما `svc_ecom_ops` ينجح؟",
                "hint_en": "Use `DatabaseAuditLogs | where Status == \"Failed\" | summarize Fails = count()`.",
                "hint_ar": "اعمل `summarize Fails = count()` حيث `Status == \"Failed\"` في `DatabaseAuditLogs`.",
                "answers": ["7"],
                "placeholder": "number",
                "solutionQuery": "DatabaseAuditLogs\n| where Status == \"Failed\"\n| summarize Fails = count(), Accounts = make_set(AccountName) by ClientHost, SourceIP",
                "explain_en": "7 failed SQL logins across `sa`, `db_admin`, `sql_backup`, and `svc_ecom_ops` preceded the successful `svc_ecom_ops` session at 14:17:42Z.",
                "explain_ar": "7 محاولات فاشلة على حسابات إدارية من `SRV-JUMP-02` قبل نجاح الدخول الساعة 14:17:42Z."
            },
            {
                "id": "web-19", "tactic": "exfiltration",
                "title": "Find the exfiltrated archive object in CloudStorageLogs",
                "question_en": "Ignoring `devops.ci`'s legitimate backups, what `ObjectKey` was uploaded (`PutObject`) from `10.30.10.15` to `ext-drop-staging`?",
                "question_ar": "بعيداً عن باكب `devops.ci` الشرعي، إيه اسم `ObjectKey` اللي اترفع (`PutObject`) من `10.30.10.15` لـ `ext-drop-staging`؟",
                "hint_en": "Filter `CloudStorageLogs` where `Operation == \"PutObject\"` and `AccountName != \"devops.ci\"`.",
                "hint_ar": "فلتر `CloudStorageLogs` حيث `Operation == \"PutObject\"` واستبعد `devops.ci`.",
                "answers": ["sync/q4_orders_bundle_enc.7z", "q4_orders_bundle_enc.7z"],
                "placeholder": "path/file.7z",
                "solutionQuery": "CloudStorageLogs\n| where Operation == \"PutObject\" and AccountName != \"devops.ci\"\n| project Timestamp, BucketName, ObjectKey, AccountName, SourceIP, BytesTransferred, UserAgent",
                "explain_en": "`sync/q4_orders_bundle_enc.7z` (`455,200,000` bytes!) matches the exact chunked egress volume seen in `FirewallLogs` (`web-11`).",
                "explain_ar": "نفس الحجم بالبايت (`455,200,000`) اللي طلع من `FirewallLogs` اترفع كـ `sync/q4_orders_bundle_enc.7z`."
            },
            {
                "id": "web-20", "tactic": "discovery",
                "title": "Identify the S3 bucket enumerated by 203.0.113.219",
                "question_en": "In `CloudStorageLogs`, which `BucketName` returned `403` `AccessDenied` to `anonymous` `ListBucket` probes from `203.0.113.219`?",
                "question_ar": "في `CloudStorageLogs`، أنهي `BucketName` رجّع `403 AccessDenied` لمحاولات `ListBucket` من `203.0.113.219`؟",
                "hint_en": "Filter `CloudStorageLogs` where `HttpStatus == 403`.",
                "hint_ar": "فلتر `CloudStorageLogs` حيث `HttpStatus == 403`.",
                "answers": ["ecom-finance-exports"],
                "placeholder": "bucket-name",
                "solutionQuery": "CloudStorageLogs\n| where HttpStatus == 403\n| summarize Attempts = count() by BucketName, SourceIP, Operation, ErrorCode",
                "explain_en": "Before exfiltrating to their own staging bucket, `203.0.113.219` probed `ecom-finance-exports` 6 times anonymously.",
                "explain_ar": "المهاجم حاول يستعرض `ecom-finance-exports` 6 مرات قبل ما يرفع البيانات على الباكت الخارجي."
            },
            {
                "id": "web-21", "tactic": "initial-access",
                "title": "Pivot across IP rotation using User-Agent",
                "question_en": "Which Firefox version string (`Firefox/XXX.0`) links BOTH attacker IPs `203.0.113.210` and `203.0.113.219` in `WebServerLogs`?",
                "question_ar": "إيه إصدار فايرفوكس (`Firefox/XXX.0`) المشترك اللي ربط بين الـ IPين المبدّلين `203.0.113.210` و `203.0.113.219` في `WebServerLogs`؟",
                "hint_en": "Filter `WebServerLogs` where `ClientIP in (\"203.0.113.210\", \"203.0.113.219\")` and compare `UserAgent`.",
                "hint_ar": "فلتر `WebServerLogs` على الـ IPين وقارن عمود `UserAgent`.",
                "answers": ["firefox/130.0", "130.0"],
                "placeholder": "Firefox/XXX.0",
                "solutionQuery": "WebServerLogs\n| where ClientIP in (\"203.0.113.210\", \"203.0.113.219\")\n| project Timestamp, ClientIP, Method, UriPath, StatusCode, UserAgent",
                "explain_en": "Both IPs used `Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/130.0` — proving the same operator rotated source IPs.",
                "explain_ar": "الاتنين استخدموا نفس الـ User-Agent `Firefox/130.0` على Linux — دليل إن نفس المهاجم غيّر الـ IP."
            },
            {
                "id": "web-22", "tactic": "discovery",
                "title": "Separate noisy 404 scanner traffic from real exploit",
                "question_en": "Which single `ClientIP` generated the highest number of HTTP `404` responses in `WebServerLogs` (scanner decoy noise)?",
                "question_ar": "إيه الـ `ClientIP` الواحد اللي عمل أكبر عدد من ردود HTTP `404` في `WebServerLogs` (نويز سكنر للتمويه)؟",
                "hint_en": "Use `WebServerLogs | where StatusCode == 404 | summarize Hits = count() by ClientIP | order by Hits desc | take 5`.",
                "hint_ar": "استخدم `summarize Hits = count() by ClientIP | order by Hits desc` بعد فلتر `StatusCode == 404`.",
                "answers": ["198.51.100.144"],
                "placeholder": "198.51.100.x",
                "solutionQuery": "WebServerLogs\n| where StatusCode == 404\n| summarize Hits = count() by ClientIP\n| order by Hits desc\n| take 5",
                "explain_en": "`198.51.100.144` generated 68+ HTTP 404 hits — pure background scanning noise, NOT the CVE exploit operator (`203.0.113.210`).",
                "explain_ar": "`198.51.100.144` عمل أكتر من 68 طلب 404 (سكنر عشوائي)، مختلف تمامًا عن المهاجم الحقيقي."
            },
        ], key="id")

json.dump(doc, open(labs_path, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
print("LABS_JSON_UPDATED:", [(l["id"], len(l["tables"]), len(l["challenges"])) for l in doc["labs"]])
