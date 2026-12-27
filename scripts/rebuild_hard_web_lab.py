#!/usr/bin/env python3
"""Rebuild Lab 3 (Operation Glass Shell — EXPERT / HARD) with ~5,000 raw events:
   - Defensive modern CVE log themes (no exploit payloads!)
   - 4 realistic red-herring decoys (Nikto, Nuclei, UptimeMonitor, Legitimate DevOps DR Backup!)
   - Base64-encoded PowerShell staging note (safe benign text)
   - 3-hop pivot: SRV-ECOM-WEB01 -> SRV-JUMP-02 -> SRV-ECOM-DB01
   - Chunked exfiltration (12 chunks x ~38 MB so naive `order by SentBytes` misses it!)
   - 7 tables: WebServerLogs, WafLogs, FirewallLogs, DnsLogs, DeviceProcessEvents, DeviceFileEvents, AuthLogs
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
RNG = random.Random(202612289)


def iso_z(t: dt.datetime) -> str:
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def h_sha256(seed: str) -> str:
    return hashlib.sha256(f"lab-v4:{seed}".encode("utf-8")).hexdigest()


def h_md5(seed: str) -> str:
    return hashlib.md5(f"lab-v4:{seed}".encode("utf-8")).hexdigest()


def dev_id(host: str) -> str:
    return hashlib.sha1(f"device:{host}".encode("utf-8")).hexdigest()


def rand_time(base: dt.datetime, span_min: int) -> dt.datetime:
    return base + dt.timedelta(seconds=RNG.randint(0, span_min * 60))


def main() -> None:
    base = dt.datetime(2026, 12, 27, 12, 0, 0, tzinfo=dt.timezone.utc)
    events: list[dict] = []

    web_host = "SRV-ECOM-WEB01"
    web_ip = "10.30.10.15"
    jump_host = "SRV-JUMP-02"
    jump_ip = "10.30.1.52"
    db_host = "SRV-ECOM-DB01"
    db_ip = "10.30.10.50"
    backup_host = "WS-DEVOPS-01"
    backup_ip = "10.30.20.88"
    backup_dest_ip = "198.51.100.250"

    attacker_ip_1 = "203.0.113.210"
    attacker_ip_2 = "203.0.113.219"
    exfil_ip = "203.0.113.215"
    exfil_domain = "telemetry-sync.example.invalid"

    nikto_ip = "198.51.100.144"
    nuclei_ip = "198.51.100.201"
    monitor_ip = "10.30.1.99"

    shell_name = "cache_handler.aspx"
    payload_name = "metrics_agent.exe"
    payload_sha = h_sha256(payload_name)
    shell_sha = h_sha256(shell_name)

    # Safe benign string encoded in UTF-16LE Base64 (matches Windows PowerShell -enc format!)
    decoded_note = "STAGE_HOST=telemetry-sync.example.invalid;FILE=metrics_agent.exe;TARGET=C:\\ProgramData\\SysCache"
    b64_payload = base64.b64encode(decoded_note.encode("utf-16le")).decode("ascii")

    # =======================================================================
    # 1. Heavy Background Web Traffic Noise (~2,100 rows)
    # =======================================================================
    benign_uris = [
        ("GET", "/", 200), ("GET", "/products", 200), ("GET", "/products?cat=tech", 200),
        ("GET", "/cart", 200), ("POST", "/api/v2/checkout", 200), ("GET", "/static/main.js", 200),
        ("GET", "/static/app.css", 304), ("GET", "/login", 200), ("POST", "/api/v2/session", 200),
        ("GET", "/search?q=laptop", 200), ("GET", "/about", 200), ("GET", "/favicon.ico", 404),
    ]
    benign_uas = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/132.0",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) Safari/605.1.15",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2) Mobile/15E148",
        "Mozilla/5.0 (X11; Linux x86_64) Firefox/131.0",
        "Googlebot/2.1 (+http://www.google.com/bot.html)",
    ]
    clients = [f"198.51.100.{i}" for i in range(10, 120)]

    for i in range(1800):
        m, u, st = RNG.choice(benign_uris)
        events.append({
            "Table": "WebServerLogs",
            "Timestamp": iso_z(rand_time(base, 480)),
            "DeviceName": web_host,
            "ServerIP": web_ip,
            "ClientIP": RNG.choice(clients),
            "Method": m,
            "UriPath": u.split("?")[0],
            "UriQuery": u.split("?")[1] if "?" in u else "",
            "StatusCode": st,
            "UserAgent": RNG.choice(benign_uas),
            "ContentType": "application/json" if "/api/" in u else "text/html",
            "RequestBytes": RNG.randint(200, 2200),
            "ResponseBytes": RNG.randint(500, 95000),
            "TimeTakenMs": RNG.randint(8, 280),
            "Username": "-",
        })

    # Decoy 1: Internal uptime monitor (96 hits)
    for k in range(96):
        events.append({
            "Table": "WebServerLogs",
            "Timestamp": iso_z(base + dt.timedelta(minutes=k * 5)),
            "DeviceName": web_host,
            "ServerIP": web_ip,
            "ClientIP": monitor_ip,
            "Method": "GET",
            "UriPath": "/health",
            "UriQuery": "",
            "StatusCode": 200,
            "UserAgent": "UptimeRobot-Internal/1.2",
            "ContentType": "application/json",
            "RequestBytes": 120,
            "ResponseBytes": 64,
            "TimeTakenMs": 4,
            "Username": "svc_monitor",
        })

    # Decoy 2: Nikto noisy scanner (150 blocked/404 hits)
    nikto_paths = ["/wp-admin/", "/phpmyadmin/", "/.env", "/.git/config", "/backup.sql", "/server-status"]
    for k in range(150):
        p = RNG.choice(nikto_paths)
        events.append({
            "Table": "WebServerLogs",
            "Timestamp": iso_z(dt.datetime(2026, 12, 27, 13, 20, 0, tzinfo=dt.timezone.utc) + dt.timedelta(seconds=k * 3)),
            "DeviceName": web_host,
            "ServerIP": web_ip,
            "ClientIP": nikto_ip,
            "Method": "GET",
            "UriPath": p,
            "UriQuery": "",
            "StatusCode": RNG.choice([403, 404]),
            "UserAgent": "Nikto/2.5.0",
            "ContentType": "text/html",
            "RequestBytes": 210,
            "ResponseBytes": 300,
            "TimeTakenMs": 11,
            "Username": "-",
        })

    # Decoy 3: Nuclei CVE Template Scanner (120 blocked hits across popular CVEs!)
    nuclei_cves = [
        ("CVE-2023-34362", "/human2.aspx"),
        ("CVE-2024-4577", "/cgi-bin/php-cgi.exe"),
        ("CVE-2024-21626", "/debug/containers"),
        ("CVE-2023-4966", "/oauth/idp/.well-known/openid-configuration"),
    ]
    for k in range(120):
        cve_id, path = RNG.choice(nuclei_cves)
        ts = iso_z(dt.datetime(2026, 12, 27, 13, 35, 0, tzinfo=dt.timezone.utc) + dt.timedelta(seconds=k * 5))
        events.append({
            "Table": "WebServerLogs",
            "Timestamp": ts,
            "DeviceName": web_host,
            "ServerIP": web_ip,
            "ClientIP": nuclei_ip,
            "Method": "GET",
            "UriPath": path,
            "UriQuery": "",
            "StatusCode": 403,
            "UserAgent": "nuclei/3.3.2",
            "ContentType": "text/html",
            "RequestBytes": 260,
            "ResponseBytes": 240,
            "TimeTakenMs": 9,
            "Username": "-",
        })
        if k % 2 == 0:
            events.append({
                "Table": "WafLogs",
                "Timestamp": ts,
                "DeviceName": "WAF-EDGE-01",
                "Action": "block",
                "RuleId": f"WAF-{cve_id}",
                "CveRef": cve_id,
                "ClientIP": nuclei_ip,
                "Host": "shop.example.invalid",
                "UriPath": path,
                "Severity": "high",
                "Signature": f"Generic probe matching {cve_id} pattern (blocked)",
            })

    # =======================================================================
    # 2. Firewall Noise (~1,050 rows) + Decoy Legitimate Backup (220 MB!)
    # =======================================================================
    for i in range(1050):
        src = RNG.choice([web_ip, db_ip, jump_ip, "10.30.10.20", "10.30.10.25", "10.30.20.12"])
        dst, dport, dname = RNG.choice([
            (db_ip, 1433, db_host),
            ("198.51.100.5", 443, "payment-api.example.invalid"),
            ("198.51.100.6", 443, "shipping-api.example.invalid"),
            ("198.51.100.7", 53, "dns.example.invalid"),
            ("10.30.1.10", 389, "SRV-DC-01"),
        ])
        events.append({
            "Table": "FirewallLogs",
            "Timestamp": iso_z(rand_time(base, 480)),
            "DeviceName": "FW-DMZ-01",
            "Action": "allow",
            "SourceIP": src,
            "DestinationIP": dst,
            "DestinationPort": dport,
            "Protocol": "UDP" if dport == 53 else "TCP",
            "DestinationHost": dname,
            "SentBytes": RNG.randint(400, 42000),
            "ReceivedBytes": RNG.randint(600, 120000),
            "PolicyName": "DMZ-Standard-Egress" if not dst.startswith("10.") else "DMZ-to-Internal-App",
        })

    # Decoy 4: LEGITIMATE 220 MB single-flow DevOps DR backup (distracts naive SentBytes desc!)
    events.append({
        "Table": "FirewallLogs",
        "Timestamp": "2026-12-27T13:58:00.000Z",
        "DeviceName": "FW-DMZ-01",
        "Action": "allow",
        "SourceIP": backup_ip,
        "DestinationIP": backup_dest_ip,
        "DestinationPort": 443,
        "Protocol": "TCP",
        "DestinationHost": "dr-vault-approved.example.invalid",
        "SentBytes": 230686720,
        "ReceivedBytes": 18200,
        "PolicyName": "Approved-DR-Backup",
    })
    events.append({
        "Table": "DeviceProcessEvents",
        "Timestamp": "2026-12-27T13:57:40.000Z",
        "DeviceName": backup_host,
        "DeviceId": dev_id(backup_host),
        "AccountName": "devops.ci",
        "InitiatingProcessFileName": "taskeng.exe",
        "FileName": "7z.exe",
        "FolderPath": r"C:\Program Files\7-Zip",
        "ProcessCommandLine": r"7z.exe a C:\Backups\nightly.7z D:\AppReleases\*",
        "ProcessIntegrityLevel": "High",
        "SHA256": h_sha256("7z.exe"),
        "MD5": h_md5("7z.exe"),
    })

    # =======================================================================
    # 3. DNS Noise (~450 rows) + EDR / File / Auth Noise (~1,050 rows)
    # =======================================================================
    for i in range(450):
        events.append({
            "Table": "DnsLogs",
            "Timestamp": iso_z(rand_time(base, 480)),
            "DeviceName": RNG.choice([web_host, jump_host, db_host, backup_host]),
            "ClientIP": RNG.choice([web_ip, jump_ip, db_ip, backup_ip]),
            "QueryName": RNG.choice(["payment-api.example.invalid", "shipping-api.example.invalid", "updates.example.invalid", "corp-dc.example.invalid", "dr-vault-approved.example.invalid"]),
            "QueryType": "A",
            "ResponseCode": "NOERROR",
            "ResolvedIP": RNG.choice(["198.51.100.5", "198.51.100.6", "10.30.1.10", backup_dest_ip]),
        })

    for i in range(650):
        h = RNG.choice([web_host, jump_host, db_host, backup_host])
        p, c, cmd = RNG.choice([
            ("services.exe", "w3wp.exe", r"c:\windows\system32\inetsrv\w3wp.exe -ap EcomPortal"),
            ("services.exe", "svchost.exe", "svchost.exe -k netsvcs"),
            ("services.exe", "MsMpEng.exe", "MsMpEng.exe"),
            ("services.exe", "sqlservr.exe", r"C:\Program Files\Microsoft SQL Server\sqlservr.exe"),
            ("svchost.exe", "taskhostw.exe", "taskhostw.exe"),
            ("w3wp.exe", "csc.exe", r"C:\Windows\Microsoft.NET\Framework64\csc.exe /noconfig"),
            ("services.exe", "tomcat9.exe", r"C:\Tomcat9\bin\tomcat9.exe //RS//EcomApi"),
        ])
        events.append({
            "Table": "DeviceProcessEvents",
            "Timestamp": iso_z(rand_time(base, 480)),
            "DeviceName": h,
            "DeviceId": dev_id(h),
            "AccountName": "IIS APPPOOL\\EcomPortal" if c == "w3wp.exe" else "SYSTEM",
            "InitiatingProcessFileName": p,
            "FileName": c,
            "FolderPath": r"C:\Windows\System32",
            "ProcessCommandLine": cmd,
            "ProcessIntegrityLevel": "System" if c in ("svchost.exe", "MsMpEng.exe") else "Medium",
            "SHA256": h_sha256(f"v4-proc-{c}-{i%12}"),
            "MD5": h_md5(f"v4-proc-{c}-{i%12}"),
        })

    for i in range(220):
        events.append({
            "Table": "DeviceFileEvents",
            "Timestamp": iso_z(rand_time(base, 480)),
            "DeviceName": web_host,
            "RequestAccountName": "IIS APPPOOL\\EcomPortal",
            "ActionType": "FileCreated",
            "InitiatingProcessFileName": "w3wp.exe",
            "FileName": f"catalog_{i}.jpg",
            "FolderPath": r"C:\inetpub\wwwroot\uploads",
            "FileSize": RNG.randint(15000, 350000),
            "ContentType": "image/jpeg",
            "SHA256": h_sha256(f"v4-img-{i}"),
        })

    for i in range(180):
        events.append({
            "Table": "AuthLogs",
            "Timestamp": iso_z(rand_time(base, 480)),
            "DeviceName": RNG.choice([web_host, jump_host, db_host]),
            "AccountName": RNG.choice(["it.admin", "devops.ci", "svc_ecom_db", "svc_backup"]),
            "SourceIP": RNG.choice(["10.30.1.50", web_ip]),
            "LogonType": "Network" if i % 3 else "RDP",
            "Result": "Success" if i % 12 != 0 else "Failed",
            "AuthPackage": "Kerberos",
        })

    # =======================================================================
    # 4. REAL HARD MULTI-STAGE CVE ATTACK ("Operation Glass Shell")
    # =======================================================================
    attack = [
        # Stage 1: WAF flags & ALLOWS (monitor mode!) CVE-2025-24813-style partial PUT session write anomaly
        {
            "Table": "WafLogs",
            "Timestamp": "2026-12-27T14:03:12.000Z",
            "DeviceName": "WAF-EDGE-01",
            "Action": "allow_monitor",
            "RuleId": "WAF-CVE-2025-24813",
            "CveRef": "CVE-2025-24813",
            "ClientIP": attacker_ip_1,
            "Host": "shop.example.invalid",
            "UriPath": "/api/session/partial",
            "Severity": "critical",
            "Signature": "Anomalous partial PUT session persistence header pattern (monitor mode - NOT blocked)",
        },
        {
            "Table": "WebServerLogs",
            "Timestamp": "2026-12-27T14:03:12.100Z",
            "DeviceName": web_host,
            "ServerIP": web_ip,
            "ClientIP": attacker_ip_1,
            "Method": "PUT",
            "UriPath": "/api/session/partial",
            "UriQuery": "ref=sess_9042",
            "StatusCode": 204,
            "UserAgent": "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/130.0",
            "ContentType": "application/octet-stream",
            "RequestBytes": 14820,
            "ResponseBytes": 0,
            "TimeTakenMs": 52,
            "Username": "-",
        },
        # Stage 2: Second attacker IP drops webshell via spoofed Content-Type (IP rotation!)
        {
            "Table": "WebServerLogs",
            "Timestamp": "2026-12-27T14:04:01.000Z",
            "DeviceName": web_host,
            "ServerIP": web_ip,
            "ClientIP": attacker_ip_2,
            "Method": "POST",
            "UriPath": "/api/v2/media",
            "UriQuery": f"target={shell_name}",
            "StatusCode": 201,
            "UserAgent": "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/130.0",
            "ContentType": "image/jpeg",
            "RequestBytes": 11204,
            "ResponseBytes": 195,
            "TimeTakenMs": 61,
            "Username": "-",
        },
        {
            "Table": "DeviceFileEvents",
            "Timestamp": "2026-12-27T14:04:01.350Z",
            "DeviceName": web_host,
            "RequestAccountName": "IIS APPPOOL\\EcomPortal",
            "ActionType": "FileCreated",
            "InitiatingProcessFileName": "w3wp.exe",
            "FileName": shell_name,
            "FolderPath": r"C:\inetpub\wwwroot\uploads",
            "FileSize": 10720,
            "ContentType": "image/jpeg",
            "SHA256": shell_sha,
        },
        # Stage 3: Webshell execution + Base64-encoded PowerShell staging note
        {
            "Table": "WebServerLogs",
            "Timestamp": "2026-12-27T14:04:40.000Z",
            "DeviceName": web_host,
            "ServerIP": web_ip,
            "ClientIP": attacker_ip_2,
            "Method": "GET",
            "UriPath": f"/uploads/{shell_name}",
            "UriQuery": "op=diag",
            "StatusCode": 200,
            "UserAgent": "curl/8.6.0",
            "ContentType": "text/plain",
            "RequestBytes": 210,
            "ResponseBytes": 640,
            "TimeTakenMs": 45,
            "Username": "-",
        },
        {
            "Table": "DeviceProcessEvents",
            "Timestamp": "2026-12-27T14:04:40.300Z",
            "DeviceName": web_host,
            "DeviceId": dev_id(web_host),
            "AccountName": "IIS APPPOOL\\EcomPortal",
            "InitiatingProcessFileName": "w3wp.exe",
            "FileName": "powershell.exe",
            "FolderPath": r"C:\Windows\System32\WindowsPowerShell\v1.0",
            "ProcessCommandLine": f"powershell.exe -w hidden -NoProfile -enc {b64_payload}",
            "ProcessIntegrityLevel": "Medium",
            "SHA256": h_sha256("powershell.exe"),
            "MD5": h_md5("powershell.exe"),
        },
        # Stage 4: DNS lookup + dropped payload
        {
            "Table": "DnsLogs",
            "Timestamp": "2026-12-27T14:04:45.000Z",
            "DeviceName": web_host,
            "ClientIP": web_ip,
            "QueryName": exfil_domain,
            "QueryType": "A",
            "ResponseCode": "NOERROR",
            "ResolvedIP": exfil_ip,
        },
        {
            "Table": "DeviceFileEvents",
            "Timestamp": "2026-12-27T14:04:48.000Z",
            "DeviceName": web_host,
            "RequestAccountName": "IIS APPPOOL\\EcomPortal",
            "ActionType": "FileCreated",
            "InitiatingProcessFileName": "powershell.exe",
            "FileName": payload_name,
            "FolderPath": r"C:\ProgramData\SysCache",
            "FileSize": 298496,
            "ContentType": "application/octet-stream",
            "SHA256": payload_sha,
        },
        # Stage 5: Defender exclusion tampering & malicious Service persistence
        {
            "Table": "DeviceProcessEvents",
            "Timestamp": "2026-12-27T14:05:30.000Z",
            "DeviceName": web_host,
            "DeviceId": dev_id(web_host),
            "AccountName": "svc_ecom_ops",
            "InitiatingProcessFileName": "powershell.exe",
            "FileName": "powershell.exe",
            "FolderPath": r"C:\Windows\System32\WindowsPowerShell\v1.0",
            "ProcessCommandLine": r"powershell.exe -Command Add-MpPreference -ExclusionPath C:\ProgramData\SysCache",
            "ProcessIntegrityLevel": "High",
            "SHA256": h_sha256("powershell.exe"),
            "MD5": h_md5("powershell.exe"),
        },
        {
            "Table": "DeviceProcessEvents",
            "Timestamp": "2026-12-27T14:06:10.000Z",
            "DeviceName": web_host,
            "DeviceId": dev_id(web_host),
            "AccountName": "svc_ecom_ops",
            "InitiatingProcessFileName": "cmd.exe",
            "FileName": "sc.exe",
            "FolderPath": r"C:\Windows\System32",
            "ProcessCommandLine": rf'sc.exe create WinMetricsSync binPath= "C:\ProgramData\SysCache\{payload_name}" start= auto',
            "ProcessIntegrityLevel": "High",
            "SHA256": h_sha256("sc.exe"),
            "MD5": h_md5("sc.exe"),
        },
        # Stage 6: 3-Hop Lateral Pivot: SRV-ECOM-WEB01 -> SRV-JUMP-02 -> SRV-ECOM-DB01!
        {
            "Table": "AuthLogs",
            "Timestamp": "2026-12-27T14:08:02.000Z",
            "DeviceName": jump_host,
            "AccountName": "svc_ecom_ops",
            "SourceIP": web_ip,
            "LogonType": "RDP",
            "Result": "Success",
            "AuthPackage": "NTLM",
        },
        {
            "Table": "AuthLogs",
            "Timestamp": "2026-12-27T14:09:41.000Z",
            "DeviceName": db_host,
            "AccountName": "svc_ecom_ops",
            "SourceIP": jump_ip,
            "LogonType": "Network",
            "Result": "Success",
            "AuthPackage": "NTLM",
        },
        # Stage 7: Bulk SQL DB pull from SRV-JUMP-02 -> SRV-ECOM-DB01 (680 MB)
        {
            "Table": "FirewallLogs",
            "Timestamp": "2026-12-27T14:11:18.000Z",
            "DeviceName": "FW-DMZ-01",
            "Action": "allow",
            "SourceIP": jump_ip,
            "DestinationIP": db_ip,
            "DestinationPort": 1433,
            "Protocol": "TCP",
            "DestinationHost": db_host,
            "SentBytes": 21500,
            "ReceivedBytes": 680200000,
            "PolicyName": "DMZ-to-Internal-App",
        },
        # Stage 8: Stage & archive on SRV-ECOM-WEB01
        {
            "Table": "DeviceProcessEvents",
            "Timestamp": "2026-12-27T14:13:05.000Z",
            "DeviceName": web_host,
            "DeviceId": dev_id(web_host),
            "AccountName": "svc_ecom_ops",
            "InitiatingProcessFileName": payload_name,
            "FileName": "7z.exe",
            "FolderPath": r"C:\Program Files\7-Zip",
            "ProcessCommandLine": r"7z.exe a C:\ProgramData\SysCache\cust_orders_q4.7z C:\ProgramData\SysCache\db_stage\*",
            "ProcessIntegrityLevel": "High",
            "SHA256": h_sha256("7z.exe"),
            "MD5": h_md5("7z.exe"),
        },
        # Stage 9: Covert Log Clearing (Application + System)
        {
            "Table": "DeviceProcessEvents",
            "Timestamp": "2026-12-27T14:28:11.000Z",
            "DeviceName": web_host,
            "DeviceId": dev_id(web_host),
            "AccountName": "svc_ecom_ops",
            "InitiatingProcessFileName": "cmd.exe",
            "FileName": "wevtutil.exe",
            "FolderPath": r"C:\Windows\System32",
            "ProcessCommandLine": "wevtutil.exe cl Application",
            "ProcessIntegrityLevel": "High",
            "SHA256": h_sha256("wevtutil.exe"),
            "MD5": h_md5("wevtutil.exe"),
        },
    ]

    # Stage 10: CHUNKED EXFILTRATION — 12 chunks x ~38 MB = ~455 MB total to 203.0.113.215:8443!
    # Every single chunk is smaller than the legitimate 220 MB DevOps backup decoy!
    chunk_sizes = [
        38100000, 39200000, 37500000, 38900000, 40100000, 36800000,
        37900000, 38400000, 39500000, 36200000, 37700000, 34900000,
    ]
    for idx, sz in enumerate(chunk_sizes):
        attack.append({
            "Table": "FirewallLogs",
            "Timestamp": iso_z(dt.datetime(2026, 12, 27, 14, 15, 0, tzinfo=dt.timezone.utc) + dt.timedelta(minutes=idx)),
            "DeviceName": "FW-DMZ-01",
            "Action": "allow",
            "SourceIP": web_ip,
            "DestinationIP": exfil_ip,
            "DestinationPort": 8443,
            "Protocol": "TCP",
            "DestinationHost": exfil_domain,
            "SentBytes": sz,
            "ReceivedBytes": 4200,
            "PolicyName": "DMZ-Standard-Egress",
        })

    # DNS Tunneling burst: 18 long subdomain queries to tunnel.example.invalid
    for k in range(18):
        label = hashlib.md5(f"chunk-{k}".encode()).hexdigest() + hashlib.md5(f"part-{k}".encode()).hexdigest()[:16]
        attack.append({
            "Table": "DnsLogs",
            "Timestamp": iso_z(dt.datetime(2026, 12, 27, 14, 16, 0, tzinfo=dt.timezone.utc) + dt.timedelta(seconds=k * 10)),
            "DeviceName": web_host,
            "ClientIP": web_ip,
            "QueryName": f"{label}.exf-dns.example.invalid",
            "QueryType": "TXT",
            "ResponseCode": "NOERROR",
            "ResolvedIP": exfil_ip,
        })

    events.extend(attack)
    events.sort(key=lambda e: e["Timestamp"])
    (DATA_DIR / "web_logs.json").write_text(json.dumps(events, ensure_ascii=False), encoding="utf-8")
    print(f"Rebuilt Web Lab (Expert/Hard): {len(events)} events")
    print(f"  Total chunked exfil SentBytes = {sum(chunk_sizes)} bytes (~{sum(chunk_sizes)/1048576:.1f} MB)")
    print(f"  Base64 note = {decoded_note}")
    print(f"  b64_payload = {b64_payload}")
    print(f"  payload_sha = {payload_sha}")


if __name__ == "__main__":
    main()
