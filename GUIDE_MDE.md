# Lab 1 Walkthrough — Microsoft Defender for Endpoint (KQL)

## Scenario: **Operation Silent Click**
- **Dataset Size:** `3,457` raw events (realistic enterprise noise across 18 hosts + full attack chain + legitimate traveler decoy `omar.adel` from `AE`).
- **Tables (10):** `DeviceProcessEvents` · `DeviceNetworkEvents` · `DeviceFileEvents` · `DeviceRegistryEvents` · `DeviceEvents` · `SigninLogs` · `AuditLogs` · `CloudAppEvents` · **`EmailEvents`** · **`DeviceLogonEvents`**
- **Challenges:** `14` (`mde-1` through `mde-14`)

---

## Full Attack Chain
0. **`09:38:12Z–09:38:15Z` — Phishing Delivery (`EmailEvents`):**  
   A ClickFix lure from `docs-verify@notice-mail.example.invalid` landed in the **Inbox** of **3 users** (`sara.hassan`, `omar.adel`, `nadia.kamal`) despite `SPF=fail; DKIM=none; DMARC=fail`.
1. **`09:42:18Z` — Initial Execution (ClickFix):**  
   On `WS-FIN-014` (`sara.hassan`), `explorer.exe` spawned `powershell.exe -w hidden` fetching an external script from `https://verify-docs.example.invalid/stage/check.ps1` (`203.0.113.77`).
   *(Decoy note: `WS-IT-007` / `kareem.nabil` ran `PatchCheck.ps1` — benign IT administration!)*
2. **`09:42:25Z` — Staging:**  
   `inv_helper.ps1` was dropped into `C:\Users\sara.hassan\AppData\Local\Temp`.
3. **`09:43:10Z` & `09:43:18Z` — Persistence:**  
   - Scheduled Task **`\FinanceSyncUpdate`** registered to run every 30 minutes.
   - Registry Run key added under `HKCU\...\CurrentVersion\Run` named **`FinanceSyncHelper`**.
4. **`09:44:02Z–09:44:25Z` — AD Discovery Burst:**  
   PowerShell executed **4 distinct discovery binaries** in 23 seconds: `whoami.exe`, `nltest.exe`, `net.exe`, and `dsquery.exe`.
5. **`09:46:11Z–09:46:18Z` — Lateral Network Logon (`DeviceLogonEvents`):**  
   Two `NTLM` `Network` logons from `WS-FIN-014` (`10.10.20.44`) hit **`SRV-FILE-01`** as `sara.hassan`.
6. **`09:48:00Z–09:49:14Z` — Staging & Exfiltration:**  
   Payroll files archived via `7z.exe` into `C:\Users\Public\fin_q4_bundle.7z`, then uploaded via **`rclone.exe`** to `203.0.113.91` (`drop-box.example.invalid`).
7. **`09:51Z–09:52:45Z` — Cloud Pivot (MFA Push Fatigue):**  
   From **`203.0.113.150`** (**`DE`**), 6 failed MFA attempts (`ResultType == "500121"`) were followed by a successful sign-in (`0`).
8. **`09:54:12Z–09:55:04Z` — Cloud Persistence:**  
   - OAuth consent granted to external app **`DocsSyncPro-External`** (`Mail.Read, Files.ReadWrite.All, offline_access`).
   - Inbox rule `ArchiveInvoices` created forwarding mail to `billing-audit@ext-mail.example.invalid` and hiding copies in `RSS Subscriptions`.
9. **`09:56Z` — Bulk SharePoint Download:**  
   14 `Payroll_Confidential_XX.xlsx` files downloaded from Germany (`DE`).

---

## Practice KQL Queries
```kusto
// 1) Row counts per table
AllEvents
| summarize Events = count() by Table
| order by Events desc

// 2) Catch ClickFix execution while filtering benign IT activity
DeviceProcessEvents
| where InitiatingProcessFileName =~ "explorer.exe"
| where FileName =~ "powershell.exe" and ProcessCommandLine has "hidden"
| project Timestamp, DeviceName, AccountName, ProcessCommandLine

// 3) Scope phishing campaign recipients
EmailEvents
| where DeliveryAction == "Delivered" and AuthenticationDetails contains "DMARC=fail"
| summarize Victims = dcount(RecipientEmailAddress), Users = make_set(RecipientEmailAddress) by SenderFromAddress

// 4) Detect lateral NTLM network logon
DeviceLogonEvents
| where RemoteIP == "10.10.20.44" and Protocol == "NTLM"
| project Timestamp, DeviceName, AccountName, LogonType, Protocol, RemoteDeviceName

// 5) Pivot on non-EG sign-ins
SigninLogs
| where Country != "EG"
| summarize Total = count(), Codes = make_set(ResultType) by IPAddress, Country, UserPrincipalName

// 6) Identify SharePoint bulk downloads
CloudAppEvents
| where Application == "Microsoft SharePoint Online" and CountryCode != "EG"
| project Timestamp, AccountId, IPAddress, Target
```
