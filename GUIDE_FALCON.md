# Lab 2 Walkthrough — CrowdStrike Falcon (Event Search)

## Scenario: **Operation Iron Vault**
- **Dataset Size:** `3,145` raw Falcon events across 16 endpoints (web, app, DC, SQL, jump host, and scanners).
- **Event Types (11):** `ProcessRollup2` · `NetworkConnectIP4` · `DnsRequest` · `FileWritten` · `ScheduledTaskRegistered` · `RegGenericValueUpdate` · `LsassHandleOpen` · `UserLogonFailed` · `UserLogon` · **`ServiceInstalled`** · **`DetectionSummaryEvent`**
- **Challenges:** `14` (`cs-1` through `cs-14`)

---

## Full Attack Chain
1. **`11:05Z–11:08:40Z` — Password Spraying → Success:**  
   External IP **`192.0.2.88`** failed against 10 accounts (`emp01`–`emp10`) before successfully authenticating as **`svc_app`**.
2. **`11:12:04Z–11:12:14Z` — IIS Webshell Execution:**  
   On **`SRV-WEB-02`**, **`w3wp.exe`** spawned `cmd.exe` and `powershell.exe -w hidden`, resolved **`vault-cdn.example.invalid`**, and dropped **`svc_check.exe`** (`98799f05e93f...`) into `C:\Windows\Temp`.
3. **`11:13:02Z` — Persistence:**  
   Scheduled Task **`\CoreUpdater`** registered to run `svc_check.exe --daemon`. Registry Run key **`IronVaultAgent`** was also written on `SRV-APP-04`.
4. **`11:14:05Z–11:14:40Z` — AD Discovery:**  
   `svc_check.exe` executed `whoami`, `nltest`, `net`, and `dsquery`.
5. **`11:16:08Z` — LSASS Credential Access:**  
   Among benign `CSFalconService.exe`, `MsMpEng.exe`, and `svchost.exe` noise, **`svc_check.exe`** opened a handle to `lsass.exe` using `comsvcs.dll MiniDump` arguments.
6. **`11:18:30Z` & `11:19:44Z` — Lateral Movement & Remote Service (`ServiceInstalled`):**  
   `sc.exe` created remote service **`IronSync`** on **`SRV-APP-04`** over `ADMIN$` (`UserName != "SYSTEM"`).
7. **`11:16:09Z` & `11:22:12Z` — Detection Alerts (`DetectionSummaryEvent`):**  
   Falcon raised a `Critical` alert for `svc_check.exe` (LSASS memory read) and a `High` alert for `wevtutil.exe` — both in **`Detect-Only`** mode (NOT killed/blocked by policy!).
8. **`11:13Z–11:36Z` — C2 Beaconing:**  
   **24 periodic connections** (~60s interval) from `SRV-WEB-02` to **`203.0.113.55:8443`**.
9. **`11:22:11Z` — Defense Evasion:**  
   `wevtutil.exe cl Security` cleared the Security event log on **`SRV-APP-04`**.

---

## Practice Falcon Event Search Queries (Classic `.fql`)
```text
// 1) Count events by type
*
| stats count as Events by event_simpleName
| sort - Events

// 2) Detect password spray -> successful login
event_simpleName IN (UserLogonFailed, UserLogon)
| stats count(eval(Result="failure")) as Fails dc(eval(if(Result="failure", UserName, null()))) as FailedUsers values(eval(if(Result="success", UserName, null()))) as SucceededUsers by RemoteAddressIP4
| where Fails >= 5
| sort - Fails

// 3) Isolate suspicious LSASS access from EDR noise
event_simpleName=LsassHandleOpen
| where NOT match(SourceProcessName, "(?i)^(CSFalconService|MsMpEng|svchost)\.exe$")
| table _time, ComputerName, UserName, SourceProcessName, CommandLine

// 4) Spot rare outbound C2 beaconing
event_simpleName=NetworkConnectIP4
| where NOT cidrmatch("10.0.0.0/8", RemoteAddressIP4)
| eventstats dc(ComputerName) as HostCount by RemoteAddressIP4
| where HostCount <= 2
| stats count as ConnCount values(ContextBaseFileName) as Procs by ComputerName, RemoteAddressIP4, RemotePort, HostCount
| where ConnCount >= 15
| sort - ConnCount

// 5) Audit non-SYSTEM installed services
event_simpleName=ServiceInstalled
| where UserName!="SYSTEM"
| table _time, ComputerName, UserName, ServiceDisplayName, ServiceImagePath

// 6) Review High/Critical detection summaries
event_simpleName=DetectionSummaryEvent
| where SeverityName IN ("High", "Critical")
| table _time, ComputerName, SeverityName, DetectName, FileName, PatternDispositionDescription
```
