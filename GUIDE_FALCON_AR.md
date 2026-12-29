# دليل اللاب التاني (بالعربي) — CrowdStrike Falcon (Event Search)

## اسم السيناريو: **Operation Iron Vault**
- **حجم الداتا:** `3,145` لوج خام من Falcon عبر 16 جهاز (منها سيرفرات ويب وتطبيقات و DC و SQL و Jump Box و Scanner!).
- **أنواع الأحداث المتاحة (11 نوع):** `ProcessRollup2` · `NetworkConnectIP4` · `DnsRequest` · `FileWritten` · `ScheduledTaskRegistered` · `RegGenericValueUpdate` · `LsassHandleOpen` · `UserLogonFailed` · `UserLogon` · **`ServiceInstalled`** · **`DetectionSummaryEvent`**

---

## قصة الهجوم الكاملة (من البداية للنهاية)
1. **`11:05Z–11:08:40Z` — Password Spraying → Success:**  
   الـ IP **`192.0.2.88`** فشل على 10 يوزرات (`emp01`–`emp10`) وبعدها نجح يدخل بحساب **`svc_app`**.
2. **`11:12:04Z–11:12:14Z` — IIS Webshell Execution:**  
   على سيرفر الويب **`SRV-WEB-02`**، عملية **`w3wp.exe`** شغّلت `cmd.exe` ثم `powershell.exe -w hidden` ونزّلت ملف **`svc_check.exe`** (`98799f05e93f...`) جوه `C:\Windows\Temp`.
3. **`11:13:02Z` — Persistence:**  
   تسجيل Scheduled Task باسم **`\CoreUpdater`** بتشغّل `svc_check.exe --daemon`.
4. **`11:14:05Z–11:14:40Z` — AD Discovery:**  
   `svc_check.exe` شغّلت `whoami`, `nltest`, `net`, `dsquery`.
5. **`11:16:08Z` — LSASS Credential Access:**  
   وسط ضوضاء `CSFalconService.exe` و `MsMpEng.exe` و `svchost.exe` الطبيعية، **`svc_check.exe`** فتحت handle على `lsass.exe` بأمر `comsvcs.dll MiniDump`!
6. **`11:18:30Z` & `11:19:44Z` — Lateral Movement & Service Persistence (`ServiceInstalled`):**  
   `sc.exe` عملت خدمة عن بُعد باسم **`IronSync`** على السيرفر الداخلي **`SRV-APP-04`** عبر `ADMIN$` (`UserName != "SYSTEM"`).
7. **`11:16:09Z` & `11:22:12Z` — Detection Alerts (`DetectionSummaryEvent`):**  
   تنبيه `Critical` لـ `svc_check.exe` (LSASS read) وتنبيه `High` لـ `wevtutil.exe` — الاتنين **`Detect-Only`** (يعني Falcon ما عملش Kill/Block ومحتاجين Containment يدوي!).
8. **`11:13Z–11:36Z` — C2 Beaconing:**  
   **24 اتصال دوري** كل ~60 ثانية من `SRV-WEB-02` لـ **`203.0.113.55:8443`**.
9. **`11:22:11Z` — Defense Evasion:**  
   تنفيذ `wevtutil.exe cl Security` على **`SRV-APP-04`** لمسح آثار التحرك الجانبي.

---

## أوامر Falcon Event Search تقدر تتمرّن بيها في اللاب
```text
// 1) إحصائية سريعة بكل أنواع الأحداث
*
| stats count as Events by event_simpleName
| sort - Events

// 2) كشف الـ Password Spraying -> Success
event_simpleName IN (UserLogonFailed, UserLogon)
| stats count(eval(Result="failure")) as Fails dc(eval(if(Result="failure", UserName, null()))) as FailedUsers values(eval(if(Result="success", UserName, null()))) as SucceededUsers by RemoteAddressIP4
| where Fails >= 5
| sort - Fails

// 3) اصطياد الـ LSASS Access الخبيث وسط ضوضاء الـ EDR
event_simpleName=LsassHandleOpen
| where NOT match(SourceProcessName, "(?i)^(CSFalconService|MsMpEng|svchost)\.exe$")
| table _time, ComputerName, UserName, SourceProcessName, CommandLine

// 4) كشف الـ Beaconing النادر
event_simpleName=NetworkConnectIP4
| where NOT cidrmatch("10.0.0.0/8", RemoteAddressIP4)
| eventstats dc(ComputerName) as HostCount by RemoteAddressIP4
| where HostCount <= 2
| stats count as ConnCount values(ContextBaseFileName) as Procs by ComputerName, RemoteAddressIP4, RemotePort, HostCount
| where ConnCount >= 15
| sort - ConnCount

// 5) كشف الخدمات غير النظامية الجديدة (ServiceInstalled)
event_simpleName=ServiceInstalled
| where UserName!="SYSTEM"
| table _time, ComputerName, UserName, ServiceDisplayName, ServiceImagePath

// 6) مراجعة التنبيهات الحرجة (DetectionSummaryEvent)
event_simpleName=DetectionSummaryEvent
| where SeverityName IN ("High", "Critical")
| table _time, ComputerName, SeverityName, DetectName, FileName, PatternDispositionDescription
```
