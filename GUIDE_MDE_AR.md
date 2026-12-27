# دليل اللاب الأول (بالعربي) — Microsoft Defender for Endpoint (KQL)

## اسم السيناريو: **Operation Silent Click**
- **حجم الداتا:** `2,202` لوج خام (ضوضاء يومية واقعية على 18 جهاز + قصة اختراق كاملة + تمويه مسافر طبيعي `omar.adel` من `AE`!).
- **الجداول المتاحة:** `DeviceProcessEvents` · `DeviceNetworkEvents` · `DeviceFileEvents` · `DeviceRegistryEvents` · `DeviceEvents` · `SigninLogs` · `AuditLogs` · `CloudAppEvents`

---

## قصة الهجوم الكاملة (من البداية للنهاية)
1. **`09:42:18Z` — Initial Execution (ClickFix):**  
   على جهاز `WS-FIN-014` (`sara.hassan`)، فتحت `explorer.exe` أمر `powershell.exe -w hidden` سحب سكريبت خارجي من `https://verify-docs.example.invalid/stage/check.ps1` (`203.0.113.77`).
   *(ملحوظة تمويه: فيه حدث تاني على `WS-IT-007` لـ `kareem.nabil` بيشغّل `PatchCheck.ps1` — ده طبيعي IT admin مش هجوم!)*
2. **`09:42:25Z` — Staging:**  
   اتنزل ملف `inv_helper.ps1` جوه `C:\Users\sara.hassan\AppData\Local\Temp`.
3. **`09:43:10Z` & `09:43:18Z` — Persistence:**  
   - اتعمل Scheduled Task باسم **`\FinanceSyncUpdate`** بتتكرر كل 30 دقيقة.
   - اتضاف مفتاح في `HKCU\...\CurrentVersion\Run` باسم `FinanceSyncHelper`.
4. **`09:44:02Z–09:44:25Z` — AD Discovery Burst:**  
   PowerShell شغّلت **4 أدوات استطلاع مختلفة** في 23 ثانية: `whoami.exe`, `nltest.exe`, `net.exe`, `dsquery.exe`.
5. **`09:48:00Z–09:49:14Z` — Staging & Exfiltration:**  
   ضغط ملفات `Payroll` بـ `7z.exe` في `C:\Users\Public\fin_q4_bundle.7z` وبعدها رفعها بـ **`rclone.exe`** لـ `203.0.113.91` (`drop-box.example.invalid`).
6. **`09:51Z–09:52:45Z` — Cloud Pivot (MFA Push Fatigue):**  
   من IP خارجي **`203.0.113.150`** في ألمانيا (**`DE`**)، اتبعتت 6 محاولات MFA فاشلة (`ResultType == "500121"`) وبعدها دخول ناجح (`0`).
7. **`09:54:12Z–09:55:04Z` — Cloud Persistence:**  
   - موافقة OAuth لتطبيق خارجي **`DocsSyncPro-External`** بصلاحيات `Mail.Read, Files.ReadWrite.All, offline_access`.
   - إنشاء Inbox Rule باسم `ArchiveInvoices` بتحوّل الإيميلات بره وتخبيها في `RSS Subscriptions`.
8. **`09:56Z` — Bulk SharePoint Download:**  
   تحميل 14 ملف `Payroll_Confidential_XX.xlsx` من ألمانيا.

---

## أوامر KQL تقدر تتمرّن بيها في اللاب
```kusto
// 1) شوف حجم كل جدول
AllEvents
| summarize Events = count() by Table
| order by Events desc

// 2) اصطاد الـ ClickFix بدون ضوضاء الـ IT
DeviceProcessEvents
| where InitiatingProcessFileName =~ "explorer.exe"
| where FileName =~ "powershell.exe" and ProcessCommandLine has "hidden"
| project Timestamp, DeviceName, AccountName, ProcessCommandLine

// 3) اعمل Pivot على محاولات الدخول خارج مصر
SigninLogs
| where Country != "EG"
| summarize Total = count(), Codes = make_set(ResultType) by IPAddress, Country, UserPrincipalName

// 4) شوف الـ Bulk Download في SharePoint
CloudAppEvents
| where Application == "Microsoft SharePoint Online" and CountryCode != "EG"
| project Timestamp, AccountId, IPAddress, Target
```
