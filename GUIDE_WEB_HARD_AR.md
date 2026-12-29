# دليل اللاب التالت (Expert / Hard — بالعربي) — *Operation Glass Shell*

## مستوى الصعوبة: **Expert / Hard**
- **حجم الداتا:** **`7,222` لوج خام** عبر **10 جداول** (`WafLogs`, `WebServerLogs`, `FirewallLogs`, `DnsLogs`, **`ProxyLogs`**, **`DatabaseAuditLogs`**, **`CloudStorageLogs`**, `DeviceProcessEvents`, `DeviceFileEvents`, `AuthLogs`).
- **4 فخوخ (Red Herrings) متعمدة:**
  1. **`198.51.100.144` (`Nikto/2.5.0`)**: 150 طلب فاشل (`403`/`404`).
  2. **`198.51.100.201` (`nuclei/3.3.2`)**: 120 فحص CVE عشوائي (`CVE-2023-34362`, `CVE-2024-4577`, `CVE-2024-21626`, `CVE-2023-4966`) — **كلهم `block` في الـ WAF!**
  3. **`10.30.1.99` (`UptimeRobot-Internal`)**: 96 فحص `/health`.
  4. **`WS-DEVOPS-01` (`devops.ci`)**: ملف `nightly.7z` + رفع **220 MB** لـ `198.51.100.250` (`PolicyName: Approved-DR-Backup`)! — بيخدع أي حد يعمل `order by SentBytes desc` من غير ما يعمل `sum(SentBytes)`!

---

## ملخص القصة الحقيقية (**22 تحدي**)
1. **Monitor-mode CVE bypass (`CVE-2025-24813`):** المهاجم `203.0.113.210` عدّى من `WAF-EDGE-01` لأن القاعدة كانت على `allow_monitor`!
2. **تدوير الـ IP:** `203.0.113.219` (بنفس الـ User-Agent `Firefox/130.0`) رفع **`cache_handler.aspx`** بنوع مزوّر `image/jpeg` (`HTTP 201`).
3. **أمر PowerShell مشفّر Base64 (UTF-16LE):** يفكّه يطلع: `STAGE_HOST=telemetry-sync.example.invalid;FILE=metrics_agent.exe;TARGET=C:\ProgramData\SysCache`.
4. **Proxy Staging (`ProxyLogs`):** 3 طلبات **`TCP_TUNNELED`** من `SRV-ECOM-WEB01` لـ **`telemetry-sync.example.invalid`** بـ User-Agent **`SyncAgentFetcher/2.1`**.
5. **Defender Exclusion + Service:** استثناء `C:\ProgramData\SysCache` وإنشاء **`WinMetricsSync`**.
6. **3-Hop Pivot + SQL Brute Force (`DatabaseAuditLogs`):** `SRV-ECOM-WEB01` → **`SRV-JUMP-02` (RDP / NTLM)** → `SRV-ECOM-DB01` بحساب **`svc_ecom_ops`** بعد **7 محاولات SQL فاشلة**، وسحب **`482,910` صف** من جدول **`customer_orders_pii`**.
7. **S3 Bucket Enum & Exfil (`CloudStorageLogs`):** 6 محاولات `ListBucket` مرفوضة (`403 AccessDenied`) على `ecom-finance-exports` من `203.0.113.219`، ثم رفع **`sync/q4_orders_bundle_enc.7z`** (`455,200,000` بايت) إلى `ext-drop-staging`.
8. **سحب 680 MB من SQL** (`1433`) وضغط **`cust_orders_q4.7z`**.
9. **تسريب مقسّم (Chunked Exfiltration):** **12 دفعة × ~38 MB = `455,200,000` بايت** لـ `203.0.113.215:8443`!
10. **DNS TXT Tunneling:** **18 استعلام** بسوبدومين طويل عشوائي على **`exf-dns.example.invalid`**.
11. **مسح `Application` Event Log** بـ `wevtutil.exe cl Application`.

---

## أوامر KQL إضافية للـ Schemas الجديدة
```kusto
// 1) Proxy TCP_TUNNELED staging
ProxyLogs
| where Action == "TCP_TUNNELED"
| project Timestamp, SourceHost, DestinationHost, UrlPath, UserAgent, ReceivedBytes

// 2) SQL brute force & PII bulk read
DatabaseAuditLogs
| where Status == "Failed" or RowsReturned > 1000
| project Timestamp, AccountName, ClientHost, ObjectName, RowsReturned, Status

// 3) S3 enumeration (403) & suspicious uploads
CloudStorageLogs
| where HttpStatus == 403 or (Operation == "PutObject" and AccountName != "devops.ci")
| project Timestamp, BucketName, Operation, ObjectKey, AccountName, SourceIP, BytesTransferred
```
