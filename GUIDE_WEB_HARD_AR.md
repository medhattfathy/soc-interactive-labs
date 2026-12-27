# دليل اللاب التالت (Expert / Hard — بالعربي) — *Operation Glass Shell*

## مستوى الصعوبة: **Expert / Hard**
- **حجم الداتا:** **`4,823` لوج خام** عبر **7 جداول** (`WafLogs`, `WebServerLogs`, `FirewallLogs`, `DnsLogs`, `DeviceProcessEvents`, `DeviceFileEvents`, `AuthLogs`).
- **4 فخوخ (Red Herrings) متعمدة:**
  1. **`198.51.100.144` (`Nikto/2.5.0`)**: 150 طلب فاشل (`403`/`404`).
  2. **`198.51.100.201` (`nuclei/3.3.2`)**: 120 فحص CVE عشوائي (`CVE-2023-34362`, `CVE-2024-4577`, `CVE-2024-21626`, `CVE-2023-4966`) — **كلهم `block` في الـ WAF!**
  3. **`10.30.1.99` (`UptimeRobot-Internal`)**: 96 فحص `/health`.
  4. **`WS-DEVOPS-01` (`devops.ci`)**: ملف `nightly.7z` + رفع **220 MB** لـ `198.51.100.250` (`PolicyName: Approved-DR-Backup`)! — بيخدع أي حد يعمل `order by SentBytes desc` من غير ما يعمل `sum(SentBytes)`!

---

## ملخص القصة الحقيقية (14 خطوة)
1. **Monitor-mode CVE bypass (`CVE-2025-24813`):** المهاجم `203.0.113.210` عدّى من `WAF-EDGE-01` لأن القاعدة كانت على `allow_monitor`!
2. **تدوير الـ IP:** `203.0.113.219` (بنفس الـ User-Agent) رفع **`cache_handler.aspx`** بنوع مزوّر `image/jpeg` (`HTTP 201`).
3. **أمر PowerShell مشفّر Base64 (UTF-16LE):** يفكّه يطلع: `STAGE_HOST=telemetry-sync.example.invalid;FILE=metrics_agent.exe;TARGET=C:\ProgramData\SysCache`.
4. **Defender Exclusion + Service:** استثناء `C:\ProgramData\SysCache` وإنشاء **`WinMetricsSync`**.
5. **3-Hop Pivot:** `SRV-ECOM-WEB01` → **`SRV-JUMP-02` (RDP / NTLM)** → `SRV-ECOM-DB01` بحساب **`svc_ecom_ops`**.
6. **سحب 680 MB من SQL** (`1433`) وضغط **`cust_orders_q4.7z`**.
7. **تسريب مقسّم (Chunked Exfiltration):** **12 دفعة × ~38 MB = `455,200,000` بايت** لـ `203.0.113.215:8443`!
8. **DNS TXT Tunneling:** **18 استعلام** بسوبدومين طويل عشوائي على **`exf-dns.example.invalid`**.
9. **مسح `Application` Event Log** بـ `wevtutil.exe cl Application`.
