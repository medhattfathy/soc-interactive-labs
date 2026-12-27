# دليل اللاب التالت (Hard — بالعربي) — Web Server Compromise (*Operation Glass Shell*)

## نبذة عن السيناريو
- **الصعوبة:** **Hard** (تحقيق متعدد الطبقات عبر 5 جداول مختلفة!)
- **حجم الداتا:** **`2,620` لوج خام** حوالين سيرفر التجارة الإلكترونية **`SRV-ECOM-WEB01` (`10.30.10.15`)** وسيرفر الداتابيز **`SRV-ECOM-DB01` (`10.30.10.50`)** وجدار الحماية **`FW-DMZ-01`**.
- **الجداول المتاحة:** `WebServerLogs` · `FirewallLogs` · `DeviceProcessEvents` · `DeviceFileEvents` · `AuthLogs`

---

## الفخوخ (Decoys) اللي لازم متقعش فيها
1. **`198.51.100.144` (`Nikto/2.5.0`):** عمل **110 طلب** عشوائي على `/wp-admin/` و `/.env` و `/phpmyadmin/` — **كلهم فشلوا (`403`/`404`)!** ده Decoy/Red Herring!
2. **`10.30.1.99` (`UptimeRobot-Internal/1.2`):** بيضرب `/health` كل 5 دقائق — ده مراقب داخلي طبيعي.

---

## قصة الهجوم الكاملة (من البداية للنهاية)
1. **`14:02:10Z` — استكشاف:** المهاجم الحقيقي **`203.0.113.210`** جرّب `GET /api/v1/upload` وأخد `405`.
2. **`14:03:45Z` — رفع Webshell بتزوير `Content-Type`:**  
   رفع ملف **`diag_cache.aspx`** عبر `POST /api/v1/upload` بنوع مزوّر `image/jpeg` وأخد **`201 Created`**.
3. **`14:04:12Z` — Webshell Exec + قراءة `web.config`:**  
   طلب `/uploads/diag_cache.aspx?key=sysinfo&c=whoami` → `w3wp.exe` شغّلت `cmd.exe` وقرأت **`web.config`** وسرقت باسورد **`svc_ecom_db`**.
4. **`14:05:30Z` — إسقاط الـ Payload التاني:**  
   `powershell.exe -w hidden` نزّلت **`app_health.exe`** (`8cabc5011cd0...`) في **`C:\ProgramData\Cache`**.
5. **`14:06:15Z` — تعطيل Defender:**  
   إضافة استثناء **`Add-MpPreference -ExclusionPath C:\ProgramData\Cache`**.
6. **`14:07:02Z` — Persistence عبر Windows Service:**  
   إنشاء الخدمة **`EcomTelemetrySvc`** بـ `sc.exe create` و `start= auto`.
7. **`14:08:20Z` → `14:09:44Z` — سحب قاعدة البيانات:**  
   دخول **NTLM** بحساب `svc_ecom_db` من `10.30.10.15` على `SRV-ECOM-DB01`، ثم سحب **`612,400,000` بايت (~584 MB)** عبر بورت `1433` في `FirewallLogs`!
8. **`14:11:10Z` — الضغط والتجهيز:**  
   ضغط البيانات بـ `7z.exe` في **`orders_dump.7z`**.
9. **`14:13:05Z` — تسريب 418 MB:**  
   رفع `438,304,768` بايت (~418 MB) لـ **`203.0.113.215:8443`** (`backup-cdn.example.invalid`).
10. **`14:15:22Z` — مسح الآثار:**  
    مسح سجل **`Application`** بـ `wevtutil.exe cl Application`.

---

## أوامر KQL البداية
```kusto
// 1) تفرقة الـ Scanner الفاشل عن المهاجم الحقيقي
WebServerLogs
| where Method == "POST" and StatusCode == 201
| project Timestamp, ClientIP, UriPath, UriQuery, ContentType, UserAgent

// 2) أكبر تحويلات في Firewall (سحب DB وتسريب خارجي)
FirewallLogs
| order by SentBytes desc
| take 10
| project Timestamp, SourceIP, DestinationIP, DestinationPort, DestinationHost, SentBytes, ReceivedBytes
```
