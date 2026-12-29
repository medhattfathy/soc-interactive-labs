/* Authentic Raw Wire-Format Generator & Field Explainer for SOC Interactive Labs
 * Author: Medhat Fathy (medhattfathy)
 */
(function (global) {
  "use strict";

  const FIELD_TIPS = {
    Timestamp: ["Event timestamp (UTC)", "وقت الحدث (UTC)"],
    _time: ["Indexed Falcon event time", "وقت الحدث في Falcon"],
    Table: ["MDE / SIEM table name", "اسم الجدول"],
    event_simpleName: ["CrowdStrike Falcon event type", "نوع الحدث في CrowdStrike"],
    DeviceName: ["Endpoint hostname", "اسم الجهاز"],
    ComputerName: ["Falcon endpoint hostname", "اسم الجهاز في Falcon"],
    AccountName: ["User / service account", "اسم الحساب"],
    UserName: ["User account executing action", "اسم المستخدم"],
    AccountUpn: ["User Principal Name (UPN)", "البريد/الهوية السحابية"],
    InitiatingProcessFileName: ["Parent process that spawned child", "العملية الأب"],
    ParentBaseFileName: ["Parent process image (Falcon)", "اسم العملية الأب"],
    GrandParentBaseFileName: ["Grandparent process (2 hops up)", "العملية الجد (خطوتين لأعلى)"],
    FileName: ["Target binary or file name", "اسم الملف أو البرنامج"],
    ImageFileName: ["Full executable path", "المسار الكامل للتنفيذي"],
    ProcessCommandLine: ["Command line arguments (critical!)", "سطر الأوامر (مهم جدًا للتحليل)"],
    CommandLine: ["Command line arguments (critical!)", "سطر الأوامر (مهم جدًا للتحليل)"],
    InitiatingProcessCommandLine: ["Parent process command line", "سطر أوامر العملية الأب"],
    FolderPath: ["Directory path", "مسار المجلد"],
    TargetFileName: ["Written/modified file path", "مسار الملف المكتوب"],
    SHA256: ["SHA-256 file hash", "بصمة SHA-256"],
    SHA256HashData: ["SHA-256 hash (Falcon)", "بصمة SHA-256"],
    MD5: ["MD5 file hash", "بصمة MD5"],
    MD5HashData: ["MD5 hash (Falcon)", "بصمة MD5"],
    SHA1HashData: ["SHA-1 hash (Falcon)", "بصمة SHA-1"],
    MarkOfTheWebZoneId: ["MOTW zone (3=Internet download)", "منطقة تحميل الملف (3=إنترنت)"],
    FileOriginUrl: ["URL where file originated", "الرابط اللي اتحمل منه الملف"],
    RemoteIP: ["External destination IP", "الـ IP الخارجي المتصل به"],
    RemoteAddressIP4: ["Remote IPv4 address (Falcon)", "الـ IPv4 الخارجي"],
    RemotePort: ["Remote destination port", "بورت الوجهة"],
    RemoteUrl: ["Remote URL or domain", "الرابط أو الدومين"],
    LocalIP: ["Endpoint local IP", "IP الجهاز الداخلي"],
    LocalAddressIP4: ["Endpoint local IPv4", "IPv4 الداخلي"],
    ClientIP: ["Source client IP", "IP العميل المصدر"],
    SourceIP: ["Source IP", "IP المصدر"],
    DestinationIP: ["Destination IP", "IP الوجهة"],
    DestinationPort: ["Destination port", "بورت الوجهة"],
    DestinationHost: ["Destination hostname / domain", "اسم السيرفر/الدومين الوجهة"],
    SentBytes: ["Outbound bytes sent (watch exfil!)", "البايتات الخارجة (راقب التسريب)"],
    ReceivedBytes: ["Inbound bytes received", "البايتات الداخلة"],
    RequestBytes: ["HTTP request body size", "حجم طلب HTTP"],
    ResponseBytes: ["HTTP response size", "حجم رد HTTP"],
    Action: ["Firewall / WAF action (Allow/Block)", "قرار الفايروول/WAF"],
    ActionType: ["MDE / Cloud action type", "نوع الإجراء"],
    Method: ["HTTP verb (GET/POST/PUT...)", "نوع طلب HTTP"],
    UriPath: ["Requested URL path", "المسار المطلوب"],
    UriQuery: ["URL query parameters", "بارامترات الرابط"],
    StatusCode: ["HTTP response code", "كود استجابة HTTP"],
    UserAgent: ["Client / scanner User-Agent", "هوية المتصفح أو الأداة"],
    QueryName: ["DNS domain queried", "الدومين المطلوب في DNS"],
    DomainName: ["DNS domain queried", "الدومين المطلوب في DNS"],
    QueryType: ["DNS record type (A/TXT/AAAA)", "نوع استعلام DNS"],
    ResolvedIP: ["DNS answer IP", "نتيجة الـ DNS"],
    IP4Records: ["DNS IPv4 answer", "عنوان IPv4 الراجع من DNS"],
    CveRef: ["Matched CVE identifier", "رقم الثغرة CVE"],
    Signature: ["WAF / IDS signature name", "اسم توقيع الهجوم"],
    RuleId: ["Triggered detection rule ID", "رقم القاعدة"],
    Severity: ["Rule / event severity", "درجة الخطورة"],
    LogonType: ["Logon type (2=Local, 3=Net, 10=RDP)", "نوع الدخول (2 محلي / 3 شبكة / 10 RDP)"],
    AuthPackage: ["Auth protocol (NTLM/Kerberos)", "بروتوكول المصادقة"],
    Result: ["Authentication / audit result", "نتيجة العملية"],
    ResultType: ["Entra ID result (0=Success)", "نتيجة الدخول (0=نجاح)"],
    Country: ["Sign-in source country", "دولة الدخول"],
    IPAddress: ["Source IP of sign-in / cloud event", "IP الدخول السحابي"],
    ConditionalAccessStatus: ["Conditional Access evaluation", "نتيجة Conditional Access"],
    IsManagedDevice: ["Managed/Intune device status", "هل الجهاز مُدار؟"],
    cid: ["Falcon Customer / Tenant ID", "معرّف التينانت في Falcon"],
    aid: ["Falcon Agent (sensor) ID", "معرّف الحساس (Sensor)"],
    aip: ["Agent reported IP", "IP المُبلّغ من الحساس"],
    PolicyName: ["Firewall policy name", "اسم قاعدة الفايروول"],
    RegistryKey: ["Windows Registry key path", "مسار الريجستري"],
    RegistryValueName: ["Registry value name", "اسم القيمة في الريجستري"],
    RegistryValueData: ["Registry value data", "محتوى القيمة في الريجستري"],
    RegObjectName: ["Registry path (Falcon)", "مسار الريجستري"],
    RegStringValue: ["Registry data (Falcon)", "بيانات الريجستري"],
    TaskName: ["Scheduled task name", "اسم المهمة المجدولة"],
    TaskExecCommand: ["Scheduled task command", "الأمر المنفّذ في المهمة"],
    SenderFromAddress: ["Email sender address", "عنوان مُرسِل الإيميل"],
    RecipientEmailAddress: ["Email recipient address", "عنوان مستقبِل الإيميل"],
    AuthenticationDetails: ["SPF / DKIM / DMARC result summary", "نتيجة فحص SPF و DKIM و DMARC"],
    DeliveryAction: ["Email delivery action (Delivered/Blocked)", "قرار تسليم الإيميل"],
    NetworkMessageId: ["Unique email message ID", "معرّف رسالة الإيميل الفريد"],
    ServiceDisplayName: ["Installed Windows service name", "اسم خدمة ويندوز المثبتة"],
    ServiceImagePath: ["Executable path of Windows service", "مسار تشغيل الخدمة"],
    DetectName: ["CrowdStrike detection rule name", "اسم تنبيه CrowdStrike"],
    PatternDispositionDescription: ["Whether Falcon blocked or detected-only", "هل Falcon منع العملية أم رصدها فقط"],
    SeverityName: ["Detection severity level", "درجة خطورة التنبيه"],
    DatabaseName: ["Target SQL database name", "اسم قاعدة البيانات"],
    ObjectName: ["SQL table or database object accessed", "اسم الجدول أو الكائن في قاعدة البيانات"],
    RowsReturned: ["Number of rows returned by SQL query", "عدد الصفوف الراجعة من استعلام SQL"],
    DurationMs: ["Query duration in milliseconds", "مدة تنفيذ الاستعلام بالمللي ثانية"],
    BucketName: ["Cloud object storage bucket name", "اسم الـ Bucket في التخزين السحابي"],
    ObjectKey: ["Cloud storage file/object path", "مسار الملف داخل الـ Bucket"],
    BytesTransferred: ["Bytes uploaded or downloaded", "حجم البيانات المنقولة بالبايت"],
    ErrorCode: ["Storage/API error code (e.g. AccessDenied)", "كود الخطأ (مثل AccessDenied)"],
  };

  function xmlEsc(v) {
    return String(v ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function kvVal(v) {
    const s = String(v ?? "");
    return /[\s="]/.test(s) ? `"${s.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"` : s;
  }

  function apacheDate(ts) {
    const d = new Date(ts || Date.now());
    if (isNaN(d.getTime())) return "28/Dec/2026:00:00:00 +0000";
    const months = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"];
    const p = (n) => String(n).padStart(2, "0");
    return `${p(d.getUTCDate())}/${months[d.getUTCMonth()]}/${d.getUTCFullYear()}:${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())} +0000`;
  }

  function splitDateTime(ts) {
    const s = String(ts || "");
    const m = s.match(/^(\d{4}-\d{2}-\d{2})[T\s](\d{2}:\d{2}:\d{2})/);
    return m ? { date: m[1], time: m[2] } : { date: s.slice(0, 10) || "2026-12-28", time: "00:00:00" };
  }

  function toRawFormat(ev) {
    const tbl = ev.Table || ev.event_simpleName || "";
    const ts = ev.Timestamp || ev._time || "";
    const dt = splitDateTime(ts);

    // 1. Web Server -> Apache/Nginx Combined Access Log
    if (tbl === "WebServerLogs") {
      const q = ev.UriQuery ? `?${ev.UriQuery}` : "";
      const line = `${ev.ClientIP || "-"} - ${ev.AccountName || "-"} [${apacheDate(ts)}] "${ev.Method || "GET"} ${ev.UriPath || "/"}${q} HTTP/1.1" ${ev.StatusCode || 200} ${ev.ResponseBytes || 0} "-" "${ev.UserAgent || "-"}"`;
      return { format: "Apache/Nginx Combined", raw: line };
    }

    // 2. Firewall -> FortiGate Traffic KV
    if (tbl === "FirewallLogs") {
      const parts = [
        `date=${dt.date}`, `time=${dt.time}`, `devname=${kvVal(ev.DeviceName || "FW-EDGE-01")}`,
        `type="traffic"`, `subtype="forward"`, `srcip=${ev.SourceIP || ""}`,
        `dstip=${ev.DestinationIP || ""}`, `dstport=${ev.DestinationPort || ""}`,
        `dsthost=${kvVal(ev.DestinationHost || "")}`, `proto=${kvVal(ev.Protocol || "TCP")}`,
        `action=${kvVal(String(ev.Action || "accept").toLowerCase())}`,
        `policyname=${kvVal(ev.PolicyName || "")}`,
        `sentbyte=${ev.SentBytes || 0}`, `rcvdbyte=${ev.ReceivedBytes || 0}`,
      ];
      return { format: "FortiGate Traffic KV", raw: parts.join(" ") };
    }

    // 3. WAF -> CEF
    if (tbl === "WafLogs") {
      const sevMap = { Critical: 10, High: 8, Medium: 5, Low: 3 };
      const sev = sevMap[ev.Severity] || 5;
      const line = `CEF:0|Fortinet|FortiWeb|7.4.0|${ev.RuleId || "0"}|${ev.Signature || "WAF Alert"}|${sev}|src=${ev.ClientIP || ""} dst=${ev.Host || ev.DeviceName || ""} act=${ev.Action || "alert"} request=${ev.UriPath || "/"} cs1Label=CVE cs1=${ev.CveRef || "none"} rt=${ts}`;
      return { format: "CEF (WAF)", raw: line };
    }

    // 4. DNS -> RFC 5424 Syslog
    if (tbl === "DnsLogs" || tbl === "DnsRequest") {
      const host = ev.DeviceName || ev.ComputerName || "dns-srv";
      const src = ev.ClientIP || ev.LocalAddressIP4 || "-";
      const qn = ev.QueryName || ev.DomainName || "";
      const qt = ev.QueryType || ev.RequestType || "A";
      const ans = ev.ResolvedIP || ev.IP4Records || "-";
      const rcode = ev.ResponseCode || ev.QueryStatus || "NOERROR";
      const line = `<134>1 ${ts} ${host} named 1042 - - client=${src} qname=${qn} qtype=${qt} rcode=${rcode} answer=${kvVal(ans)}`;
      return { format: "Syslog (DNS)", raw: line };
    }

    // 5. Auth / Logon -> Windows Security Event XML (4624 / 4625)
    if (tbl === "AuthLogs" || tbl === "DeviceLogonEvents" || tbl === "UserLogon" || tbl === "UserLogonFailed") {
      const failed = tbl === "UserLogonFailed" || /fail/i.test(String(ev.Result || ""));
      const eid = failed ? "4625" : "4624";
      const host = ev.DeviceName || ev.ComputerName || "WIN-HOST";
      const user = ev.AccountName || ev.UserName || "";
      const ip = ev.SourceIP || ev.RemoteAddressIP4 || "";
      const xml = [
        `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">`,
        `  <System>`,
        `    <Provider Name="Microsoft-Windows-Security-Auditing"/>`,
        `    <EventID>${eid}</EventID>`,
        `    <TimeCreated SystemTime="${xmlEsc(ts)}"/>`,
        `    <Channel>Security</Channel>`,
        `    <Computer>${xmlEsc(host)}</Computer>`,
        `  </System>`,
        `  <EventData>`,
        `    <Data Name="TargetUserName">${xmlEsc(user)}</Data>`,
        `    <Data Name="LogonType">${xmlEsc(ev.LogonType || "")}</Data>`,
        `    <Data Name="AuthenticationPackageName">${xmlEsc(ev.AuthPackage || ev.AuthenticationPackage || "")}</Data>`,
        `    <Data Name="IpAddress">${xmlEsc(ip)}</Data>`,
        `    <Data Name="Status">${xmlEsc(ev.Status || ev.Result || "")}</Data>`,
        `  </EventData>`,
        `</Event>`,
      ].join("\n");
      return { format: `WinEvent XML (${eid})`, raw: xml };
    }

    // 6. Email -> .eml header block
    if (tbl === "EmailEvents") {
      const lines = [
        `From: ${ev.SenderFromAddress || ""}`,
        `To: ${ev.RecipientEmailAddress || ""}`,
        `Date: ${ts}`,
        `Subject: ${ev.Subject || ""}`,
        `Message-ID: <${ev.NetworkMessageId || "msg"}>`,
        `Authentication-Results: ${ev.AuthenticationDetails || "none"}`,
        `X-Sender-IP: ${ev.SenderIPv4 || ""}`,
        `X-Delivery-Action: ${ev.DeliveryAction || ""} (${ev.DeliveryLocation || ""})`,
      ];
      return { format: "Email Header (.eml)", raw: lines.join("\n") };
    }

    // 7. Proxy -> BlueCoat / Symantec ELFF line
    if (tbl === "ProxyLogs") {
      const d = splitDateTime(ts);
      const line = `${d.date} ${d.time} 18 ${ev.ClientIP || "-"} ${ev.StatusCode || 200} ${ev.Action || "TCP_ACCELERATED"} ${ev.ReceivedBytes || 0} ${ev.SentBytes || 0} ${ev.Method || "GET"} "https" ${ev.DestinationHost || "-"} ${ev.DestinationPort || 443} ${ev.UrlPath || "/"} - "${ev.UserAgent || "-"}" "${ev.Category || "-"}" ${ev.DestinationIP || "-"}`;
      return { format: "BlueCoat ProxySG (ELFF)", raw: line };
    }

    // 8. Database Audit -> Oracle/SQL Audit syslog line
    if (tbl === "DatabaseAuditLogs") {
      const line = `<134>1 ${ts} ${ev.DeviceName || "db-srv"} DatabaseAudit 4412 - - db=${kvVal(ev.DatabaseName || "")} schema=${kvVal(ev.SchemaName || "")} user=${kvVal(ev.AccountName || "")} srcip=${ev.SourceIP || ""} client=${kvVal(ev.ClientHost || "")} action=${ev.ActionType || ""} object=${kvVal(ev.ObjectName || "")} rows=${ev.RowsReturned ?? 0} status=${ev.Status || ""} dur_ms=${ev.DurationMs ?? 0}`;
      return { format: "DB Audit (Syslog)", raw: line };
    }

    // 9. Cloud Storage -> AWS S3 Server Access Log line
    if (tbl === "CloudStorageLogs") {
      const line = `demoowner0123456789abcdef ${ev.BucketName || "-"} [${apacheDate(ts)}] ${ev.SourceIP || "-"} ${ev.AccountName || "-"} REQ${String(ev.EventId || "0").replace(/[^a-z0-9]/gi, "").slice(0, 8)} ${ev.Operation || "GetObject"} ${ev.ObjectKey || "-"} "${ev.Operation || "GET"} /${ev.BucketName || ""}/${String(ev.ObjectKey || "").replace(/^\/+/, "")} HTTP/1.1" ${ev.HttpStatus || 200} ${ev.ErrorCode || "-"} ${ev.BytesTransferred || 0} ${ev.BytesTransferred || 0} 18 12 "-" "${ev.UserAgent || "-"}"`;
      return { format: "AWS S3 Access Log", raw: line };
    }

    // 10. Process creation -> WinEvent XML 4688 (MDE) or Falcon KV
    if (tbl === "DeviceProcessEvents") {
      const xml = [
        `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">`,
        `  <System>`,
        `    <Provider Name="Microsoft-Windows-Security-Auditing"/>`,
        `    <EventID>4688</EventID>`,
        `    <TimeCreated SystemTime="${xmlEsc(ts)}"/>`,
        `    <Channel>Security</Channel>`,
        `    <Computer>${xmlEsc(ev.DeviceName || "")}</Computer>`,
        `  </System>`,
        `  <EventData>`,
        `    <Data Name="SubjectUserName">${xmlEsc(ev.AccountName || "")}</Data>`,
        `    <Data Name="ParentProcessName">${xmlEsc(ev.InitiatingProcessFileName || "")}</Data>`,
        `    <Data Name="NewProcessName">${xmlEsc((ev.FolderPath ? ev.FolderPath + "\\" : "") + (ev.FileName || ""))}</Data>`,
        `    <Data Name="CommandLine">${xmlEsc(ev.ProcessCommandLine || "")}</Data>`,
        `    <Data Name="SHA256">${xmlEsc(ev.SHA256 || "")}</Data>`,
        `  </EventData>`,
        `</Event>`,
      ].join("\n");
      return { format: "WinEvent XML (4688)", raw: xml };
    }

    // 7. CrowdStrike Falcon -> Syslog-style Sensor KV line
    if (ev.event_simpleName) {
      const pairs = Object.entries(ev)
        .filter(([, v]) => v !== undefined && v !== null && v !== "")
        .map(([k, v]) => `${k}=${kvVal(v)}`);
      return { format: `Falcon KV (${ev.event_simpleName})`, raw: pairs.join(" ") };
    }

    // 8. Default: JSONL compact event
    return { format: `${tbl || "Event"} (JSONL)`, raw: JSON.stringify(ev) };
  }

  function decodeBase64Enc(ev) {
    const cmd = ev.ProcessCommandLine || ev.CommandLine || ev.InitiatingProcessCommandLine || "";
    const m = String(cmd).match(/\s-(?:enc|encodedcommand)\s+([A-Za-z0-9+/=]{16,})/i);
    if (!m) return null;
    try {
      const b64 = m[1].padEnd(m[1].length + ((4 - m[1].length % 4) % 4), "=");
      const bin = atob(b64);
      const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
      const text = new TextDecoder("utf-16le").decode(bytes).replace(/\0/g, "");
      if (/^[\x09\x0A\x0D\x20-\x7E]+$/.test(text)) return text;
    } catch {}
    return null;
  }

  function detectBadges(ev) {
    const badges = [];
    const cmd = String(ev.ProcessCommandLine || ev.CommandLine || "");
    const uri = String((ev.UriPath || "") + (ev.UriQuery ? "?" + ev.UriQuery : ""));
    if (/\s-(enc|encodedcommand)\s+[a-z0-9+/=]{12,}/i.test(cmd)) badges.push({ sev: "crit", text: "Encoded PowerShell (-enc)" });
    if (/\b(mshta|rundll32|regsvr32|certutil|bitsadmin|wmic|powershell|cmd\.exe)\b/i.test(cmd)) badges.push({ sev: "warn", text: "Script / LOLBin command" });
    if (/(\.\.\/|%2e%2e|\/manager\/html|\.jsp\b|\.aspx\b|shell|union\s+select)/i.test(uri)) badges.push({ sev: "crit", text: "Suspicious web URI / exploit" });
    if (ev.CveRef && String(ev.CveRef) !== "none") badges.push({ sev: "crit", text: `CVE: ${ev.CveRef}` });
    if ([401, 403, 500, 201].includes(Number(ev.StatusCode))) badges.push({ sev: [201, 500].includes(Number(ev.StatusCode)) ? "crit" : "warn", text: `HTTP ${ev.StatusCode}` });
    if (Number(ev.SentBytes) >= 50 * 1024 * 1024) badges.push({ sev: "crit", text: `High outbound: ${(Number(ev.SentBytes)/1048576).toFixed(1)} MB` });
    if (Number(ev.MarkOfTheWebZoneId) === 3) badges.push({ sev: "warn", text: "MOTW Zone 3 (Internet)" });
    if (/fail/i.test(String(ev.Result || ev.event_simpleName || ""))) badges.push({ sev: "warn", text: "Failed Auth / Event" });
    return badges;
  }

  function getTip(key, lang) {
    const t = FIELD_TIPS[key];
    if (!t) return "";
    return lang === "ar" ? t[1] : t[0];
  }

  global.RawFormatter = { toRawFormat, decodeBase64Enc, detectBadges, getTip };
})(window);
