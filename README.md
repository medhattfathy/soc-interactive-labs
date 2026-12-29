# SOC Interactive Labs — MDE (KQL) & CrowdStrike Falcon

Live hands-on **browser-based Threat Hunting & SOC Investigation Labs** by **Medhat Fathy (`medhattfathy`)** — zero backend, runs 100% in your browser on **GitHub Pages**!

**Live Labs:** https://medhattfathy.github.io/soc-interactive-labs/

## What's Inside

- **13,824 full-schema raw events** across **31 schemas/tables** and three complete, sanitized multi-stage attack stories (RFC 5737 IPs & `.example.invalid` domains) with authentic MDE/Entra/Email/Logon/Falcon/WAF/Web/Proxy/DB/S3/DNS/Firewall fields buried inside heavy enterprise noise.
- **Working in-browser Query Engines:**
  - **Lab 1 — Microsoft Defender for Endpoint (KQL)** (*Operation Silent Click*, `3,457` events, `10` tables incl. `EmailEvents` & `DeviceLogonEvents`, **Intermediate**, 14 challenges)
  - **Lab 2 — CrowdStrike Falcon Event Search** (*Operation Iron Vault*, `3,145` events, `11` event schemas incl. `ServiceInstalled` & `DetectionSummaryEvent`, **Intermediate**, 14 challenges)
  - **Lab 3 — Expert Web Server Compromise** (*Operation Glass Shell*, `7,222` events, `10` tables incl. `ProxyLogs`, `DatabaseAuditLogs` & `CloudStorageLogs`, **Expert / Hard**, 22 challenges — WAF monitor-mode CVE bypass, 4 decoys, IP rotation, UA pivoting, Base64 decoding, SQL brute force & bulk PII read, S3 bucket enum/exfil, 3-hop pivot, chunked exfiltration, DNS TXT tunneling)
- **50 Guided Challenges** with bilingual **EN / AR** questions, hints, live answer checking, saved progress (`localStorage`), solution queries, red-herring decoys, and full walkthrough explanations.
- **Interactive SOC Console:** Live schema explorer (click any table/field to insert), sortable results, inline result filter, CSV export, and a **Raw Event Inspector Drawer** rendering authentic wire formats (Apache, FortiGate KV, CEF, Syslog, `.eml`, BlueCoat ELFF, DB Audit Syslog, AWS S3 Access, WinEvent XML, Falcon KV).
- **Automated CI:** GitHub Actions runs `node scripts/test_engines.js` to verify **every single one of the 50 solution queries** returns the expected rows!

## Local Preview

```bash
python -m http.server 8080
# Open http://localhost:8080
```

## Guides (Arabic)
- [`GUIDE_MDE_AR.md`](GUIDE_MDE_AR.md) — Full walkthrough of Lab 1 (*Operation Silent Click*)
- [`GUIDE_FALCON_AR.md`](GUIDE_FALCON_AR.md) — Full walkthrough of Lab 2 (*Operation Iron Vault*)
- [`GUIDE_WEB_HARD_AR.md`](GUIDE_WEB_HARD_AR.md) — Full walkthrough of Lab 3 (*Operation Glass Shell — Hard*)
