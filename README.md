# SOC Interactive Labs — MDE (KQL) & CrowdStrike Falcon

Live hands-on **browser-based Threat Hunting & SOC Investigation Labs** by **Medhat Fathy (`medhattfathy`)** — zero backend, runs 100% in your browser on **GitHub Pages**!

**Live Labs:** https://medhattfathy.github.io/soc-interactive-labs/

## What's Inside

- **4,311 realistic raw events** across two complete, sanitized multi-stage attack stories (RFC 5737 IPs & `.example.invalid` domains) buried inside heavy enterprise background noise.
- **Working in-browser Query Engines:**
  - **Lab 1 — Microsoft Defender for Endpoint (KQL)** (*Operation Silent Click*, `2,202` events): `DeviceProcessEvents`, `DeviceNetworkEvents`, `DeviceFileEvents`, `DeviceRegistryEvents`, `DeviceEvents`, `SigninLogs`, `AuditLogs`, `CloudAppEvents`.
  - **Lab 2 — CrowdStrike Falcon Event Search** (*Operation Iron Vault*, `2,109` events): `ProcessRollup2`, `NetworkConnectIP4`, `DnsRequest`, `FileWritten`, `ScheduledTaskRegistered`, `RegGenericValueUpdate`, `LsassHandleOpen`, `UserLogonFailed`, `UserLogon`.
- **20 Guided Challenges** (10 per lab) with bilingual **EN / AR** questions, hints, live answer checking, saved progress (`localStorage`), solution queries, benign traveler/IT decoys, and full walkthrough explanations.
- **Interactive SOC Console:** Live schema explorer (click any table/field to insert), sortable results, inline result filter, CSV export, and a **Raw JSON Event Inspector Drawer**.
- **Automated CI:** GitHub Actions runs `node scripts/test_engines.js` to verify **every single one of the 20 solution queries** returns the expected rows!

## Local Preview

```bash
python -m http.server 8080
# Open http://localhost:8080
```

## Guides (Arabic)
- [`GUIDE_MDE_AR.md`](GUIDE_MDE_AR.md) — Full walkthrough of Lab 1 (*Operation Silent Click*)
- [`GUIDE_FALCON_AR.md`](GUIDE_FALCON_AR.md) — Full walkthrough of Lab 2 (*Operation Iron Vault*)
