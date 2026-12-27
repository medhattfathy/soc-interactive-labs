# SOC Interactive Labs — MDE (KQL) & CrowdStrike Falcon

Live hands-on **browser-based Threat Hunting & SOC Investigation Labs** by **Medhat Fathy (`medhattfathy`)** — zero backend, runs 100% in your browser on **GitHub Pages**!

**Live Labs:** https://medhattfathy.github.io/soc-interactive-labs/

## What's Inside

- **9,134 full-schema raw events** across three complete, sanitized multi-stage attack stories (RFC 5737 IPs & `.example.invalid` domains) with authentic MDE/Entra/Falcon/WAF/Web/DNS/Firewall fields buried inside heavy enterprise noise.
- **Working in-browser Query Engines:**
  - **Lab 1 — Microsoft Defender for Endpoint (KQL)** (*Operation Silent Click*, `2,202` events, **Intermediate**, 10 challenges)
  - **Lab 2 — CrowdStrike Falcon Event Search** (*Operation Iron Vault*, `2,109` events, **Intermediate**, 10 challenges)
  - **Lab 3 — Expert Web Server Compromise** (*Operation Glass Shell*, `4,823` events, **Expert / Hard**, 14 challenges — WAF monitor-mode CVE bypass, 4 decoys, IP rotation, Base64 decoding, 3-hop pivot, chunked exfiltration, DNS TXT tunneling)
- **34 Guided Challenges** with bilingual **EN / AR** questions, hints, live answer checking, saved progress (`localStorage`), solution queries, red-herring decoys, and full walkthrough explanations.
- **Interactive SOC Console:** Live schema explorer (click any table/field to insert), sortable results, inline result filter, CSV export, and a **Raw JSON Event Inspector Drawer** showing full 20+ field authentic event envelopes.
- **Automated CI:** GitHub Actions runs `node scripts/test_engines.js` to verify **every single one of the 34 solution queries** returns the expected rows!

## Local Preview

```bash
python -m http.server 8080
# Open http://localhost:8080
```

## Guides (Arabic)
- [`GUIDE_MDE_AR.md`](GUIDE_MDE_AR.md) — Full walkthrough of Lab 1 (*Operation Silent Click*)
- [`GUIDE_FALCON_AR.md`](GUIDE_FALCON_AR.md) — Full walkthrough of Lab 2 (*Operation Iron Vault*)
- [`GUIDE_WEB_HARD_AR.md`](GUIDE_WEB_HARD_AR.md) — Full walkthrough of Lab 3 (*Operation Glass Shell — Hard*)
