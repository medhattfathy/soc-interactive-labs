/* Interactive SOC Lab Controller */
(function () {
  "use strict";

  const STORAGE_KEY = "soc_interactive_labs_progress_v1";
  let labsConfig = null;
  let activeLab = null;
  let activeLogs = [];
  let lastResult = { columns: [], rows: [] };
  let lang = localStorage.getItem("soc_labs_lang") || "en";
  let sortState = { col: null, dir: 1 };
  let solved = loadProgress();

  const els = {
    labSwitch: document.getElementById("labSwitch"),
    langToggle: document.getElementById("langToggle"),
    downloadData: document.getElementById("downloadData"),
    resetProgress: document.getElementById("resetProgress"),
    progressLabel: document.getElementById("progressLabel"),
    progressPct: document.getElementById("progressPct"),
    progressFill: document.getElementById("progressFill"),
    challengeList: document.getElementById("challengeList"),
    briefPlatform: document.getElementById("briefPlatform"),
    briefDiff: document.getElementById("briefDiff"),
    briefCount: document.getElementById("briefCount"),
    briefTitle: document.getElementById("briefTitle"),
    briefText: document.getElementById("briefText"),
    envTable: document.getElementById("envTable"),
    quickQueries: document.getElementById("quickQueries"),
    schemaList: document.getElementById("schemaList"),
    consoleLabel: document.getElementById("consoleLabel"),
    queryInput: document.getElementById("queryInput"),
    quickChips: document.getElementById("quickChips"),
    runBtn: document.getElementById("runBtn"),
    clearBtn: document.getElementById("clearBtn"),
    errorBanner: document.getElementById("errorBanner"),
    resCount: document.getElementById("resCount"),
    resTime: document.getElementById("resTime"),
    resultFilter: document.getElementById("resultFilter"),
    exportCsvBtn: document.getElementById("exportCsvBtn"),
    exportRawBtn: document.getElementById("exportRawBtn"),
    resultHead: document.getElementById("resultHead"),
    resultBody: document.getElementById("resultBody"),
    emptyState: document.getElementById("emptyState"),
    jsonDrawer: document.getElementById("jsonDrawer"),
    drawerTitle: document.getElementById("drawerTitle"),
    drawerBadges: document.getElementById("drawerBadges"),
    drawerDecoded: document.getElementById("drawerDecoded"),
    rawBody: document.getElementById("rawBody"),
    fieldsBody: document.getElementById("fieldsBody"),
    jsonBody: document.getElementById("jsonBody"),
    copyJsonBtn: document.getElementById("copyJsonBtn"),
    closeDrawerBtn: document.getElementById("closeDrawerBtn"),
  };
  let drawerView = "raw";
  let activeEvent = null;

  function loadProgress() {
    try { return JSON.parse(localStorage.getItem(STORAGE_KEY) || "{}"); } catch { return {}; }
  }
  function saveProgress() {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(solved));
  }
  function esc(s) {
    return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  function insertIntoEditor(text) {
    const el = els.queryInput;
    const start = el.selectionStart ?? el.value.length;
    const end = el.selectionEnd ?? el.value.length;
    el.value = el.value.slice(0, start) + text + el.value.slice(end);
    el.focus();
    el.setSelectionRange(start + text.length, start + text.length);
  }

  function renderLabSwitch() {
    const labels = {
      mde: "MDE / KQL Lab",
      falcon: "CrowdStrike Falcon Lab",
      web: "Web Compromise (Hard)",
    };
    els.labSwitch.innerHTML = labsConfig.labs
      .map((l) => `<button class="lab-pill ${activeLab && activeLab.id === l.id ? "active" : ""}" data-lab="${l.id}">${esc(labels[l.id] || l.platform)}</button>`)
      .join("");
    els.labSwitch.querySelectorAll(".lab-pill").forEach((btn) => {
      btn.addEventListener("click", () => selectLab(btn.dataset.lab));
    });
  }

  function renderBriefing() {
    const isAr = lang === "ar";
    els.briefPlatform.textContent = activeLab.platform;
    els.briefDiff.textContent = activeLab.difficulty;
    els.briefCount.textContent = `${activeLogs.length} events`;
    els.briefTitle.textContent = activeLab.codename;
    els.briefText.textContent = isAr ? activeLab.briefing_ar : activeLab.briefing_en;
    els.briefText.className = isAr ? "brief-text rtl" : "brief-text";

    els.envTable.innerHTML = activeLab.environment
      .map((e) => `<div class="env-row"><div><code>${esc(e.host)}</code> · <code>${esc(e.ip)}</code></div><div style="color:#94a3b8">${esc(e.role)}</div></div>`)
      .join("");

    els.quickQueries.innerHTML = activeLab.quickQueries
      .map((q, i) => `<button class="btn small" type="button" data-qidx="${i}">${esc(q.label)}</button>`)
      .join("");
    els.quickQueries.querySelectorAll("button").forEach((btn) => {
      btn.addEventListener("click", () => {
        els.queryInput.value = activeLab.quickQueries[Number(btn.dataset.qidx)].query;
        executeQuery();
      });
    });

    els.quickChips.innerHTML = activeLab.quickQueries
      .map((q, i) => `<button class="btn ghost small" type="button" data-qidx="${i}">▸ ${esc(q.label)}</button>`)
      .join("");
    els.quickChips.querySelectorAll("button").forEach((btn) => {
      btn.addEventListener("click", () => {
        els.queryInput.value = activeLab.quickQueries[Number(btn.dataset.qidx)].query;
        executeQuery();
      });
    });
  }

  function renderSchema() {
    const isFalcon = activeLab.engine === "falcon" || activeLab.id === "falcon";
    const keyField = isFalcon ? "event_simpleName" : "Table";
    const buckets = new Map();
    for (const ev of activeLogs) {
      const k = ev[keyField] || "Other";
      if (!buckets.has(k)) buckets.set(k, { count: 0, fields: new Set() });
      const b = buckets.get(k);
      b.count++;
      Object.keys(ev).forEach((f) => { if (f !== "Table") b.fields.add(f); });
    }

    const sorted = Array.from(buckets.entries()).sort((a, b) => b[1].count - a[1].count);
    els.schemaList.innerHTML = sorted
      .map(([name, info]) => {
        const chips = Array.from(info.fields)
          .sort()
          .map((f) => `<span class="fchip" data-insert="${esc(f)}">${esc(f)}</span>`)
          .join("");
        const insertVal = isFalcon ? `event_simpleName=${name}` : name;
        return `<div class="schema-card">
          <div class="schema-head" data-load="${esc(insertVal)}"><span>${esc(name)}</span><span class="pill slate">${info.count}</span></div>
          <div class="field-chips">${chips}</div>
        </div>`;
      })
      .join("");

    els.schemaList.querySelectorAll(".schema-head").forEach((el) => {
      el.addEventListener("click", () => {
        els.queryInput.value = el.dataset.load + (isFalcon ? "\n| head 25" : "\n| take 25");
        executeQuery();
      });
    });
    els.schemaList.querySelectorAll(".fchip").forEach((el) => {
      el.addEventListener("click", (ev) => {
        ev.stopPropagation();
        insertIntoEditor(el.dataset.insert);
      });
    });
  }

  function renderChallenges() {
    const isAr = lang === "ar";
    const total = activeLab.challenges.length;
    const solvedCount = activeLab.challenges.filter((c) => solved[c.id]).length;
    const pct = total ? Math.round((solvedCount / total) * 100) : 0;
    els.progressLabel.textContent = `${solvedCount} / ${total} Solved`;
    els.progressPct.textContent = `${pct}%`;
    els.progressFill.style.width = `${pct}%`;

    els.challengeList.innerHTML = activeLab.challenges
      .map((c, idx) => {
        const isDone = Boolean(solved[c.id]);
        const q = isAr ? c.question_ar : c.question_en;
        const hint = isAr ? c.hint_ar : c.hint_en;
        const explain = isAr ? c.explain_ar : c.explain_en;
        return `<div class="challenge-card ${isDone ? "solved" : ""}" data-cid="${c.id}">
          <div class="ch-head">
            <span class="ch-title">${idx + 1}. ${esc(c.title)}</span>
            <span class="pill ${isDone ? "green" : "blue"}">${isDone ? "SOLVED" : esc(c.tactic)}</span>
          </div>
          <p class="ch-q ${isAr ? "rtl" : ""}">${esc(q)}</p>
          <div class="ch-input-row">
            <input type="text" placeholder="${esc(c.placeholder)}" value="${isDone ? esc(c.answers[0]) : ""}" ${isDone ? "disabled" : ""} />
            <button class="btn primary small check-btn" type="button" ${isDone ? "disabled" : ""}>Check</button>
          </div>
          <div class="ch-actions">
            <button class="btn ghost small hint-btn" type="button">Hint</button>
            <button class="btn ghost small sol-btn" type="button">Load Solution Query</button>
          </div>
          <div class="ch-feedback"></div>
          <div class="ch-hint hidden ${isAr ? "rtl" : ""}">${esc(hint)}</div>
          <div class="ch-explain ${isDone ? "" : "hidden"} ${isAr ? "rtl" : ""}">${esc(explain)}</div>
        </div>`;
      })
      .join("");

    els.challengeList.querySelectorAll(".challenge-card").forEach((card) => {
      const ch = activeLab.challenges.find((x) => x.id === card.dataset.cid);
      const input = card.querySelector("input");
      const checkBtn = card.querySelector(".check-btn");
      const fb = card.querySelector(".ch-feedback");
      const hintBox = card.querySelector(".ch-hint");
      const expBox = card.querySelector(".ch-explain");

      const verify = () => {
        const val = input.value.trim().toLowerCase();
        if (!val) return;
        if (ch.answers.some((a) => a.toLowerCase() === val)) {
          solved[ch.id] = true;
          saveProgress();
          fb.className = "ch-feedback ok";
          fb.textContent = "Correct! Progress saved.";
          expBox.classList.remove("hidden");
          renderChallenges();
        } else {
          fb.className = "ch-feedback err";
          fb.textContent = "Not quite — run a query in the console or open Hint.";
        }
      };

      checkBtn.addEventListener("click", verify);
      input.addEventListener("keydown", (e) => { if (e.key === "Enter") verify(); });
      card.querySelector(".hint-btn").addEventListener("click", () => hintBox.classList.toggle("hidden"));
      card.querySelector(".sol-btn").addEventListener("click", () => {
        els.queryInput.value = ch.solutionQuery;
        executeQuery();
      });
    });
  }

  function renderResultsTable() {
    const filterVal = els.resultFilter.value.trim().toLowerCase();
    let rows = lastResult.rows.slice();
    if (filterVal) {
      rows = rows.filter((r) => JSON.stringify(r).toLowerCase().includes(filterVal));
    }
    if (sortState.col) {
      const { col, dir } = sortState;
      rows.sort((a, b) => {
        const av = a[col], bv = b[col];
        if (typeof av === "number" && typeof bv === "number") return (av - bv) * dir;
        return String(av ?? "").localeCompare(String(bv ?? "")) * dir;
      });
    }

    els.resCount.textContent = `${rows.length} row${rows.length === 1 ? "" : "s"}`;
    const cols = lastResult.columns || [];
    els.resultHead.innerHTML = cols.length
      ? `<tr>${cols.map((c) => `<th data-col="${esc(c)}">${esc(c)}</th>`).join("")}</tr>`
      : "";
    els.resultHead.querySelectorAll("th").forEach((th) => {
      th.addEventListener("click", () => {
        const col = th.dataset.col;
        sortState = sortState.col === col ? { col, dir: -sortState.dir } : { col, dir: 1 };
        renderResultsTable();
      });
    });

    if (!rows.length) {
      els.resultBody.innerHTML = "";
      els.emptyState.classList.remove("hidden");
      return;
    }
    els.emptyState.classList.add("hidden");
    els.resultBody.innerHTML = rows.slice(0, 500)
      .map((r, i) => `<tr data-ridx="${i}">${cols.map((c) => `<td>${esc(r[c])}</td>`).join("")}</tr>`)
      .join("");
    els.resultBody.querySelectorAll("tr").forEach((tr) => {
      tr.addEventListener("click", () => {
        openEventDrawer(rows[Number(tr.dataset.ridx)]);
      });
    });
  }

  function renderDrawerView() {
    document.querySelectorAll(".dtab").forEach((b) => b.classList.toggle("active", b.dataset.dview === drawerView));
    els.rawBody.classList.toggle("hidden", drawerView !== "raw");
    els.fieldsBody.classList.toggle("hidden", drawerView !== "fields");
    els.jsonBody.classList.toggle("hidden", drawerView !== "json");
  }

  function openEventDrawer(obj) {
    activeEvent = obj;
    const fmt = window.RawFormatter.toRawFormat(obj);
    const badges = window.RawFormatter.detectBadges(obj);
    const decoded = window.RawFormatter.decodeBase64Enc(obj);
    els.drawerTitle.textContent = fmt.format;
    els.rawBody.textContent = fmt.raw;
    els.jsonBody.textContent = JSON.stringify(obj, null, 2);
    els.drawerBadges.innerHTML = badges.length
      ? badges.map((b) => `<span class="dbadge ${b.sev}">${esc(b.text)}</span>`).join("")
      : `<span class="dbadge ok">No heuristic flags</span>`;
    if (decoded) {
      els.drawerDecoded.classList.remove("hidden");
      els.drawerDecoded.textContent = `Decoded -enc (UTF-16LE):\n${decoded}`;
    } else {
      els.drawerDecoded.classList.add("hidden");
      els.drawerDecoded.textContent = "";
    }
    const rowsHtml = Object.entries(obj).map(([k, v]) => {
      const tip = window.RawFormatter.getTip(k, lang);
      return `<tr><td><strong>${esc(k)}</strong></td><td>${esc(v)}</td><td class="tip ${lang === "ar" ? "rtl" : ""}">${esc(tip || "—")}</td></tr>`;
    }).join("");
    els.fieldsBody.innerHTML = `<table><thead><tr><th>Field</th><th>Value</th><th>${lang === "ar" ? "الشرح" : "Meaning"}</th></tr></thead><tbody>${rowsHtml}</tbody></table>`;
    renderDrawerView();
    els.jsonDrawer.classList.remove("hidden");
  }

  function exportRawLogs() {
    if (!lastResult.rows.length) return;
    const lines = lastResult.rows.map((r) => window.RawFormatter.toRawFormat(r).raw);
    const blob = new Blob([lines.join("\n") + "\n"], { type: "text/plain;charset=utf-8;" });
    const a = document.createElement("a");
    const url = URL.createObjectURL(blob);
    a.href = url;
    a.download = `${activeLab.id}_raw_events.log`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function executeQuery() {
    els.errorBanner.classList.add("hidden");
    try {
      const q = els.queryInput.value;
      const isFalcon = activeLab.engine === "falcon" || activeLab.id === "falcon";
      const res = isFalcon
        ? window.FalconEngine.runFalcon(q, activeLogs)
        : window.KqlEngine.runKql(q, activeLogs);
      lastResult = res;
      sortState = { col: null, dir: 1 };
      els.resTime.textContent = `${res.elapsedMs} ms`;
      renderResultsTable();
    } catch (err) {
      els.errorBanner.textContent = `Query Error: ${err.message}`;
      els.errorBanner.classList.remove("hidden");
    }
  }

  function exportCsv() {
    if (!lastResult.rows.length) return;
    const cols = lastResult.columns;
    const csvEsc = (v) => '"' + String(v ?? "").replace(/"/g, '""') + '"';
    const lines = [cols.join(",")].concat(lastResult.rows.map((r) => cols.map((c) => csvEsc(r[c])).join(",")));
    const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8;" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `${activeLab.id}_results.csv`;
    a.click();
  }

  async function selectLab(labId) {
    activeLab = labsConfig.labs.find((l) => l.id === labId) || labsConfig.labs[0];
    renderLabSwitch();
    els.consoleLabel.textContent = `${activeLab.platform} — ${activeLab.codename}`;
    els.downloadData.href = activeLab.dataFile;
    els.downloadData.download = `${activeLab.id}_logs.json`;
    els.queryInput.value = activeLab.defaultQuery;

    const resp = await fetch(activeLab.dataFile);
    activeLogs = await resp.json();
    renderBriefing();
    renderSchema();
    renderChallenges();
    executeQuery();
  }

  async function init() {
    const resp = await fetch("data/labs.json");
    labsConfig = await resp.json();

    document.querySelectorAll(".stab").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".stab").forEach((b) => b.classList.remove("active"));
        document.querySelectorAll(".tab-pane").forEach((p) => p.classList.remove("active"));
        btn.classList.add("active");
        document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
      });
    });

    els.runBtn.addEventListener("click", executeQuery);
    els.clearBtn.addEventListener("click", () => { els.queryInput.value = ""; els.queryInput.focus(); });
    els.queryInput.addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key === "Enter") { e.preventDefault(); executeQuery(); }
    });
    els.resultFilter.addEventListener("input", renderResultsTable);
    els.exportCsvBtn.addEventListener("click", exportCsv);
    els.exportRawBtn.addEventListener("click", exportRawLogs);
    els.langToggle.addEventListener("click", () => {
      lang = lang === "en" ? "ar" : "en";
      localStorage.setItem("soc_labs_lang", lang);
      renderBriefing();
      renderChallenges();
      if (activeEvent && !els.jsonDrawer.classList.contains("hidden")) openEventDrawer(activeEvent);
    });
    document.querySelectorAll(".dtab").forEach((btn) => {
      btn.addEventListener("click", () => { drawerView = btn.dataset.dview; renderDrawerView(); });
    });
    els.resetProgress.addEventListener("click", () => {
      if (!activeLab) return;
      activeLab.challenges.forEach((c) => delete solved[c.id]);
      saveProgress();
      renderChallenges();
    });
    els.closeDrawerBtn.addEventListener("click", () => els.jsonDrawer.classList.add("hidden"));
    els.copyJsonBtn.addEventListener("click", () => {
      const payload = drawerView === "raw"
        ? els.rawBody.textContent
        : drawerView === "fields" && activeEvent
          ? Object.entries(activeEvent).map(([k, v]) => `${k}: ${v}`).join("\n")
          : els.jsonBody.textContent;
      navigator.clipboard?.writeText(payload || "");
      els.copyJsonBtn.textContent = "Copied!";
      setTimeout(() => { els.copyJsonBtn.textContent = "Copy"; }, 1200);
    });

    await selectLab(labsConfig.labs[0].id);
  }

  init().catch((err) => {
    els.errorBanner.textContent = `Failed to load labs: ${err.message}`;
    els.errorBanner.classList.remove("hidden");
  });
})();
