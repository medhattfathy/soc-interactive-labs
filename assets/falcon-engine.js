/* Client-side CrowdStrike Falcon Event Search engine (works in Browser + Node.js) */
(function (globalScope) {
  "use strict";

  function splitPipes(str) {
    const out = [];
    let cur = "";
    let quote = null;
    let paren = 0;
    for (let i = 0; i < str.length; i++) {
      const ch = str[i];
      if (quote) {
        cur += ch;
        if (ch === "\\" && i + 1 < str.length) cur += str[++i];
        else if (ch === quote) quote = null;
      } else if (ch === '"' || ch === "'") {
        quote = ch;
        cur += ch;
      } else if (ch === "(") {
        paren++;
        cur += ch;
      } else if (ch === ")") {
        paren = Math.max(0, paren - 1);
        cur += ch;
      } else if (ch === "|" && paren === 0) {
        out.push(cur.trim());
        cur = "";
      } else {
        cur += ch;
      }
    }
    if (cur.trim()) out.push(cur.trim());
    return out;
  }

  function stripComments(q) {
    return q
      .split(/\r?\n/)
      .filter((line) => !line.trim().startsWith("//"))
      .join("\n")
      .trim();
  }

  function unquote(s) {
    const t = String(s).trim();
    if ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))) {
      return t.slice(1, -1).replace(/\\(.)/g, "$1");
    }
    return t;
  }

  function getField(row, name) {
    if (Object.prototype.hasOwnProperty.call(row, name)) return row[name];
    const low = name.toLowerCase();
    for (const k of Object.keys(row)) {
      if (k.toLowerCase() === low) return row[k];
    }
    return undefined;
  }

  function wildcardToRegex(pat) {
    const esc = pat.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
    return new RegExp(`^${esc}$`, "i");
  }

  function ipToLong(ip) {
    const p = String(ip).split(".").map(Number);
    if (p.length !== 4 || p.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return null;
    return (((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3]) >>> 0;
  }

  function cidrMatch(cidr, ip) {
    const [base, bitsStr] = cidr.split("/");
    const bits = Number(bitsStr);
    const bLong = ipToLong(base);
    const iLong = ipToLong(ip);
    if (bLong === null || iLong === null || Number.isNaN(bits)) return false;
    const mask = bits === 0 ? 0 : (~((1 << (32 - bits)) - 1)) >>> 0;
    return (bLong & mask) === (iLong & mask);
  }

  function splitLogical(expr, word) {
    const parts = [];
    let cur = "";
    let quote = null;
    let paren = 0;
    const re = new RegExp(`^\\b${word}\\b`, "i");
    for (let i = 0; i < expr.length; i++) {
      const ch = expr[i];
      if (quote) {
        cur += ch;
        if (ch === "\\" && i + 1 < expr.length) cur += expr[++i];
        else if (ch === quote) quote = null;
        continue;
      }
      if (ch === '"' || ch === "'") {
        quote = ch;
        cur += ch;
        continue;
      }
      if (ch === "(") paren++;
      else if (ch === ")") paren = Math.max(0, paren - 1);
      if (paren === 0 && (i === 0 || /[\s)]/.test(expr[i - 1])) && re.test(expr.slice(i))) {
        parts.push(cur.trim());
        cur = "";
        i += word.length - 1;
        continue;
      }
      cur += ch;
    }
    if (cur.trim()) parts.push(cur.trim());
    return parts;
  }

  function stripOuterParens(s) {
    let str = s.trim();
    while (str.startsWith("(") && str.endsWith(")")) {
      let depth = 0, quote = null, wraps = true;
      for (let i = 0; i < str.length - 1; i++) {
        const ch = str[i];
        if (quote) {
          if (ch === "\\" && i + 1 < str.length) i++;
          else if (ch === quote) quote = null;
          continue;
        }
        if (ch === '"' || ch === "'") quote = ch;
        else if (ch === "(") depth++;
        else if (ch === ")") {
          depth--;
          if (depth === 0) { wraps = false; break; }
        }
      }
      if (wraps) str = str.slice(1, -1).trim();
      else break;
    }
    return str;
  }

  function evalWhere(row, raw) {
    const expr = stripOuterParens(raw);
    if (!expr) return true;

    const orP = splitLogical(expr, "OR");
    if (orP.length > 1) return orP.some((p) => evalWhere(row, p));
    const andP = splitLogical(expr, "AND");
    if (andP.length > 1) return andP.every((p) => evalWhere(row, p));

    if (/^NOT\s+/i.test(expr)) return !evalWhere(row, expr.replace(/^NOT\s+/i, ""));

    let m = expr.match(/^match\(\s*([A-Za-z0-9_]+)\s*,\s*(".*?"|'.*?')\s*\)$/i);
    if (m) {
      const val = String(getField(row, m[1]) ?? "");
      const pat = unquote(m[2]).replace(/^\(\?i\)/, "");
      return new RegExp(pat, "i").test(val);
    }

    m = expr.match(/^cidrmatch\(\s*(".*?"|'.*?')\s*,\s*([A-Za-z0-9_]+)\s*\)$/i);
    if (m) {
      return cidrMatch(unquote(m[1]), getField(row, m[2]));
    }

    m = expr.match(/^isnotnull\(\s*([A-Za-z0-9_]+)\s*\)$/i);
    if (m) {
      const v = getField(row, m[1]);
      return v !== undefined && v !== null && String(v) !== "";
    }

    m = expr.match(/^([A-Za-z0-9_]+)\s+IN\s*\(([^)]+)\)$/i);
    if (m) {
      const val = String(getField(row, m[1]) ?? "").toLowerCase();
      const opts = m[2].split(",").map((x) => unquote(x).toLowerCase());
      return opts.includes(val);
    }

    m = expr.match(/^([A-Za-z0-9_]+)\s*(!=|>=|<=|=|>|<)\s*([\s\S]+)$/);
    if (m) {
      const field = m[1];
      const op = m[2];
      const rhs = unquote(m[3]);
      const lv = getField(row, field);
      const ls = lv === undefined || lv === null ? "" : String(lv);
      if (op === "=") {
        if (rhs.includes("*")) return wildcardToRegex(rhs).test(ls);
        return ls.toLowerCase() === rhs.toLowerCase();
      }
      if (op === "!=") return ls.toLowerCase() !== rhs.toLowerCase();
      const ln = Number(lv), rn = Number(rhs);
      if (!Number.isNaN(ln) && !Number.isNaN(rn)) {
        if (op === ">") return ln > rn;
        if (op === "<") return ln < rn;
        if (op === ">=") return ln >= rn;
        if (op === "<=") return ln <= rn;
      }
    }
    return true;
  }

  function applyInitialSearch(rows, searchText) {
    const t = searchText.trim();
    if (!t || t === "*") return rows;

    // Parse simple space-separated field=val, field IN (...), or OR clauses
    const orGroups = splitLogical(t, "OR");
    return rows.filter((row) =>
      orGroups.some((grp) => {
        const cleaned = stripOuterParens(grp);
        // Handle field IN (a, b)
        const inRe = /([A-Za-z0-9_]+)\s+IN\s*\(([^)]+)\)/gi;
        let rem = cleaned;
        let ok = true;
        rem = rem.replace(inRe, (_, f, list) => {
          const val = String(getField(row, f) ?? "").toLowerCase();
          const vals = list.split(",").map((x) => unquote(x).toLowerCase());
          if (!vals.includes(val)) ok = false;
          return " ";
        });
        if (!ok) return false;

        // Handle field=value pairs
        const kvRe = /([A-Za-z0-9_]+)=("[^"]*"|'[^']*'|[^\s)]+)/g;
        let match;
        while ((match = kvRe.exec(rem)) !== null) {
          const f = match[1];
          const v = unquote(match[2]);
          const lv = String(getField(row, f) ?? "");
          if (v.includes("*")) {
            if (!wildcardToRegex(v).test(lv)) return false;
          } else if (lv.toLowerCase() !== v.toLowerCase()) {
            return false;
          }
        }
        return true;
      })
    );
  }

  function bucketIso(iso, spec) {
    const m = String(spec).match(/^(\d+)([smhd])$/i);
    if (!m || !iso) return iso;
    const ms = Number(m[1]) * ({ s: 1000, m: 60000, h: 3600000, d: 86400000 }[m[2].toLowerCase()] || 60000);
    const t = Date.parse(iso);
    if (Number.isNaN(t)) return iso;
    return new Date(Math.floor(t / ms) * ms).toISOString();
  }

  function runFalcon(queryText, allEvents) {
    const startMs = Date.now();
    const cleaned = stripComments(queryText);
    if (!cleaned) throw new Error("Query is empty. Start with e.g. event_simpleName=ProcessRollup2");

    const stages = splitPipes(cleaned);
    let rows = allEvents.map((e) => ({ ...e }));
    rows = applyInitialSearch(rows, stages.shift());

    let columns = null;
    for (const stage of stages) {
      const s = stage.trim();
      if (!s) continue;

      if (/^where\s+/i.test(s)) {
        rows = rows.filter((r) => evalWhere(r, s.replace(/^where\s+/i, "")));
      } else if (/^search\s+/i.test(s)) {
        rows = applyInitialSearch(rows, s.replace(/^search\s+/i, ""));
      } else if (/^rex\s+field=/i.test(s)) {
        const rm = s.match(/^rex\s+field=([A-Za-z0-9_]+)\s+"([\s\S]+)"$/i);
        if (rm) {
          const srcCol = rm[1];
          const rx = new RegExp(rm[2], "i");
          rows = rows.map((r) => {
            const hit = rx.exec(String(getField(r, srcCol) ?? ""));
            if (hit && hit.groups) return { ...r, ...hit.groups };
            return r;
          });
        }
      } else if (/^bucket\s+_time\s+span=/i.test(s)) {
        const span = s.match(/span=(\S+)/i)[1];
        rows = rows.map((r) => ({ ...r, _time: bucketIso(r._time, span) }));
      } else if (/^eval\s+/i.test(s)) {
        const em = s.match(/^eval\s+([A-Za-z0-9_]+)\s*=\s*len\(\s*([A-Za-z0-9_]+)\s*\)$/i);
        if (em) {
          rows = rows.map((r) => ({ ...r, [em[1]]: String(getField(r, em[2]) ?? "").length }));
        }
      } else if (/^eventstats\s+/i.test(s)) {
        const m = s.match(/^eventstats\s+dc\(\s*([A-Za-z0-9_]+)\s*\)\s+as\s+([A-Za-z0-9_]+)\s+by\s+(.+)$/i);
        if (m) {
          const [, targetCol, alias, byRaw] = m;
          const byCols = byRaw.split(",").map((x) => x.trim());
          const counts = new Map();
          for (const r of rows) {
            const k = byCols.map((c) => getField(r, c) ?? "").join("||");
            if (!counts.has(k)) counts.set(k, new Set());
            counts.get(k).add(getField(r, targetCol) ?? "");
          }
          rows = rows.map((r) => {
            const k = byCols.map((c) => getField(r, c) ?? "").join("||");
            return { ...r, [alias]: counts.get(k).size };
          });
        }
      } else if (/^stats\s+/i.test(s)) {
        const body = s.replace(/^stats\s+/i, "");
        const bySplit = body.split(/\s+by\s+/i);
        const aggText = bySplit[0].trim();
        const byCols = bySplit[1] ? bySplit[1].split(",").map((x) => x.trim()) : [];

        // Tokenize aggregations supporting count, count(eval(...)), dc(field), values(field), sum(field)
        const aggs = [];
        const aggRe = /(count|dc|values|sum|min|max)(?:\(([^()]*(?:\([^()]*\)[^()]*)*)\))?(?:\s+as\s+([A-Za-z0-9_]+))?/gi;
        let am;
        while ((am = aggRe.exec(aggText)) !== null) {
          aggs.push({
            fn: am[1].toLowerCase(),
            arg: (am[2] || "").trim(),
            alias: am[3] || (am[2] ? `${am[1]}_${am[2].replace(/\W+/g, "_")}` : am[1]),
          });
        }

        const groups = new Map();
        for (const r of rows) {
          const key = byCols.map((c) => getField(r, c) ?? "").join("||");
          if (!groups.has(key)) {
            const gObj = {};
            for (const c of byCols) gObj[c] = getField(r, c) ?? "";
            groups.set(key, { gObj, items: [] });
          }
          groups.get(key).items.push(r);
        }

        const out = [];
        for (const g of groups.values()) {
          const obj = { ...g.gObj };
          for (const ag of aggs) {
            if (ag.fn === "count") {
              if (/^eval\(/i.test(ag.arg)) {
                const inner = ag.arg.slice(5, -1);
                obj[ag.alias] = g.items.filter((x) => evalWhere(x, inner)).length;
              } else {
                obj[ag.alias] = g.items.length;
              }
            } else if (ag.fn === "dc") {
              const ifM = ag.arg.match(/^eval\(if\((.+?),\s*([A-Za-z0-9_]+)\s*,\s*null\(\)\)\)$/i);
              if (ifM) {
                obj[ag.alias] = new Set(
                  g.items.filter((x) => evalWhere(x, ifM[1])).map((x) => getField(x, ifM[2])).filter(Boolean)
                ).size;
              } else {
                obj[ag.alias] = new Set(g.items.map((x) => getField(x, ag.arg)).filter((v) => v !== undefined && v !== "")).size;
              }
            } else if (ag.fn === "values") {
              const ifM = ag.arg.match(/^eval\(if\((.+?),\s*([A-Za-z0-9_]+)\s*,\s*null\(\)\)\)$/i);
              const vals = ifM
                ? g.items.filter((x) => evalWhere(x, ifM[1])).map((x) => getField(x, ifM[2]))
                : g.items.map((x) => getField(x, ag.arg));
              obj[ag.alias] = Array.from(new Set(vals.filter((v) => v !== undefined && v !== ""))).join(", ");
            } else if (ag.fn === "sum") {
              obj[ag.alias] = g.items.reduce((acc, x) => acc + (Number(getField(x, ag.arg)) || 0), 0);
            } else if (ag.fn === "min") {
              obj[ag.alias] = g.items.map((x) => String(getField(x, ag.arg) ?? "")).sort()[0] || "";
            } else if (ag.fn === "max") {
              const vs = g.items.map((x) => String(getField(x, ag.arg) ?? "")).sort();
              obj[ag.alias] = vs[vs.length - 1] || "";
            }
          }
          out.push(obj);
        }
        rows = out;
        columns = rows.length ? Object.keys(rows[0]) : [];
      } else if (/^table\s+/i.test(s)) {
        columns = s.replace(/^table\s+/i, "").split(",").map((x) => x.trim()).filter(Boolean);
        rows = rows.map((r) => {
          const obj = {};
          for (const c of columns) obj[c] = getField(r, c) ?? "";
          return obj;
        });
      } else if (/^sort\s+/i.test(s)) {
        const sm = s.replace(/^sort\s+/i, "").trim();
        const desc = sm.startsWith("-");
        const col = sm.replace(/^[-+]\s*/, "").trim();
        rows.sort((a, b) => {
          const av = getField(a, col);
          const bv = getField(b, col);
          const cmp = typeof av === "number" && typeof bv === "number"
            ? av - bv
            : String(av ?? "").localeCompare(String(bv ?? ""));
          return desc ? -cmp : cmp;
        });
      } else if (/^head\s+(\d+)/i.test(s)) {
        rows = rows.slice(0, Number(s.match(/^head\s+(\d+)/i)[1]));
      } else if (/^tail\s+(\d+)/i.test(s)) {
        rows = rows.slice(-Number(s.match(/^tail\s+(\d+)/i)[1]));
      } else {
        throw new Error(`Unsupported Falcon operator: '${s}'`);
      }
    }

    if (!columns) {
      const colSet = new Set();
      for (const r of rows.slice(0, 50)) Object.keys(r).forEach((k) => colSet.add(k));
      columns = Array.from(colSet);
    }

    return {
      columns,
      rows,
      totalRows: rows.length,
      elapsedMs: Date.now() - startMs,
    };
  }

  const api = { runFalcon };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  globalScope.FalconEngine = api;
})(typeof window !== "undefined" ? window : globalThis);
