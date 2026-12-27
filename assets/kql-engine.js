/* Client-side KQL-subset query engine for soc-interactive-labs (works in Browser + Node.js) */
(function (globalScope) {
  "use strict";

  function splitOutsideQuotes(str, sep) {
    const out = [];
    let cur = "";
    let quote = null;
    let paren = 0;
    let bracket = 0;
    for (let i = 0; i < str.length; i++) {
      const ch = str[i];
      if (quote) {
        cur += ch;
        if (ch === "\\" && i + 1 < str.length) {
          cur += str[++i];
        } else if (ch === quote) {
          quote = null;
        }
        continue;
      }
      if (ch === '"' || ch === "'") {
        quote = ch;
        cur += ch;
      } else if (ch === "(") {
        paren++;
        cur += ch;
      } else if (ch === ")") {
        paren = Math.max(0, paren - 1);
        cur += ch;
      } else if (ch === "[") {
        bracket++;
        cur += ch;
      } else if (ch === "]") {
        bracket = Math.max(0, bracket - 1);
        cur += ch;
      } else if (ch === sep && paren === 0 && bracket === 0) {
        out.push(cur.trim());
        cur = "";
      } else {
        cur += ch;
      }
    }
    if (cur.trim()) out.push(cur.trim());
    return out;
  }

  function stripComments(query) {
    return query
      .split(/\r?\n/)
      .map((line) => {
        let quote = null;
        for (let i = 0; i < line.length; i++) {
          const ch = line[i];
          if (quote) {
            if (ch === "\\" && i + 1 < line.length) i++;
            else if (ch === quote) quote = null;
          } else if (ch === '"' || ch === "'") {
            quote = ch;
          } else if (ch === "/" && line[i + 1] === "/") {
            return line.slice(0, i);
          }
        }
        return line;
      })
      .join("\n")
      .trim();
  }

  function unquote(val) {
    const s = String(val).trim();
    if (s.startsWith('@"') && s.endsWith('"')) return s.slice(2, -1).replace(/""/g, '"');
    if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
      return s.slice(1, -1).replace(/\\(.)/g, "$1");
    }
    return s;
  }

  function parseList(raw, vars) {
    const s = raw.trim();
    if (vars && Object.prototype.hasOwnProperty.call(vars, s)) {
      return Array.isArray(vars[s]) ? vars[s] : [vars[s]];
    }
    const inner = s.startsWith("(") && s.endsWith(")") ? s.slice(1, -1) : s;
    return splitOutsideQuotes(inner, ",").map((item) => {
      const t = item.trim();
      if (vars && Object.prototype.hasOwnProperty.call(vars, t)) return vars[t];
      return unquote(t);
    });
  }

  function getField(row, name) {
    if (Object.prototype.hasOwnProperty.call(row, name)) return row[name];
    const lower = name.toLowerCase();
    for (const k of Object.keys(row)) {
      if (k.toLowerCase() === lower) return row[k];
    }
    return undefined;
  }

  function splitTopLogical(expr, opWord) {
    const parts = [];
    let cur = "";
    let quote = null;
    let paren = 0;
    const re = new RegExp(`^\\b${opWord}\\b`, "i");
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
      if (paren === 0) {
        const prevChar = i === 0 ? " " : expr[i - 1];
        if (/\s|\)/.test(prevChar) && re.test(expr.slice(i))) {
          parts.push(cur.trim());
          cur = "";
          i += opWord.length - 1;
          continue;
        }
      }
      cur += ch;
    }
    if (cur.trim()) parts.push(cur.trim());
    return parts;
  }

  function stripOuterParens(expr) {
    let s = expr.trim();
    while (s.startsWith("(") && s.endsWith(")")) {
      let depth = 0;
      let quote = null;
      let wrapsAll = true;
      for (let i = 0; i < s.length - 1; i++) {
        const ch = s[i];
        if (quote) {
          if (ch === "\\" && i + 1 < s.length) i++;
          else if (ch === quote) quote = null;
          continue;
        }
        if (ch === '"' || ch === "'") quote = ch;
        else if (ch === "(") depth++;
        else if (ch === ")") {
          depth--;
          if (depth === 0) {
            wrapsAll = false;
            break;
          }
        }
      }
      if (wrapsAll) s = s.slice(1, -1).trim();
      else break;
    }
    return s;
  }

  function evalCondition(row, rawExpr, vars) {
    const expr = stripOuterParens(rawExpr);
    if (!expr) return true;

    const orParts = splitTopLogical(expr, "or");
    if (orParts.length > 1) return orParts.some((p) => evalCondition(row, p, vars));

    const andParts = splitTopLogical(expr, "and");
    if (andParts.length > 1) return andParts.every((p) => evalCondition(row, p, vars));

    if (/^not\s+/i.test(expr)) {
      return !evalCondition(row, expr.replace(/^not\s+/i, ""), vars);
    }

    let m = expr.match(/^isnotempty\(([^)]+)\)$/i);
    if (m) {
      const v = getField(row, m[1].trim());
      return v !== undefined && v !== null && String(v).trim() !== "";
    }
    m = expr.match(/^isempty\(([^)]+)\)$/i);
    if (m) {
      const v = getField(row, m[1].trim());
      return v === undefined || v === null || String(v).trim() === "";
    }

    // Ignore ago(...) filters nicely because our lab logs are static historical snapshots
    if (/\bago\(/i.test(expr)) return true;

    // field op value
    const opMatch = expr.match(
      /^([A-Za-z_][A-Za-z0-9_]*)\s+(has_any|has_all|!has|has|!contains|contains|startswith|endswith|!in~|in~|!in|in|=~|!~|==|!=|>=|<=|>|<)\s+([\s\S]+)$/i
    );
    if (!opMatch) return true;

    const field = opMatch[1];
    const op = opMatch[2].toLowerCase();
    const rhsRaw = opMatch[3].trim();
    const lhsVal = getField(row, field);
    const lhsStr = lhsVal === undefined || lhsVal === null ? "" : String(lhsVal);
    const lhsLow = lhsStr.toLowerCase();

    if (op === "has_any") {
      const vals = parseList(rhsRaw, vars);
      return vals.some((v) => lhsLow.includes(String(v).toLowerCase()));
    }
    if (op === "has_all") {
      const vals = parseList(rhsRaw, vars);
      return vals.every((v) => lhsLow.includes(String(v).toLowerCase()));
    }
    if (op === "in~" || op === "in") {
      const vals = parseList(rhsRaw, vars);
      return op === "in~"
        ? vals.some((v) => lhsLow === String(v).toLowerCase())
        : vals.some((v) => lhsStr === String(v));
    }
    if (op === "!in~" || op === "!in") {
      const vals = parseList(rhsRaw, vars);
      return op === "!in~"
        ? vals.every((v) => lhsLow !== String(v).toLowerCase())
        : vals.every((v) => lhsStr !== String(v));
    }

    const rhsUnq = vars && Object.prototype.hasOwnProperty.call(vars, rhsRaw)
      ? String(vars[rhsRaw])
      : unquote(rhsRaw);
    const rhsLow = rhsUnq.toLowerCase();

    switch (op) {
      case "==": return lhsStr === rhsUnq || String(lhsVal) === rhsUnq;
      case "!=": return lhsStr !== rhsUnq;
      case "=~": return lhsLow === rhsLow;
      case "!~": return lhsLow !== rhsLow;
      case "has":
      case "contains": return lhsLow.includes(rhsLow);
      case "!has":
      case "!contains": return !lhsLow.includes(rhsLow);
      case "startswith": return lhsLow.startsWith(rhsLow);
      case "endswith": return lhsLow.endsWith(rhsLow);
      case ">": return Number(lhsVal) > Number(rhsUnq);
      case "<": return Number(lhsVal) < Number(rhsUnq);
      case ">=": return Number(lhsVal) >= Number(rhsUnq);
      case "<=": return Number(lhsVal) <= Number(rhsUnq);
      default: return true;
    }
  }

  function bucketTime(iso, spec) {
    const m = String(spec).trim().match(/^(\d+)([smhd])$/i);
    if (!m || !iso) return iso;
    const ms = Number(m[1]) * ({ s: 1000, m: 60000, h: 3600000, d: 86400000 }[m[2].toLowerCase()] || 60000);
    const t = Date.parse(iso);
    if (Number.isNaN(t)) return iso;
    return new Date(Math.floor(t / ms) * ms).toISOString();
  }

  function runKql(queryText, allEvents) {
    const startMs = Date.now();
    const cleaned = stripComments(queryText);
    if (!cleaned) {
      throw new Error("Query is empty. Enter a table name like DeviceProcessEvents.");
    }

    const vars = {};
    const stmts = splitOutsideQuotes(cleaned, ";");
    let mainQuery = "";
    for (const st of stmts) {
      const letM = st.match(/^let\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([\s\S]+)$/i);
      if (letM) {
        const name = letM[1];
        const rhs = letM[2].trim();
        const dynM = rhs.match(/^dynamic\((\[[\s\S]*\])\)$/i);
        if (dynM) {
          vars[name] = JSON.parse(dynM[1]);
        } else {
          vars[name] = unquote(rhs);
        }
      } else {
        mainQuery = st;
      }
    }

    const stages = splitOutsideQuotes(mainQuery, "|");
    const tableName = stages.shift().trim();
    if (!tableName) throw new Error("Missing table name (e.g., DeviceProcessEvents).");

    let rows;
    if (/^allevents$/i.test(tableName) || tableName === "*") {
      rows = allEvents.map((r) => ({ ...r }));
    } else {
      const known = new Set(allEvents.map((e) => e.Table));
      if (!known.has(tableName)) {
        throw new Error(`Unknown table '${tableName}'. Available tables: ${Array.from(known).sort().join(", ")}`);
      }
      rows = allEvents.filter((e) => e.Table === tableName).map((r) => ({ ...r }));
    }

    let columns = null;
    for (const stage of stages) {
      const s = stage.trim();
      if (!s) continue;

      if (/^where\s+/i.test(s)) {
        const expr = s.replace(/^where\s+/i, "");
        rows = rows.filter((r) => evalCondition(r, expr, vars));
      } else if (/^project\s+/i.test(s)) {
        const specs = splitOutsideQuotes(s.replace(/^project\s+/i, ""), ",");
        columns = [];
        const mapped = specs.map((sp) => {
          const eq = sp.match(/^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([\s\S]+)$/);
          if (eq) {
            columns.push(eq[1]);
            return { alias: eq[1], src: eq[2].trim() };
          }
          columns.push(sp.trim());
          return { alias: sp.trim(), src: sp.trim() };
        });
        rows = rows.map((r) => {
          const obj = {};
          for (const m of mapped) obj[m.alias] = getField(r, m.src) ?? "";
          return obj;
        });
      } else if (/^extend\s+/i.test(s)) {
        const specs = splitOutsideQuotes(s.replace(/^extend\s+/i, ""), ",");
        for (const sp of specs) {
          const eq = sp.match(/^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([\s\S]+)$/);
          if (!eq) continue;
          const alias = eq[1];
          const rhs = eq[2].trim();
          const exM = rhs.match(/^extract\(\s*(@?"[^"]*"|'[^']*')\s*,\s*(\d+)\s*,\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)$/i);
          if (exM) {
            const re = new RegExp(unquote(exM[1]), "i");
            const grp = Number(exM[2]);
            const col = exM[3];
            rows = rows.map((r) => {
              const hit = re.exec(String(getField(r, col) ?? ""));
              return { ...r, [alias]: hit ? (hit[grp] || "") : "" };
            });
          } else {
            rows = rows.map((r) => ({ ...r, [alias]: getField(r, rhs) ?? unquote(rhs) }));
          }
        }
      } else if (/^summarize\s+/i.test(s)) {
        const body = s.replace(/^summarize\s+/i, "");
        const bySplit = body.split(/\s+by\s+/i);
        const aggSpecs = splitOutsideQuotes(bySplit[0], ",");
        const groupSpecs = bySplit[1] ? splitOutsideQuotes(bySplit[1], ",") : [];

        const groups = new Map();
        for (const r of rows) {
          const gVals = {};
          const keyParts = [];
          for (const gs of groupSpecs) {
            const bm = gs.match(/^bin\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,\s*([^)]+)\s*\)$/i);
            if (bm) {
              const bVal = bucketTime(getField(r, bm[1]), bm[2]);
              gVals[bm[1]] = bVal;
              keyParts.push(bVal);
            } else {
              const v = getField(r, gs) ?? "";
              gVals[gs] = v;
              keyParts.push(String(v));
            }
          }
          const key = keyParts.join("||");
          if (!groups.has(key)) groups.set(key, { gVals, items: [] });
          groups.get(key).items.push(r);
        }

        const outRows = [];
        for (const grp of groups.values()) {
          const obj = { ...grp.gVals };
          for (const ag of aggSpecs) {
            const eq = ag.match(/^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([\s\S]+)$/);
            const fnExpr = (eq ? eq[2] : ag).trim();
            const fnM = fnExpr.match(/^([a-z_]+)\(\s*([^)]*)\s*\)$/i);
            if (!fnM) continue;
            const fn = fnM[1].toLowerCase();
            const arg = fnM[2].split(",")[0].trim();
            const alias = eq ? eq[1] : `${fn}_${arg || "rows"}`;
            if (fn === "count") {
              obj[alias] = grp.items.length;
            } else if (fn === "sum") {
              obj[alias] = grp.items.reduce((acc, x) => acc + (Number(getField(x, arg)) || 0), 0);
            } else if (fn === "dcount") {
              obj[alias] = new Set(grp.items.map((x) => getField(x, arg)).filter((v) => v !== undefined && v !== "")).size;
            } else if (fn === "make_set") {
              obj[alias] = Array.from(new Set(grp.items.map((x) => getField(x, arg)).filter((v) => v !== undefined && v !== ""))).join(", ");
            } else if (fn === "min") {
              const vals = grp.items.map((x) => String(getField(x, arg) ?? "")).sort();
              obj[alias] = vals[0] || "";
            } else if (fn === "max") {
              const vals = grp.items.map((x) => String(getField(x, arg) ?? "")).sort();
              obj[alias] = vals[vals.length - 1] || "";
            }
          }
          outRows.push(obj);
        }
        rows = outRows;
        columns = rows.length ? Object.keys(rows[0]) : [];
      } else if (/^(order|sort)\s+by\s+/i.test(s)) {
        const specs = splitOutsideQuotes(s.replace(/^(order|sort)\s+by\s+/i, ""), ",");
        rows.sort((a, b) => {
          for (const sp of specs) {
            const parts = sp.trim().split(/\s+/);
            const col = parts[0];
            const dir = (parts[1] || "desc").toLowerCase() === "asc" ? 1 : -1;
            const av = getField(a, col);
            const bv = getField(b, col);
            if (typeof av === "number" && typeof bv === "number") {
              if (av !== bv) return (av - bv) * dir;
            } else {
              const cmp = String(av ?? "").localeCompare(String(bv ?? ""));
              if (cmp !== 0) return cmp * dir;
            }
          }
          return 0;
        });
      } else if (/^(take|limit)\s+(\d+)/i.test(s)) {
        const n = Number(s.match(/^(?:take|limit)\s+(\d+)/i)[1]);
        rows = rows.slice(0, n);
      } else if (/^top\s+(\d+)\s+by\s+(\S+)(?:\s+(asc|desc))?/i.test(s)) {
        const tm = s.match(/^top\s+(\d+)\s+by\s+(\S+)(?:\s+(asc|desc))?/i);
        const n = Number(tm[1]);
        const col = tm[2];
        const dir = (tm[3] || "desc").toLowerCase() === "asc" ? 1 : -1;
        rows.sort((a, b) => {
          const av = getField(a, col);
          const bv = getField(b, col);
          if (typeof av === "number" && typeof bv === "number") return (av - bv) * dir;
          return String(av ?? "").localeCompare(String(bv ?? "")) * dir;
        });
        rows = rows.slice(0, n);
      } else if (/^distinct\s+/i.test(s)) {
        const cols = splitOutsideQuotes(s.replace(/^distinct\s+/i, ""), ",");
        const seen = new Set();
        const out = [];
        for (const r of rows) {
          const obj = {};
          for (const c of cols) obj[c] = getField(r, c) ?? "";
          const key = JSON.stringify(obj);
          if (!seen.has(key)) {
            seen.add(key);
            out.push(obj);
          }
        }
        rows = out;
        columns = cols;
      } else if (/^count$/i.test(s)) {
        rows = [{ Count: rows.length }];
        columns = ["Count"];
      } else {
        throw new Error(`Unsupported KQL operator: '${s}'`);
      }
    }

    if (!columns) {
      const colSet = new Set();
      for (const r of rows.slice(0, 50)) {
        Object.keys(r).forEach((k) => { if (k !== "Table") colSet.add(k); });
      }
      columns = Array.from(colSet);
    }

    return {
      table: tableName,
      columns,
      rows,
      totalRows: rows.length,
      elapsedMs: Date.now() - startMs,
    };
  }

  const api = { runKql };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  globalScope.KqlEngine = api;
})(typeof window !== "undefined" ? window : globalThis);
