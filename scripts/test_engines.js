/* Automated Node.js test verifying ALL 16 lab solution queries return valid matches! */
"use strict";
const fs = require("fs");
const path = require("path");
const { runKql } = require("../assets/kql-engine.js");
const { runFalcon } = require("../assets/falcon-engine.js");

const root = path.resolve(__dirname, "..");
const labsDoc = JSON.parse(fs.readFileSync(path.join(root, "data/labs.json"), "utf8"));

let passed = 0;
let failed = 0;

for (const lab of labsDoc.labs) {
  const logs = JSON.parse(fs.readFileSync(path.join(root, lab.dataFile), "utf8"));
  console.log(`\n=== ${lab.id.toUpperCase()}: ${lab.codename} (${logs.length} events) ===`);

  for (const ch of lab.challenges) {
    try {
      const isFalcon = lab.engine === "falcon" || lab.id === "falcon";
      const res = isFalcon
        ? runFalcon(ch.solutionQuery, logs)
        : runKql(ch.solutionQuery, logs);

      if (!res.rows || res.rows.length === 0) {
        throw new Error("Returned 0 rows!");
      }
      const blob = res.rows.map((r) => Object.values(r).join(" ")).join(" ").toLowerCase();
      const matched = ch.answers.some((a) => blob.includes(a.toLowerCase()));
      if (!matched) {
        throw new Error(`Rows returned (${res.rows.length}) did not contain expected answer ${JSON.stringify(ch.answers)}`);
      }
      console.log(`  [PASS] ${ch.id}: ${res.rows.length} row(s), answer verified (${res.elapsedMs}ms)`);
      passed++;
    } catch (err) {
      console.error(`  [FAIL] ${ch.id}: ${err.message}`);
      failed++;
    }
  }
}

console.log(`\nSummary: ${passed} passed, ${failed} failed.`);
process.exit(failed > 0 ? 1 : 0);
