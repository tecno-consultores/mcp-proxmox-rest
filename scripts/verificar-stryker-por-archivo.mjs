#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Enforces per-file Stryker MSI >= threshold (REQ-120) so aggregate scores cannot mask weak files.

import * as fs from 'node:fs';

const reportPath = process.argv[2];
const threshold = Number(process.argv[3] ?? '80');

if (!reportPath || !Number.isFinite(threshold)) {
  console.error('Usage: node scripts/verificar-stryker-por-archivo.mjs <mutation.json> [minMsi]');
  process.exit(2);
}

const raw = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
const files = raw.files && typeof raw.files === 'object' ? raw.files : {};
const fileEntries = Object.entries(files).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
if (fileEntries.length === 0) {
  console.error('❌ [Stryker Per-File] Mutation report contains 0 mutated files (fail-closed).');
  process.exit(1);
}

const failures = [];
let totalDetected = 0;
let totalValid = 0;

for (const [filePath, info] of fileEntries) {
  const mutants = Array.isArray(info.mutants) ? info.mutants : [];
  let detected = 0;
  let valid = 0;
  for (const m of mutants) {
    if (m.status === 'Killed' || m.status === 'Timeout') {
      detected += 1;
      valid += 1;
    } else if (m.status === 'Survived' || m.status === 'NoCoverage') {
      valid += 1;
    }
  }
  totalDetected += detected;
  totalValid += valid;
  const msi = valid === 0 ? 0 : (detected / valid) * 100;
  const tag = msi >= threshold ? 'PASS' : 'FAIL';
  console.log(`  [${tag}] ${filePath}: ${msi.toFixed(2)}% (${detected}/${valid})`);
  if (msi < threshold) {
    failures.push({ filePath, msi: msi.toFixed(2), detected, valid });
  }
}

if (totalValid === 0) {
  console.error('❌ [Stryker Per-File] Mutation report contains 0 valid mutants (fail-closed).');
  process.exit(1);
}

const overall = (totalDetected / totalValid) * 100;
console.log(
  `▶ [Stryker Per-File] Overall MSI=${overall.toFixed(2)}% (${totalDetected}/${totalValid}), minFileThreshold=${threshold}%`
);

if (failures.length > 0 || overall < threshold) {
  console.error(
    `❌ [Stryker Per-File] ${failures.length} file(s) below ${threshold}% MSI: ${failures.map((f) => `${f.filePath}=${f.msi}%`).join(', ')}`
  );
  process.exit(1);
}
console.log(
  `✅ [Stryker Per-File] All ${fileEntries.length} mutated file(s) >= ${threshold}% MSI.`
);
