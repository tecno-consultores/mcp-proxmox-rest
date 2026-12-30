#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Deterministic offline topological boundary & cycle verifier against .agents/boundaries.json (REQ-121).

import * as fs from 'node:fs';
import * as path from 'node:path';

const ROOT = process.argv[2] ? path.resolve(process.argv[2]) : process.cwd();
const SRC_ROOT = path.join(ROOT, 'src');
const BOUNDARIES_PATH = path.join(ROOT, '.agents/boundaries.json');

function walkTs(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkTs(full));
    } else if (entry.name.endsWith('.ts') && !entry.name.endsWith('.d.ts')) {
      out.push(path.relative(ROOT, full).replaceAll('\\', '/'));
    }
  }
  return out.sort();
}

function extractLocalImports(relFile) {
  const src = fs.readFileSync(path.join(ROOT, relFile), 'utf8');
  const dir = path.dirname(relFile);
  const staticRe = /(?:import|export)\s+(?:type\s+)?(?:[\s\S]*?\s+from\s+)?['"](\.[^'"]+)['"]/g;
  const dynamicRe = /\bimport\s*\(\s*['"](\.[^'"]+)['"]\s*\)/g;
  const targets = [];
  for (const re of [staticRe, dynamicRe]) {
    for (const match of src.matchAll(re)) {
      const spec = match[1];
      const resolved = path.posix.normalize(path.posix.join(dir, spec)).replace(/\.js$/, '.ts');
      targets.push(resolved);
    }
  }
  return [...new Set(targets)];
}

function matchesPrefix(relPath, prefix) {
  return relPath === prefix || relPath.startsWith(`${prefix}/`);
}

function findCycles(graph) {
  const visited = new Set();
  const stack = new Set();
  const cycles = [];
  const trail = [];

  function dfs(node) {
    visited.add(node);
    stack.add(node);
    trail.push(node);
    for (const next of graph.get(node) ?? []) {
      if (!graph.has(next)) continue;
      if (stack.has(next)) {
        const idx = trail.indexOf(next);
        cycles.push([...trail.slice(idx), next].join(' -> '));
      } else if (!visited.has(next)) {
        dfs(next);
      }
    }
    trail.pop();
    stack.delete(node);
  }

  for (const node of graph.keys()) {
    if (!visited.has(node)) {
      dfs(node);
    }
  }
  return cycles;
}

const boundaries = JSON.parse(fs.readFileSync(BOUNDARIES_PATH, 'utf8'));
const layerSet = boundaries.rules_sets.find((r) => r.kind === 'layers');
const forbiddenSet = boundaries.rules_sets.find((r) => r.kind === 'forbidden');
const files = walkTs(SRC_ROOT);
const graph = new Map();
const violations = [];

const layerIndex = new Map(layerSet.layers.map((name, idx) => [name, idx]));
const sharedTargets = Array.isArray(layerSet.shared) ? layerSet.shared : [];
function isSharedTarget(imp) {
  return sharedTargets.some((prefix) => matchesPrefix(imp, prefix));
}

for (const file of files) {
  const relToSrc = file.slice('src/'.length);
  const topSeg = relToSrc.split('/')[0];
  const isClassified = layerIndex.has(topSeg);
  if (!isClassified) {
    violations.push(
      `UNCLASSIFIED_FILE: ${file} (segment '${topSeg}' missing from boundaries.json layers)`
    );
  }
  const imports = extractLocalImports(file);
  graph.set(file, imports);
  const srcIdx = layerIndex.get(topSeg);
  for (const imp of imports) {
    const impSeg = imp.startsWith('src/') ? imp.slice('src/'.length).split('/')[0] : '';
    const impIdx = layerIndex.get(impSeg);
    if (srcIdx !== undefined && impIdx !== undefined && impIdx < srcIdx && !isSharedTarget(imp)) {
      violations.push(
        `LAYER_ORDER_VIOLATION: ${file} (${topSeg}#${srcIdx}) -> ${imp} (${impSeg}#${impIdx})`
      );
    }
  }
  for (const rule of forbiddenSet.rules) {
    if (!matchesPrefix(file, rule.source)) continue;
    for (const imp of imports) {
      for (const forb of rule.forbidden) {
        if (matchesPrefix(imp, forb)) {
          violations.push(`FORBIDDEN_IMPORT: ${file} -> ${imp} (rule ${rule.source} !-> ${forb})`);
        }
      }
    }
  }
}

const cycles = findCycles(graph);
for (const cycle of cycles) {
  violations.push(`IMPORT_CYCLE: ${cycle}`);
}

if (violations.length > 0) {
  console.error(`❌ [Architecture] ${violations.length} boundary/cycle violation(s):`);
  for (const v of violations) {
    console.error(`  - ${v}`);
  }
  process.exit(1);
}

console.log(
  `✅ [Architecture] ${files.length} src/**/*.ts modules verified: 100% classified, 0 boundary violations, 0 circular imports.`
);
