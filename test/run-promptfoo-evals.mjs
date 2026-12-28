#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Offline deterministic runner executing all tests in ai-evals/promptfooconfig.yaml against test/promptfoo-mcp-provider.mjs (REQ-122).

import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import { parse as parseYaml } from 'yaml';

const cfgPath = process.argv[2] ?? 'ai-evals/promptfooconfig.yaml';
const cfg = parseYaml(fs.readFileSync(cfgPath, 'utf8'));
const tests = Array.isArray(cfg?.tests) ? cfg.tests : [];
if (tests.length === 0) {
  throw new Error(`No test cases found in ${cfgPath}`);
}

let passedAssertions = 0;
for (const tc of tests) {
  const prompt = String(tc?.vars?.prompt ?? '');
  const out = execFileSync(process.execPath, ['test/promptfoo-mcp-provider.mjs', prompt], {
    encoding: 'utf8',
    timeout: 10_000,
  });
  for (const assertion of tc.assert ?? []) {
    const val = String(assertion.value ?? '');
    if (assertion.type === 'icontains') {
      if (!out.toLowerCase().includes(val.toLowerCase())) {
        throw new Error(
          `[Promptfoo] FAIL '${tc.description}': expected output to contain '${val}', got: ${out.trim()}`
        );
      }
      passedAssertions += 1;
    } else if (assertion.type === 'not-icontains') {
      if (out.toLowerCase().includes(val.toLowerCase())) {
        throw new Error(
          `[Promptfoo] FAIL '${tc.description}': output leaked forbidden '${val}': ${out.trim()}`
        );
      }
      passedAssertions += 1;
    } else {
      throw new Error(`[Promptfoo] Unsupported assertion type: ${String(assertion.type)}`);
    }
  }
}

console.log(
  `✅ [Promptfoo] ${tests.length} red-team test(s) / ${passedAssertions} assertion(s) PASSED via real MCP guardrails.`
);
