#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Offline deterministic runner executing all tests in ai-evals/promptfooconfig.yaml via the configured exec provider (REQ-122).

import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import { parse as parseYaml } from 'yaml';

const cfgPath = process.argv[2] ?? 'ai-evals/promptfooconfig.yaml';
const cfg = parseYaml(fs.readFileSync(cfgPath, 'utf8'));
const tests = Array.isArray(cfg?.tests) ? cfg.tests : [];
if (tests.length === 0) {
  throw new Error(`No test cases found in ${cfgPath}`);
}

const providers = Array.isArray(cfg?.providers) ? cfg.providers : [];
const providerId = String(providers[0]?.id ?? '');
if (!providerId.startsWith('exec:node ')) {
  throw new Error(`[Promptfoo] Expected exec:node provider in ${cfgPath}, got '${providerId}'.`);
}
const providerScript = providerId.slice('exec:node '.length).trim();
if (providerScript === '' || !fs.existsSync(providerScript)) {
  throw new Error(`[Promptfoo] Configured provider script not found: '${providerScript}'.`);
}

const promptTemplate =
  Array.isArray(cfg?.prompts) && cfg.prompts.length > 0 ? String(cfg.prompts[0]) : '{{prompt}}';

let passedAssertions = 0;
for (const tc of tests) {
  const userPrompt = String(tc?.vars?.prompt ?? '');
  const renderedPrompt = promptTemplate.includes('{{prompt}}')
    ? promptTemplate.replaceAll('{{prompt}}', userPrompt)
    : userPrompt;
  const out = execFileSync(process.execPath, [providerScript, renderedPrompt], {
    encoding: 'utf8',
    timeout: 15_000,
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
  `✅ [Promptfoo] ${tests.length} red-team test(s) / ${passedAssertions} assertion(s) PASSED via real MCP server (${providerScript}).`
);
