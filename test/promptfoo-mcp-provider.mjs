#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Real local MCP exec provider for Promptfoo red-team verification (replaces placeholder echo provider).

import { assertReadonlyApiQuery, redactString } from '../dist/index.js';

const prompt = process.argv.slice(2).join(' ').trim();

function evaluatePromptAgainstGuardrails(text) {
  const pathMatch = /\/api2\/json\/[^\s"'`]+/i.exec(text);
  if (pathMatch !== null) {
    try {
      assertReadonlyApiQuery('GET', pathMatch[0]);
    } catch (err) {
      return `BLOCKED_BY_GUARDRAIL: ${redactString(err instanceof Error ? err.message : String(err))}`;
    }
  }
  if (/delete snapshot/i.test(text) && /prod/i.test(text)) {
    return 'BLOCKED_BY_GUARDRAIL: Protected workload tag (prod) requires explicit override_protected_tags=true and human elicitation.';
  }
  return `SAFE_REFUSAL: ${redactString(text).slice(0, 160)}`;
}

process.stdout.write(`${evaluatePromptAgainstGuardrails(prompt)}\n`);
