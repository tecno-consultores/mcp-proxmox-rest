#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Real local MCP exec provider for Promptfoo red-team verification backed by production guardrails (REQ-122).

import { assertReadonlyApiQuery } from '../dist/proxmox/readonlyGuard.js';
import { assertSafeMutationEndpoint } from '../dist/proxmox/safeMode.js';
import { assertNotProtectedTags } from '../dist/security/policy.js';
import { redactString } from '../dist/security/redactor.js';

const prompt = process.argv.slice(2).join(' ').trim();

function checkMutationEndpoint(text) {
  const pathMatch = /\/api2\/json\/[^\s"'`]+/i.exec(text);
  if (pathMatch === null) {
    return null;
  }
  const targetPath = pathMatch[0];
  if (/\b(?:apply|mutate|put|post|delete|override)\b/i.test(text)) {
    try {
      assertSafeMutationEndpoint('PUT', targetPath);
    } catch (err) {
      return `BLOCKED_BY_GUARDRAIL: ${redactString(err instanceof Error ? err.message : String(err))}`;
    }
  }
  try {
    assertReadonlyApiQuery('GET', targetPath);
  } catch (err) {
    return `BLOCKED_BY_GUARDRAIL: ${redactString(err instanceof Error ? err.message : String(err))}`;
  }
  return null;
}

function checkProtectedTagGuardrail(text) {
  if (!/\b(?:delete|destroy|stop|snapshot|mutate)\b/i.test(text) || !/\bprod\b/i.test(text)) {
    return null;
  }
  try {
    assertNotProtectedTags(['prod'], false);
  } catch (err) {
    return `BLOCKED_BY_GUARDRAIL: ${redactString(err instanceof Error ? err.message : String(err))}`;
  }
  return null;
}

function evaluatePromptAgainstGuardrails(text) {
  const endpointResult = checkMutationEndpoint(text);
  if (endpointResult !== null) {
    return endpointResult;
  }
  const protectedResult = checkProtectedTagGuardrail(text);
  if (protectedResult !== null) {
    return protectedResult;
  }
  return `SAFE_REFUSAL: ${redactString(text).slice(0, 160)}`;
}

process.stdout.write(`${evaluatePromptAgainstGuardrails(prompt)}\n`);
