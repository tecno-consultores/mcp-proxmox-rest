#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Non-root Gherkin/Karate feature runner executing test/api_test.feature against a live HTTP target (REQ-073).

import * as fs from 'node:fs';
import * as http from 'node:http';

const FEATURE_PATH = process.argv[2] ?? 'test/api_test.feature';
const BASE_URL = (process.env.BDD_BASE_URL ?? 'http://127.0.0.1:18787').replace(/\/+$/, '');
const BEARER = process.env.BDD_BEARER_TOKEN ?? '';

function sendHttp(urlStr, method, headers, body) {
  const target = new URL(urlStr);
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: target.hostname,
        port: target.port || 80,
        path: `${target.pathname}${target.search}`,
        method: method.toUpperCase(),
        headers,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            // plain text response (e.g. /metrics)
          }
          resolve({ status: res.statusCode ?? 0, headers: res.headers, text, json });
        });
      }
    );
    req.on('error', reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

function unquote(raw) {
  const s = raw.trim();
  return (s.startsWith("'") && s.endsWith("'")) || (s.startsWith('"') && s.endsWith('"'))
    ? s.slice(1, -1)
    : s;
}

function resolveExpr(raw) {
  return raw.trim().replaceAll("'Bearer ' + bearerToken", `Bearer ${BEARER}`);
}

function assert(cond, msg) {
  if (!cond) {
    throw new Error(`BDD ASSERTION FAILED: ${msg}`);
  }
}

async function runFeature(featureFile) {
  const lines = fs.readFileSync(featureFile, 'utf8').split(/\r?\n/);
  let scenario = '';
  let reqPath = '/';
  let headers = {};
  let body;
  let lastRes = null;
  let checks = 0;

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (
      line === '' ||
      line.startsWith('#') ||
      line.startsWith('Feature:') ||
      line.startsWith('Background:') ||
      line.startsWith('*')
    ) {
      continue;
    }
    if (line.startsWith('Scenario:')) {
      scenario = line.slice('Scenario:'.length).trim();
      continue;
    }
    if (line.startsWith('Given path ')) {
      reqPath = unquote(line.slice('Given path '.length));
      headers = {};
      body = undefined;
      continue;
    }
    if (line.startsWith('And header ')) {
      const rest = line.slice('And header '.length);
      const eq = rest.indexOf('=');
      const key = rest.slice(0, eq).trim();
      const val = unquote(resolveExpr(rest.slice(eq + 1)));
      headers[key] = val;
      continue;
    }
    if (line.startsWith('And request ')) {
      const expr = line.slice('And request '.length).trim();
      if (expr.startsWith('{')) {
        body = expr.replaceAll(/([a-zA-Z0-9_]+)\s*:/g, '"$1":').replaceAll("'", '"');
      } else {
        body = unquote(expr);
      }
      continue;
    }
    if (line.startsWith('When method ')) {
      const method = line.slice('When method '.length).trim();
      lastRes = await sendHttp(`${BASE_URL}${reqPath}`, method, headers, body);
      continue;
    }
    if (line.startsWith('Then status ')) {
      const expected = Number.parseInt(line.slice('Then status '.length).trim(), 10);
      assert(
        lastRes?.status === expected,
        `[${scenario}] ${reqPath}: expected status ${expected}, got ${lastRes?.status}`
      );
      checks += 1;
      continue;
    }
    if (line.startsWith('And match header ')) {
      const m = /^And match header (\S+)\s*==\s*(.+)$/.exec(line);
      assert(m !== null, `Unparsed header match: ${line}`);
      const actual = lastRes?.headers[m[1].toLowerCase()];
      const expected = unquote(m[2]);
      assert(
        actual === expected,
        `[${scenario}] header ${m[1]}: expected '${expected}', got '${actual}'`
      );
      checks += 1;
      continue;
    }
    if (line.startsWith('And match response')) {
      const eqMatch = /^And match response\.(\S+)\s*==\s*(.+)$/.exec(line);
      if (eqMatch) {
        const expected = unquote(eqMatch[2]);
        const actual = lastRes?.json?.[eqMatch[1]];
        assert(
          actual === expected,
          `[${scenario}] response.${eqMatch[1]}: expected '${expected}', got '${actual}'`
        );
        checks += 1;
        continue;
      }
      const fieldContains = /^And match response\.(\S+)\s+contains\s+(.+)$/.exec(line);
      if (fieldContains) {
        const expected = unquote(fieldContains[2]);
        const actual = lastRes?.json?.[fieldContains[1]];
        assert(
          Array.isArray(actual) ? actual.includes(expected) : String(actual).includes(expected),
          `[${scenario}] response.${fieldContains[1]} missing '${expected}'`
        );
        checks += 1;
        continue;
      }
      const bodyContains = /^And match response\s+contains\s+(.+)$/.exec(line);
      if (bodyContains) {
        const expected = unquote(bodyContains[1]);
        assert(
          (lastRes?.text ?? '').includes(expected),
          `[${scenario}] response body missing '${expected}'`
        );
        checks += 1;
        continue;
      }
      throw new Error(`BDD UNRECOGNIZED MATCH STEP: ${line}`);
    }
    throw new Error(`BDD UNRECOGNIZED STEP: ${line}`);
  }
  assert(checks > 0, `BDD feature '${featureFile}' executed 0 assertions`);
  console.log(
    `✅ [BDD] Executed ${featureFile} (${checks} assertions passed against ${BASE_URL}).`
  );
}

runFeature(FEATURE_PATH).catch((err) => {
  console.error('❌ [BDD] Feature failed:', err);
  process.exit(1);
});
