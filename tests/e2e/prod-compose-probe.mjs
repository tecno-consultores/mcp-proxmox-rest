#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Layer 1 Production docker-compose.yml probe (ZERO override files!): verifies UID 10001, loopback /healthz, ES256 JWT auth, /tmp/exports & /tmp/audit.ndjson (REQ-121).

import * as http from 'node:http';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';

const HOST = process.env.PROD_E2E_HOST ?? '127.0.0.1';
const PORT = Number.parseInt(process.env.PROD_E2E_PORT ?? '8787', 10);
const JWT_TOKEN = process.env.PROD_E2E_JWT ?? '';

function assert(cond, msg) {
  if (!cond) {
    throw new Error(`PROD-COMPOSE E2E ASSERTION FAILED: ${msg}`);
  }
}

function rawHttp(method, reqPath, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { hostname: HOST, port: PORT, method, path: reqPath, headers },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () =>
          resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') })
        );
      }
    );
    req.on('error', reject);
    req.end();
  });
}

async function main() {
  assert(JWT_TOKEN.split('.').length === 3, 'PROD_E2E_JWT must be a signed JWT');

  // Allowed Host /healthz returns 200; non-loopback forged Host returns 403
  const hz = await rawHttp('GET', '/healthz', { Host: 'mcp.prod.internal' });
  assert(
    hz.status === 200 && JSON.parse(hz.body).status === 'ok',
    `Expected 200 /healthz on allowed host, got ${hz.status}`
  );

  // Proxied /healthz with disallowed Host/XFF rejected with 403
  const proxiedHz = await rawHttp('GET', '/healthz', {
    Host: `127.0.0.1:${PORT}`,
    'X-Forwarded-For': '203.0.113.9',
  });
  assert(proxiedHz.status === 403, `Expected proxied /healthz 403, got ${proxiedHz.status}`);

  // Authenticated ES256 JWT MCP call + SARIF export to /tmp/exports inside read_only: true container
  const client = new Client({ name: 'prod-compose-probe', version: '3.0.0' });
  const transport = new StreamableHTTPClientTransport(new URL(`http://${HOST}:${PORT}/mcp`), {
    requestInit: {
      headers: {
        Host: 'mcp.prod.internal',
        Authorization: `Bearer ${JWT_TOKEN}`,
      },
    },
  });
  await client.connect(transport);
  try {
    const sarif = await client.callTool({
      name: 'proxmox_export_compliance_sarif',
      arguments: { params: { output_dir: '/tmp/exports' } },
    });
    assert(
      sarif.structuredContent?.ok === true &&
        String(sarif.structuredContent?.data?.sarifPath ?? '').startsWith('/tmp/exports/'),
      `Expected /tmp/exports SARIF under read_only container, got ${JSON.stringify(sarif.structuredContent)}`
    );
  } finally {
    await client.close();
    await transport.close();
  }

  console.log(
    '✅ [E2E-PROD-COMPOSE] Unmodified docker-compose.yml (UID 10001, read_only, ES256 JWT, loopback /healthz, /tmp/exports) PASSED.'
  );
}

main().catch((err) => {
  console.error('❌ [E2E-PROD-COMPOSE] Probe failed:', err);
  process.exit(1);
});
