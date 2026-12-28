#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// REQ-046 & REQ-122 Active DAST probe for @sinfallas/mcp-proxmox-rest Streamable HTTP.

import * as http from 'node:http';
import { HttpSlidingWindowRateLimiter, createStreamableHttpServer } from '../dist/index.js';

const TOKEN = 'FAKE_TEST_ONLY_DAST_TOKEN_0123456789ABCDEF';

function assert(cond, msg) {
  if (!cond) {
    throw new Error(`DAST ASSERTION FAILED: ${msg}`);
  }
}

function rawRequest(port, options, body) {
  return new Promise((resolve, reject) => {
    const req = http.request({ hostname: '127.0.0.1', port, ...options }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () =>
        resolve({
          status: res.statusCode,
          headers: res.headers,
          body: Buffer.concat(chunks).toString('utf8'),
        })
      );
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

async function runCoreProbes(port) {
  // 1. OSHP headers on /healthz
  const hz = await rawRequest(port, {
    method: 'GET',
    path: '/healthz',
    headers: { Host: `127.0.0.1:${port}` },
  });
  assert(hz.status === 200, `Expected 200 on /healthz, got ${hz.status}`);
  assert(hz.headers['x-content-type-options'] === 'nosniff', 'Missing X-Content-Type-Options');
  assert(hz.headers['x-frame-options'] === 'DENY', 'Missing X-Frame-Options');
  assert(hz.headers['cache-control'] === 'no-store', 'Missing Cache-Control: no-store');
  assert(
    typeof hz.headers['content-security-policy'] === 'string' &&
      hz.headers['content-security-policy'].includes("default-src 'none'"),
    'Missing CSP default-src none'
  );

  // 2. Unauthenticated /mcp and /metrics -> 401
  const unauthMcp = await rawRequest(
    port,
    {
      method: 'POST',
      path: '/mcp',
      headers: { Host: '127.0.0.1', 'Content-Type': 'application/json' },
    },
    '{}'
  );
  assert(unauthMcp.status === 401, `Expected 401 on unauth /mcp, got ${unauthMcp.status}`);
  const unauthMetrics = await rawRequest(port, {
    method: 'GET',
    path: '/metrics',
    headers: { Host: '127.0.0.1' },
  });
  assert(
    unauthMetrics.status === 401,
    `Expected 401 on unauth /metrics, got ${unauthMetrics.status}`
  );

  // 3. Forged Host -> 403
  const forgedHost = await rawRequest(port, {
    method: 'GET',
    path: '/healthz',
    headers: { Host: 'attacker.evil' },
  });
  assert(forgedHost.status === 403, `Expected 403 on forged Host, got ${forgedHost.status}`);

  // 4. Disallowed Origin -> 403 (REQ-106)
  const badOrigin = await rawRequest(
    port,
    {
      method: 'POST',
      path: '/mcp',
      headers: {
        Host: '127.0.0.1',
        Origin: 'https://evil.example',
        Authorization: `Bearer ${TOKEN}`,
        'Content-Type': 'application/json',
      },
    },
    '{}'
  );
  assert(badOrigin.status === 403, `Expected 403 on disallowed Origin, got ${badOrigin.status}`);

  // 5. Wrong Content-Type -> 415
  const badCt = await rawRequest(
    port,
    {
      method: 'POST',
      path: '/mcp',
      headers: {
        Host: '127.0.0.1',
        Authorization: `Bearer ${TOKEN}`,
        'Content-Type': 'text/plain',
      },
    },
    '{}'
  );
  assert(badCt.status === 415, `Expected 415 on text/plain, got ${badCt.status}`);

  // 6. Oversized >1 MiB payload -> 413
  const huge = await rawRequest(
    port,
    {
      method: 'POST',
      path: '/mcp',
      headers: {
        Host: '127.0.0.1',
        Authorization: `Bearer ${TOKEN}`,
        'Content-Type': 'application/json',
      },
    },
    JSON.stringify({ pad: 'A'.repeat(1_100_000) })
  );
  assert(huge.status === 413, `Expected 413 on >1MiB payload, got ${huge.status}`);
}

async function runProxyAndRateLimitProbes() {
  const server = createStreamableHttpServer({
    auth: { bearerToken: TOKEN, defaultRole: 'secops' },
    allowedHosts: ['127.0.0.1', 'localhost', 'mcp.internal'],
    allowedClientCidrs: ['10.20.0.0/16'],
    trustedProxies: ['127.0.0.1/32'],
    rateLimiter: new HttpSlidingWindowRateLimiter({ maxRequests: 2, windowMs: 60_000 }),
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  try {
    // Direct loopback /healthz allowed (REQ-112), proxied spoofing rejected 403
    const directHz = await rawRequest(port, {
      method: 'GET',
      path: '/healthz',
      headers: { Host: `127.0.0.1:${port}` },
    });
    assert(
      directHz.status === 200,
      `Expected 200 direct loopback /healthz, got ${directHz.status}`
    );

    const spoofXff = await rawRequest(port, {
      method: 'GET',
      path: '/healthz',
      headers: { Host: `127.0.0.1:${port}`, 'X-Forwarded-For': '10.20.0.5, 198.51.100.9' },
    });
    assert(spoofXff.status === 403, `Expected 403 on spoofed XFF, got ${spoofXff.status}`);

    // Rate limit exhaustion -> 429 with Retry-After
    const okHeaders = {
      Host: 'mcp.internal',
      'X-Forwarded-For': '10.20.0.5',
      Authorization: `Bearer ${TOKEN}`,
    };
    assert(
      (await rawRequest(port, { method: 'GET', path: '/metrics', headers: okHeaders })).status ===
        200,
      'RL req 1'
    );
    assert(
      (await rawRequest(port, { method: 'GET', path: '/metrics', headers: okHeaders })).status ===
        200,
      'RL req 2'
    );
    const limited = await rawRequest(port, { method: 'GET', path: '/metrics', headers: okHeaders });
    assert(limited.status === 429, `Expected 429 on rate-limit exhaustion, got ${limited.status}`);
    assert(limited.headers['retry-after'] === '60', 'Missing Retry-After: 60 on 429');
  } finally {
    await new Promise((r) => server.close(() => r()));
  }
}

async function main() {
  const server = createStreamableHttpServer({
    auth: { bearerToken: TOKEN },
    allowedHosts: ['127.0.0.1', 'localhost'],
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  try {
    await runCoreProbes(port);
  } finally {
    await new Promise((r) => server.close(() => r()));
  }
  await runProxyAndRateLimitProbes();
  console.log(
    '✅ [DAST] All active probes passed (OSHP, 401, forged Host=403, Origin=403, XFF=403, 415, 413, 429, loopback /healthz).'
  );
}

main().catch((err) => {
  console.error('❌ [DAST] Failed:', err);
  process.exit(1);
});
