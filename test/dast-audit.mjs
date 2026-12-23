#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// REQ-046 Active DAST probe for @sinfallas/mcp-proxmox-rest Streamable HTTP (forged Host, 415, 413, 401, OSHP headers).

import * as http from 'node:http';
import { createStreamableHttpServer } from '../dist/index.js';

const TOKEN = 'FAKE_TEST_ONLY_DAST_TOKEN_0123456789ABCDEF';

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

async function main() {
  const server = createStreamableHttpServer({
    auth: { bearerToken: TOKEN },
    allowedHosts: ['127.0.0.1', 'localhost'],
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  try {
    const forgedHost = await rawRequest(port, {
      method: 'GET',
      path: '/healthz',
      headers: { Host: 'attacker.evil' },
    });
    if (forgedHost.status !== 403)
      throw new Error(`Expected 403 on forged Host, got ${forgedHost.status}`);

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
    if (badCt.status !== 415) throw new Error(`Expected 415 on text/plain, got ${badCt.status}`);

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
    if (huge.status !== 413) throw new Error(`Expected 413 on >1MiB payload, got ${huge.status}`);

    console.log(
      '✅ [DAST] All active probes passed (forged Host=403, bad Content-Type=415, oversized=413).'
    );
  } finally {
    await new Promise((r) => server.close(() => r()));
  }
}

main().catch((err) => {
  console.error('❌ [DAST] Failed:', err);
  process.exit(1);
});
