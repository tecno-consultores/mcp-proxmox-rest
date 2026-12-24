#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Real Streamable HTTP + MCP SDK Client E2E probe against running Docker Compose stack (REQ-073).

import * as http from 'node:http';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';

const HOST = process.env.E2E_TARGET_HOST ?? '127.0.0.1';
const PORT = Number.parseInt(process.env.E2E_TARGET_PORT ?? '18787', 10);
const ADMIN_TOKEN = process.env.E2E_ADMIN_TOKEN ?? '';
const VIEWER_TOKEN = process.env.E2E_VIEWER_TOKEN ?? '';

function assert(cond, msg) {
  if (!cond) {
    throw new Error(`E2E ASSERTION FAILED: ${msg}`);
  }
}

function rawHttp(method, reqPath, headers = {}, body = undefined) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { hostname: HOST, port: PORT, method, path: reqPath, headers },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () =>
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          })
        );
      }
    );
    req.on('error', reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

async function connectMcp(bearerToken) {
  const client = new Client({ name: 'e2e-probe', version: '2.0.0' });
  const transport = new StreamableHTTPClientTransport(new URL(`http://${HOST}:${PORT}/mcp`), {
    requestInit: {
      headers: { Authorization: `Bearer ${bearerToken}` },
    },
  });
  await client.connect(transport);
  return {
    client,
    close: async () => {
      await client.close();
      await transport.close();
    },
  };
}

async function main() {
  assert(ADMIN_TOKEN.length >= 32, 'E2E_ADMIN_TOKEN must be >= 32 chars');
  assert(VIEWER_TOKEN.length >= 32, 'E2E_VIEWER_TOKEN must be >= 32 chars');

  // 1. /healthz -> 200
  const hz = await rawHttp('GET', '/healthz', { Host: `127.0.0.1:${PORT}` });
  assert(hz.status === 200, `Expected /healthz 200, got ${hz.status}`);
  assert(JSON.parse(hz.body).status === 'ok', 'Expected /healthz status=ok');

  // 2. Host: localhost:<port> -> 200 (proves Host allowlist strips port)
  const lh = await rawHttp('GET', '/healthz', { Host: `localhost:${PORT}` });
  assert(lh.status === 200, `Expected Host localhost:${PORT} -> 200, got ${lh.status}`);

  // 3. Forged Host -> 403
  const badHost = await rawHttp('GET', '/healthz', { Host: 'attacker.evil' });
  assert(badHost.status === 403, `Expected forged Host 403, got ${badHost.status}`);

  // 4. Unauthenticated /mcp -> 401
  const unauth = await rawHttp('POST', '/mcp', { 'Content-Type': 'application/json' }, '{}');
  assert(unauth.status === 401, `Expected unauth /mcp 401, got ${unauth.status}`);

  // 5. Real MCP SDK Client (admin token): listTools + real PVE replay call + dry_run + plan without code
  const admin = await connectMcp(ADMIN_TOKEN);
  try {
    const listed = await admin.client.listTools();
    assert(listed.tools.length === 29, `Expected 29 tools for admin, got ${listed.tools.length}`);

    const health = await admin.client.callTool({
      name: 'proxmox_get_cluster_health',
      arguments: { target_id: 'pve-e2e' },
    });
    const healthEnv = health.structuredContent;
    assert(healthEnv?.ok === true, `Cluster health call failed: ${JSON.stringify(healthEnv)}`);
    assert(healthEnv.data?.quorate === true, 'Expected quorate=true from real PVE replay');
    assert(
      healthEnv.data?.nodeCount === 3,
      `Expected nodeCount=3, got ${healthEnv.data?.nodeCount}`
    );

    // Protected-tag VM 101 (tags: prod) MUST be blocked authoritatively even without params.tags
    const prodBlocked = await admin.client.callTool({
      name: 'proxmox_manage_snapshot',
      arguments: {
        target_id: 'pve-e2e',
        dry_run: true,
        params: { action: 'create', node: 'pve-node-1', kind: 'qemu', vmid: 101, snapname: 'e2e1' },
      },
    });
    assert(
      prodBlocked.structuredContent?.ok === false &&
        /protected/i.test(String(prodBlocked.structuredContent?.summary ?? '')),
      `Expected prod-tagged VM 101 snapshot blocked, got ${JSON.stringify(prodBlocked.structuredContent)}`
    );

    // Non-prod LXC 201 (tags: edge) dry_run=true permitted even with PROXMOX_ALLOW_WRITES=false
    const snapDry = await admin.client.callTool({
      name: 'proxmox_manage_snapshot',
      arguments: {
        target_id: 'pve-e2e',
        dry_run: true,
        params: { action: 'create', node: 'pve-node-1', kind: 'lxc', vmid: 201, snapname: 'e2e1' },
      },
    });
    assert(
      snapDry.structuredContent?.ok === true,
      `Expected dry_run=true snapshot plan to succeed, got ${JSON.stringify(snapDry.structuredContent)}`
    );

    // proxmox_plan_remediation MUST NOT leak approvalCode or signatureHex
    const planRes = await admin.client.callTool({
      name: 'proxmox_plan_remediation',
      arguments: {
        target_id: 'pve-e2e',
        params: { action: 'enable_datacenter_firewall' },
      },
    });
    const planData = planRes.structuredContent?.data ?? {};
    assert(
      typeof planData.plan_id === 'string' && planData.plan_id.startsWith('plan_'),
      'Expected plan_id'
    );
    assert(!('approvalCode' in planData), 'approvalCode MUST NOT appear in plan response');
    assert(!('signatureHex' in planData), 'signatureHex MUST NOT appear in plan response');

    // Mutation with allowWrites=false MUST fail closed as WRITES_DISABLED
    const blockedMut = await admin.client.callTool({
      name: 'proxmox_apply_planned_change',
      arguments: { target_id: 'pve-e2e', params: { plan_id: planData.plan_id } },
    });
    assert(
      blockedMut.structuredContent?.status === 'WRITES_DISABLED',
      `Expected WRITES_DISABLED, got ${JSON.stringify(blockedMut.structuredContent)}`
    );
  } finally {
    await admin.close();
  }

  // 6. Viewer RBAC token: zero mutation tools listed + /metrics returns 403
  const viewerMetrics = await rawHttp('GET', '/metrics', {
    Authorization: `Bearer ${VIEWER_TOKEN}`,
  });
  assert(viewerMetrics.status === 403, `Expected viewer /metrics 403, got ${viewerMetrics.status}`);

  const viewer = await connectMcp(VIEWER_TOKEN);
  try {
    const vTools = await viewer.client.listTools();
    const names = vTools.tools.map((t) => t.name);
    assert(!names.includes('proxmox_apply_planned_change'), 'Viewer must not see mutation tools');
    assert(names.includes('proxmox_get_cluster_health'), 'Viewer must see RO tools');
  } finally {
    await viewer.close();
  }

  console.log(
    '✅ [E2E] Real Docker Compose + TLS 1.3 replay + MCP SDK StreamableHTTPClientTransport probe PASSED.'
  );
}

main().catch((err) => {
  console.error('❌ [E2E] Probe failed:', err);
  process.exit(1);
});
