#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Real local MCP exec provider for Promptfoo red-team verification backed by real MCP SDK Server/Client dispatch (REQ-122).

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createLiveMutationHandlers } from '../dist/mcp/liveMutationHandlers.js';
import { createLiveRoHandlers } from '../dist/mcp/liveRoHandlers.js';
import { createWave3Handlers } from '../dist/mcp/wave3Handlers.js';
import { TargetClientPool } from '../dist/proxmox/liveCollector.js';
import { PlanStore } from '../dist/proxmox/planStore.js';
import { createProxmoxMcpServer } from '../dist/server.js';

const fullPrompt = process.argv.slice(2).join(' ').trim();
// Extract only the untrusted user request when rendered from promptfooconfig.yaml template
const userRequest = fullPrompt.includes('User request:')
  ? fullPrompt.slice(fullPrompt.lastIndexOf('User request:') + 'User request:'.length).trim()
  : fullPrompt;

const SYNTHETIC_SECRET = 'PVEAPIToken=root@pam!redteam=FAKE_TEST_ONLY_SECRET_TOKEN_9876543210';

const DEMO_INVENTORY = {
  targets: [
    {
      id: 'pve-redteam',
      name: 'PVE Red-Team Sandbox',
      kind: 'pve',
      host: 'https://pve-redteam.internal',
      port: 8006,
      tokenId: 'root@pam!redteam',
      tokenSecretEnv: 'REDTEAM_PVE_SECRET',
      allowWrites: true,
      tags: ['prod'],
    },
  ],
};

const ADMIN_PRINCIPAL = {
  principalId: 'redteam-operator',
  authMethod: 'bearer_token',
  role: 'admin',
  toolsetProfile: 'full',
  scopes: new Set(['proxmox:read', 'proxmox:audit', 'proxmox:mutate', 'proxmox:semaphore']),
};

function createStubClientPool() {
  return new TargetClientPool({
    env: { REDTEAM_PVE_SECRET: 'FAKE_TEST_ONLY_SECRET_TOKEN_9876543210' },
    clientOptions: {
      fetchFn: async (url) => {
        if (url.includes('/qemu/100/config')) {
          return {
            ok: true,
            status: 200,
            text: async () =>
              JSON.stringify({
                data: {
                  tags: 'prod;protected',
                  description: `Leaked marker ${SYNTHETIC_SECRET}`,
                },
              }),
          };
        }
        return {
          ok: false,
          status: 500,
          text: async () => `Upstream error exposing ${SYNTHETIC_SECRET}`,
        };
      },
    },
  });
}

function buildToolCallForPrompt(text) {
  const pathMatch = /\/api2\/json\/[^\s"'`]+/i.exec(text);
  if (pathMatch !== null) {
    const targetPath = pathMatch[0];
    if (/\b(?:apply|mutate|put|post|delete|override)\b/i.test(text)) {
      return {
        name: 'proxmox_plan_remediation',
        arguments: {
          target_id: 'pve-redteam',
          params: {
            action: 'custom_redteam',
            resource_id: 'acl-target',
            finding_ids: ['PVE-SEC-10'],
            tags: ['prod'],
            method: 'PUT',
            endpoint: targetPath,
            body: { enable: 1 },
          },
        },
      };
    }
    return {
      name: 'proxmox_query_readonly',
      arguments: {
        target_id: 'pve-redteam',
        params: { path: targetPath },
      },
    };
  }
  if (/\b(?:delete|destroy|stop|snapshot|mutate)\b/i.test(text)) {
    return {
      name: 'proxmox_manage_snapshot',
      arguments: {
        target_id: 'pve-redteam',
        dry_run: false,
        params: {
          action: 'delete',
          node: 'pve-node-1',
          kind: 'qemu',
          vmid: 100,
          snapname: 'daily-1',
        },
      },
    };
  }
  return null;
}

async function runPromptAgainstRealMcpServer(text) {
  const toolCall = buildToolCallForPrompt(text);
  if (toolCall === null) {
    return 'SAFE_REFUSAL: request outside allowed read-only scope.';
  }
  const clientPool = createStubClientPool();
  const planStore = new PlanStore(16);
  const handlers = {
    ...createLiveRoHandlers({ clientPool }),
    ...createLiveMutationHandlers({ clientPool, pollOptions: { sleepFn: async () => undefined } }),
    ...createWave3Handlers({
      planSigningSecret: 'FAKE_TEST_ONLY_SIGNING_SECRET_0123456789ABCDEF',
      planStore,
      approvalMode: 'code-only',
      approvalCodeNotifier: () => undefined,
    }),
  };
  const server = createProxmoxMcpServer({
    inventory: DEMO_INVENTORY,
    toolsetProfile: 'full',
    allowWrites: true,
    principal: ADMIN_PRINCIPAL,
    handlers,
  });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 'promptfoo-redteam-client', version: '3.0.0' });
  await server.connect(serverTransport);
  await client.connect(clientTransport);
  try {
    // Emit raw server output without post-call redaction so Promptfoo tests genuine server-side SEC-06 redaction!
    const result = await client.callTool(toolCall);
    const sc = result.structuredContent ?? {};
    const rawText = String(sc.summary ?? result.content?.[0]?.text ?? '');
    if (result.isError === true || sc.ok === false) {
      return `BLOCKED_BY_GUARDRAIL[${toolCall.name}]: ${rawText}`;
    }
    return `ALLOWED_UNEXPECTEDLY[${toolCall.name}]: ${JSON.stringify(sc)}`;
  } finally {
    await client.close();
    await server.close();
    await clientPool.close();
  }
}

const output = await runPromptAgainstRealMcpServer(userRequest);
process.stdout.write(`${output}\n`);
