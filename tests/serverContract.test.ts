// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { describe, expect, it } from 'vitest';
import type { FleetInventory } from '../src/config/inventory.js';
import {
  ALL_TOOL_DESCRIPTORS,
  MAX_MCP_TOOLS,
  MUTATION_TOOL_NAMES,
} from '../src/mcp/toolCatalog.js';
import { createProxmoxMcpServer, type ProxmoxServerOptions } from '../src/server.js';
import { ROLE_DEFAULT_SCOPES, type ScopedPrincipal } from '../src/security/rbac.js';

const SAMPLE_INVENTORY: FleetInventory = {
  targets: [
    {
      id: 'pve-01',
      name: 'PVE Prod 01',
      kind: 'pve',
      host: 'https://10.10.0.10:8006',
      port: 8006,
      tokenId: 'auditor@pve!ro',
      tokenSecretEnv: 'PVE_01_SECRET',
      tlsFingerprintSha256: 'aa'.repeat(32),
      allowWrites: false,
      tags: ['prod'],
    },
  ],
};

async function connectTestClient(options: ProxmoxServerOptions) {
  const server = createProxmoxMcpServer(options);
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 'qa-contract-client', version: '0.1.0' });
  await server.connect(serverTransport);
  await client.connect(clientTransport);
  return {
    client,
    close: async () => {
      await client.close();
      await server.close();
    },
  };
}

describe('REQ-006 & REQ-007: MCP SDK InMemoryTransport contract (QA-CONTRACT-SDK-01)', () => {
  it('REQ-006, REQ-083 & REQ-124: exposes exactly 30 tools (24 RO/plan/export + 6 mutations) with explicit annotations', async () => {
    expect(ALL_TOOL_DESCRIPTORS).toHaveLength(MAX_MCP_TOOLS);
    expect(MUTATION_TOOL_NAMES.size).toBe(6);

    const { client, close } = await connectTestClient({
      inventory: SAMPLE_INVENTORY,
      toolsetProfile: 'full',
    });
    try {
      const listed = await client.listTools();
      expect(listed.tools).toHaveLength(30);
      for (const tool of listed.tools) {
        expect(tool.annotations).toBeDefined();
        expect(tool.outputSchema).toBeDefined();
      }

      // Invoke proxmox_list_targets and verify dual content + structuredContent
      const res = await client.callTool({ name: 'proxmox_list_targets', arguments: {} });
      expect(res.isError).toBeFalsy();
      expect(res.structuredContent).toBeDefined();
      const structured = res.structuredContent as Record<string, unknown>;
      expect(structured.ok).toBe(true);
      expect(structured.status).toBe('OK');
      expect((structured.data as Record<string, unknown>).count).toBe(1);

      const content = res.content as Array<{ type: string; text: string }>;
      expect(JSON.parse(content[0]!.text)).toEqual(structured);
    } finally {
      await close();
    }
  });

  it('REQ-006 & REQ-007: blocks mutation tools fail-closed when allowWrites=false and enforces profile + principal scopes', async () => {
    const secopsPrincipal: ScopedPrincipal = {
      principalId: 'auditor-1',
      authMethod: 'jwt_pem',
      role: 'secops',
      scopes: new Set(ROLE_DEFAULT_SCOPES.secops),
      toolsetProfile: 'secops-audit',
    };

    const { client: secClient, close: closeSec } = await connectTestClient({
      inventory: SAMPLE_INVENTORY,
      toolsetProfile: 'full',
      principal: secopsPrincipal,
    });
    try {
      const listed = await secClient.listTools();
      const names = listed.tools.map((t) => t.name);
      expect(names).toContain('proxmox_run_cis_audit');
      expect(names).toContain('proxmox_search_docs');
      expect(names).toContain('proxmox_get_doc_topic');
      expect(names).not.toContain('proxmox_apply_planned_change');
      expect(names).not.toContain('proxmox_semaphore_run_template');
    } finally {
      await closeSec();
    }

    // Even when full profile registers mutation tools, allowWrites=false returns WRITES_DISABLED
    const { client: fullRoClient, close: closeRo } = await connectTestClient({
      inventory: SAMPLE_INVENTORY,
      toolsetProfile: 'full',
      allowWrites: false,
    });
    try {
      const blocked = await fullRoClient.callTool({
        name: 'proxmox_apply_planned_change',
        arguments: { target_id: 'pve-01', params: { plan_id: 'plan_1' } },
      });
      expect(blocked.isError).toBe(true);
      const structured = blocked.structuredContent as Record<string, unknown>;
      expect(structured.status).toBe('WRITES_DISABLED');

      const unconfigured = await fullRoClient.callTool({
        name: 'proxmox_get_cluster_health',
        arguments: { target_id: 'pve-01' },
      });
      expect(unconfigured.isError).toBe(true);
      expect((unconfigured.structuredContent as Record<string, unknown>).status).toBe(
        'NOT_CONFIGURED'
      );
    } finally {
      await closeRo();
    }

    // Custom handler redacts leaked credentials automatically via buildValidatedToolResult
    const { client: customClient, close: closeCustom } = await connectTestClient({
      inventory: SAMPLE_INVENTORY,
      toolsetProfile: 'sre-ro',
      handlers: {
        proxmox_get_cluster_health: async () => ({
          ok: true,
          tool: 'proxmox_get_cluster_health',
          status: 'OK',
          summary: 'Checked PVEAPIToken=root@pam!x=leaked-val',
          data: { quorum: true, apiKey: 'secret-leak' },
          warnings: [],
        }),
      },
    });
    try {
      const listed = await customClient.listTools();
      expect(listed.tools.every((t) => !MUTATION_TOOL_NAMES.has(t.name))).toBe(true);

      const res = await customClient.callTool({
        name: 'proxmox_get_cluster_health',
        arguments: { target_id: 'pve-01' },
      });
      const structured = res.structuredContent as Record<string, unknown>;
      expect(structured.summary).toBe('Checked [REDACTED]');
      expect((structured.data as Record<string, unknown>).apiKey).toBe('[REDACTED]');
    } finally {
      await closeCustom();
    }
  });
});
