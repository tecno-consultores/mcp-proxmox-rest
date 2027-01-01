// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterEach, describe, expect, it } from 'vitest';
import { parseServeFlags, runServeAsync } from '../src/cli.js';
import type { FleetInventory, FleetTarget } from '../src/config/inventory.js';
import { ALL_TOOL_DESCRIPTORS } from '../src/mcp/toolCatalog.js';
import type { RestFetchFn } from '../src/proxmox/restClient.js';
import {
  createFullRuntimeHandlers,
  loadRuntimeConfigFromEnv,
  startMcpRuntime,
  type RuntimeConfig,
} from '../src/runtime/bootstrap.js';
import { EXIT_CONFIG, EXIT_GUARDRAIL, ProxmoxSecurityError } from '../src/security/errors.js';
import { ROLE_DEFAULT_SCOPES, type ScopedPrincipal } from '../src/security/rbac.js';
import { saveGoldenSnapshot0600 } from '../src/services/configDiff.js';
import { PACKAGE_VERSION } from '../src/version.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-proxmox-rt-'));
  tempDirs.push(dir);
  return dir;
}

function write0600(filePath: string, content: string): string {
  fs.writeFileSync(filePath, content, { mode: 0o600 });
  fs.chmodSync(filePath, 0o600);
  return filePath;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

const PVE_TARGET: FleetTarget = {
  id: 'pve-01',
  name: 'PVE 01',
  kind: 'pve',
  host: 'https://10.10.0.10:8006',
  port: 8006,
  tokenId: 'ops@pve!mcp',
  tokenSecretEnv: 'PVE_01_SECRET',
  allowWrites: true,
  tags: ['lab'],
};

const PBS_TARGET: FleetTarget = {
  id: 'pbs-01',
  name: 'PBS 01',
  kind: 'pbs',
  host: 'https://10.10.0.20:8007',
  port: 8007,
  tokenId: 'ops@pbs!mcp',
  tokenSecretEnv: 'PBS_01_SECRET',
  allowWrites: true,
  tags: ['backup'],
};

const INVENTORY: FleetInventory = { targets: [PVE_TARGET, PBS_TARGET] };

function buildLiveMockFetch(mutations: Array<{ method: string; url: string }>): RestFetchFn {
  return async (url, init) => {
    if (init.method !== 'GET') {
      mutations.push({ method: init.method, url });
      return {
        status: 200,
        ok: true,
        text: async () => JSON.stringify({ data: 'UPID:pve1:0009:ok' }),
      };
    }
    if (url.includes('/tasks/UPID%3Apve1%3A0009%3Aok/status')) {
      return {
        status: 200,
        ok: true,
        text: async () => JSON.stringify({ data: { status: 'stopped', exitstatus: 'OK' } }),
      };
    }
    if (url.includes('/tasks/UPID%3Apve1%3A0009%3Aok/log')) {
      return {
        status: 200,
        ok: true,
        text: async () => JSON.stringify({ data: [{ t: 'TASK OK' }] }),
      };
    }
    if (url.endsWith('/cluster/status')) {
      return {
        status: 200,
        ok: true,
        text: async () => JSON.stringify({ data: [{ type: 'cluster', quorate: 1 }] }),
      };
    }
    if (url.endsWith('/nodes')) {
      return {
        status: 200,
        ok: true,
        text: async () =>
          JSON.stringify({
            data: [
              {
                node: 'pve1',
                status: 'online',
                cpu: 0.2,
                mem: 8 * 1024 ** 3,
                maxmem: 64 * 1024 ** 3,
              },
              {
                node: 'pve2',
                status: 'online',
                cpu: 0.2,
                mem: 8 * 1024 ** 3,
                maxmem: 64 * 1024 ** 3,
              },
            ],
          }),
      };
    }
    if (url.endsWith('/cluster/resources')) {
      return {
        status: 200,
        ok: true,
        text: async () =>
          JSON.stringify({
            data: [
              {
                type: 'storage',
                storage: 'local-zfs',
                plugintype: 'zfspool',
                disk: 10,
                maxdisk: 100,
                status: 'available',
              },
              {
                type: 'qemu',
                vmid: 101,
                name: 'app-01',
                node: 'pve1',
                status: 'running',
                tags: 'lab',
              },
            ],
          }),
      };
    }
    if (url.endsWith('/cluster/firewall/options')) {
      return { status: 200, ok: true, text: async () => JSON.stringify({ data: { enable: 1 } }) };
    }
    if (url.endsWith('/version')) {
      return {
        status: 200,
        ok: true,
        text: async () => JSON.stringify({ data: { version: '8.3.0' } }),
      };
    }
    if (url.endsWith('/status/datastore-usage')) {
      return {
        status: 200,
        ok: true,
        text: async () => JSON.stringify({ data: [{ store: 'main', used: 200, total: 1000 }] }),
      };
    }
    return { status: 200, ok: true, text: async () => JSON.stringify({ data: [] }) };
  };
}

describe('REQ-022..REQ-026: Full 28/28 live MCP tools, stdio/HTTP runtime bootstrap & CLI serve', () => {
  it('REQ-022 & REQ-023: wires all 28/28 MCP tools with zero NOT_CONFIGURED stubs and enforces Safe Mode gates', async () => {
    const dir = makeTempDir();
    const baselinePath = path.join(dir, 'golden.json');
    saveGoldenSnapshot0600(baselinePath, { quorate: true });
    const mutations: Array<{ method: string; url: string }> = [];
    const fetchFn = buildLiveMockFetch(mutations);

    const config: RuntimeConfig = {
      inventory: INVENTORY,
      toolsetProfile: 'full',
      allowWrites: true,
      approvalMode: 'code-only',
      offline: true,
      stdioScopes: new Set([
        'proxmox:read',
        'proxmox:audit',
        'proxmox:mutate',
        'proxmox:semaphore',
      ]),
      planSigningSecret: 'signing-secret-0123456789abcdef',
      httpHost: '127.0.0.1',
      httpPort: 0,
      baselineDir: dir,
    };
    const handlers = createFullRuntimeHandlers(config, {
      env: { PVE_01_SECRET: 'pve-tok', PBS_01_SECRET: 'pbs-tok' },
      clientOptions: { fetchFn },
      pollOptions: { maxPolls: 3, pollIntervalMs: 0, sleepFn: async () => undefined },
      nowMs: () => 1_766_000_000_000,
    });

    // Verify 100% of ALL_TOOL_DESCRIPTORS (28/28) have registered handlers
    expect(Object.keys(handlers)).toHaveLength(ALL_TOOL_DESCRIPTORS.length);
    for (const desc of ALL_TOOL_DESCRIPTORS) {
      expect(handlers[desc.name]).toBeDefined();
    }

    const [ct, st] = InMemoryTransport.createLinkedPair();
    const runtime = await startMcpRuntime({
      mode: 'stdio',
      config,
      deps: {
        env: { PVE_01_SECRET: 'pve-tok', PBS_01_SECRET: 'pbs-tok' },
        clientOptions: { fetchFn },
        pollOptions: { maxPolls: 3, pollIntervalMs: 0, sleepFn: async () => undefined },
        nowMs: () => 1_766_000_000_000,
      },
      stdioTransport: st,
    });
    const client = new Client({ name: 'live-26-client', version: PACKAGE_VERSION });
    await client.connect(ct);
    try {
      const listed = await client.listTools();
      expect(listed.tools).toHaveLength(30);

      // Exercise all 9 newly wired RO tools + list_targets + query_readonly + 360 + cis + cves + diff + blast + vmware
      const roCalls: Array<{ name: string; args: Record<string, unknown> }> = [
        { name: 'proxmox_list_targets', args: {} },
        { name: 'proxmox_get_cluster_health', args: { target_id: 'pve-01' } },
        { name: 'proxmox_inspect_storage_and_ceph', args: { target_id: 'pve-01' } },
        { name: 'proxmox_inspect_workloads', args: { target_id: 'pve-01', limit: 10, offset: 0 } },
        { name: 'proxmox_inspect_network_and_firewall', args: { target_id: 'pve-01' } },
        { name: 'proxmox_inspect_ha_and_replication', args: { target_id: 'pve-01' } },
        { name: 'proxmox_run_360_diagnostics', args: { target_id: 'pve-01' } },
        {
          name: 'proxmox_query_readonly',
          args: { target_id: 'pve-01', params: { path: '/api2/json/version' } },
        },
        { name: 'proxmox_inspect_pbs_datastores', args: { target_id: 'pbs-01' } },
        { name: 'proxmox_audit_backup_coverage', args: { target_id: 'pbs-01' } },
        { name: 'proxmox_inspect_snapshots_and_orphans', args: { target_id: 'pve-01' } },
        {
          name: 'proxmox_get_task_logs',
          args: {
            target_id: 'pve-01',
            limit: 25,
            params: { node: 'pve1', upid: 'UPID:pve1:0009:ok' },
          },
        },
        { name: 'proxmox_get_task_logs', args: { target_id: 'pve-01' } },
        { name: 'proxmox_get_cluster_health', args: {} },
        { name: 'proxmox_run_cis_audit', args: { target_id: 'pve-01' } },
        { name: 'proxmox_check_fleet_cves', args: { target_id: 'pve-01' } },
        {
          name: 'proxmox_diff_config',
          args: { target_id: 'pve-01', params: { baseline_path: baselinePath } },
        },
        {
          name: 'proxmox_evaluate_change_blast_radius',
          args: {
            params: {
              action: 'live_migrate',
              totalVotingNodes: 3,
              onlineVotingNodes: 3,
              nodesRemovedByAction: 0,
              clusterRamTotalGb: 192,
              clusterRamUsedGb: 32,
              targetNodeRamTotalGb: 64,
            },
          },
        },
        {
          name: 'proxmox_audit_vmware_migration',
          args: {
            params: {
              phase: 'post_migration',
              vmName: 'vm-101',
              diskSizeGb: 100,
              targetStorageFreeGb: 500,
              virtioDriversReady: true,
              scsiController: 'virtio-scsi-single',
              nicModel: 'virtio',
              efiDiskConfigured: true,
              vlanMapped: true,
              guestAgentRunning: true,
              initialPbsBackupVerified: true,
            },
          },
        },
        {
          name: 'proxmox_run_cis_audit',
          args: { params: { checks: { 'PVE-SEC-01': true } } },
        },
        {
          name: 'proxmox_check_fleet_cves',
          args: { params: { components: [{ component: 'pve-manager', version: '8.3.0' }] } },
        },
        {
          name: 'proxmox_diff_config',
          args: { params: { baseline_path: baselinePath, live_config: { quorate: true } } },
        },
        {
          name: 'proxmox_get_cluster_health',
          args: {
            params: {
              snapshot: {
                quorate: true,
                nodes: [],
                failedTaskCount: 0,
                storagePools: [],
                disks: [],
                workloads: [],
                datacenterFirewallEnabled: true,
                firewallRules: [],
                pbsDatastores: [],
                backups: [],
                snapshots: [],
              },
            },
          },
        },
      ];
      for (const call of roCalls) {
        const res = await client.callTool({ name: call.name, arguments: call.args });
        const env = res.structuredContent as Record<string, unknown>;
        expect(env.ok, `Expected ok=true for ${call.name}`).toBe(true);
        expect(env.status).toBe('OK');
      }

      // Exercise 3 newly wired Safe Mode mutation tools: dry_run=true default -> 0 remote mutations
      const snapDry = await client.callTool({
        name: 'proxmox_manage_snapshot',
        arguments: {
          target_id: 'pve-01',
          params: { action: 'create', node: 'pve1', vmid: 101, snapname: 'pre1' },
        },
      });
      expect((snapDry.structuredContent as Record<string, unknown>).ok).toBe(true);
      const bakDry = await client.callTool({
        name: 'proxmox_trigger_backup_or_verify',
        arguments: { target_id: 'pve-01', params: { mode: 'vzdump', node: 'pve1', vmid: 101 } },
      });
      expect((bakDry.structuredContent as Record<string, unknown>).ok).toBe(true);
      const migDry = await client.callTool({
        name: 'proxmox_live_migrate_workload',
        arguments: {
          target_id: 'pve-01',
          params: { node: 'pve1', target_node: 'pve2', vmid: 101, kind: 'lxc' },
        },
      });
      expect((migDry.structuredContent as Record<string, unknown>).ok).toBe(true);
      expect(mutations).toHaveLength(0);

      // Live mutations (dry_run=false) execute REST calls + bounded UPID polling
      const snapCreate = await client.callTool({
        name: 'proxmox_manage_snapshot',
        arguments: {
          target_id: 'pve-01',
          dry_run: false,
          params: { action: 'create', node: 'pve1', vmid: 101, snapname: 'pre1' },
        },
      });
      expect((snapCreate.structuredContent as Record<string, unknown>).ok).toBe(true);

      const snapRollback = await client.callTool({
        name: 'proxmox_manage_snapshot',
        arguments: {
          target_id: 'pve-01',
          dry_run: false,
          params: { action: 'rollback', node: 'pve1', vmid: 101, snapname: 'pre1', tags: ['lab'] },
        },
      });
      expect((snapRollback.structuredContent as Record<string, unknown>).ok).toBe(true);

      const snapDelete = await client.callTool({
        name: 'proxmox_manage_snapshot',
        arguments: {
          target_id: 'pve-01',
          dry_run: false,
          params: { action: 'delete', node: 'pve1', vmid: 101, snapname: 'pre1' },
        },
      });
      expect((snapDelete.structuredContent as Record<string, unknown>).ok).toBe(true);

      const pbsVerify = await client.callTool({
        name: 'proxmox_trigger_backup_or_verify',
        arguments: {
          target_id: 'pbs-01',
          dry_run: false,
          params: { mode: 'pbs_verify', datastore: 'main' },
        },
      });
      expect((pbsVerify.structuredContent as Record<string, unknown>).ok).toBe(true);

      const migLive = await client.callTool({
        name: 'proxmox_live_migrate_workload',
        arguments: {
          target_id: 'pve-01',
          dry_run: false,
          params: {
            node: 'pve1',
            target_node: 'pve2',
            vmid: 101,
            tags: ['lab'],
            blast_radius: {
              action: 'live_migrate',
              totalVotingNodes: 3,
              onlineVotingNodes: 3,
              nodesRemovedByAction: 0,
              clusterRamTotalGb: 192,
              clusterRamUsedGb: 32,
              targetNodeRamTotalGb: 64,
            },
          },
        },
      });
      expect((migLive.structuredContent as Record<string, unknown>).ok).toBe(true);

      const vzdumpLive = await client.callTool({
        name: 'proxmox_trigger_backup_or_verify',
        arguments: {
          target_id: 'pve-01',
          dry_run: false,
          params: { mode: 'vzdump', node: 'pve1', vmid: 101, storage: 'pbs-main' },
        },
      });
      expect((vzdumpLive.structuredContent as Record<string, unknown>).ok).toBe(true);
      expect(mutations.map((m) => m.method)).toEqual([
        'POST',
        'POST',
        'DELETE',
        'POST',
        'POST',
        'POST',
      ]);

      // Direct guardrails: unknown target, missing required field, protected tag, DESTRUCTIVE blast radius
      const ctx = { inventory: INVENTORY, toolsetProfile: 'full' as const, allowWrites: true };
      await expect(
        handlers.proxmox_get_cluster_health!({ target_id: 'missing-id' }, ctx)
      ).rejects.toThrowError(/was not found/);
      await expect(
        handlers.proxmox_get_cluster_health!({}, { ...ctx, inventory: { targets: [] } })
      ).rejects.toThrowError(/default/);

      // Exercise principal passing, non-array tags, omitted vmid/action/blast_radius & non-UPID REST responses
      const adminPrincipal: ScopedPrincipal = {
        principalId: 'admin-rt',
        authMethod: 'jwt_pem',
        role: 'admin',
        scopes: new Set(ROLE_DEFAULT_SCOPES.admin),
        toolsetProfile: 'full',
      };
      const noUpidHandlers = createFullRuntimeHandlers(
        { ...config, allowedCidrs: ['10.10.0.0/24'] },
        {
          env: { PVE_01_SECRET: 'pve-tok' },
          clientOptions: {
            fetchFn: async () => ({ status: 200, ok: true, text: async () => 'null' }),
          },
          safeModeCallbacks: {
            takePreSnapshot: async () => 's',
            applyMutation: async () => ({}),
            verifyPostFix: async () => true,
            rollback: async () => undefined,
          },
        }
      );
      const noUpidCreate = await noUpidHandlers.proxmox_manage_snapshot!(
        {
          target_id: 'pve-01',
          dry_run: false,
          params: { node: 'pve1', vmid: 101, snapname: 's0', kind: 'lxc', tags: 'not-array' },
        },
        { ...ctx, principal: adminPrincipal }
      );
      expect(noUpidCreate.data.upid).toBeNull();
      const noUpidDel = await noUpidHandlers.proxmox_manage_snapshot!(
        {
          target_id: 'pve-01',
          dry_run: false,
          params: { action: 'delete', node: 'pve1', vmid: 101, snapname: 's0' },
        },
        { ...ctx, principal: adminPrincipal }
      );
      expect(noUpidDel.data.upid).toBeNull();
      const noBlastMig = await noUpidHandlers.proxmox_live_migrate_workload!(
        {
          target_id: 'pve-01',
          dry_run: false,
          params: { node: 'pve1', target_node: 'pve2', vmid: 101 },
        },
        { ...ctx, principal: adminPrincipal }
      );
      expect(noBlastMig.ok).toBe(true);

      try {
        await handlers.proxmox_manage_snapshot!(
          {
            target_id: 'pve-01',
            params: { action: 'delete', node: 'pve1', vmid: 101, snapname: 's1', tags: ['prod'] },
          },
          { ...ctx, principal: adminPrincipal }
        );
        expect.fail('Expected protected-tag block');
      } catch (err) {
        expect((err as ProxmoxSecurityError).exitCode).toBe(EXIT_GUARDRAIL);
      }

      try {
        await handlers.proxmox_manage_snapshot!(
          { target_id: 'pve-01', params: { action: 'create', vmid: 101, snapname: 's1' } },
          { ...ctx, principal: adminPrincipal }
        );
        expect.fail('Expected missing node error');
      } catch (err) {
        expect((err as ProxmoxSecurityError).exitCode).toBe(EXIT_CONFIG);
      }

      await expect(
        handlers.proxmox_live_migrate_workload!(
          {
            target_id: 'pve-01',
            params: {
              node: 'pve1',
              target_node: 'pve2',
              vmid: 101,
              blast_radius: {
                action: 'evacuate_node',
                totalVotingNodes: 3,
                onlineVotingNodes: 3,
                nodesRemovedByAction: 2,
                clusterRamTotalGb: 192,
                clusterRamUsedGb: 160,
                targetNodeRamTotalGb: 64,
              },
            },
          },
          { ...ctx, principal: adminPrincipal }
        )
      ).rejects.toThrowError(/DESTRUCTIVE/);
    } finally {
      await client.close();
      await runtime.close();
    }
  });

  it('REQ-024 & REQ-026: loads env config, enforces HTTP auth fail-closed, and runs live serve --http/--stdio', async () => {
    const dir = makeTempDir();
    const invPath = write0600(
      path.join(dir, 'proxmox.yaml'),
      `targets:\n  - id: pve-01\n    name: PVE 01\n    kind: pve\n    host: https://10.10.0.10:8006\n    token_id: ops@pve!ro\n    token_secret_env: PVE_01_SECRET\n    allow_writes: false\n`
    );
    const { publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const jwtPemPath = write0600(
      path.join(dir, 'jwt.pem'),
      publicKey.export({ type: 'spki', format: 'pem' }).toString()
    );
    const rbacPath = write0600(
      path.join(dir, 'rbac.yaml'),
      `tokens:\n  - principal_id: ops-ro\n    token_env: SCOPED_RBAC_TOKEN\n    role: viewer\n`
    );
    const bearer = 'live-http-bearer-token-0123456789abcdef';

    const loaded = loadRuntimeConfigFromEnv({
      PROXMOX_INVENTORY_FILE: invPath,
      PROXMOX_TOOLSET_PROFILE: 'secops-audit',
      PROXMOX_ALLOW_WRITES: 'false',
      PROXMOX_APPROVAL_MODE: 'code-only',
      PROXMOX_OFFLINE: 'true',
      PROXMOX_ALLOWED_CIDRS: '10.10.0.0/24',
      PROXMOX_HTTP_HOST: '127.0.0.1',
      PROXMOX_HTTP_PORT: '8787',
      PROXMOX_HTTP_TOKEN: bearer,
      PROXMOX_RBAC_TOKENS_FILE: rbacPath,
      PROXMOX_JWT_PUBLIC_KEY_FILE: jwtPemPath,
      PROXMOX_JWT_ALG: 'ES256',
      PROXMOX_JWT_ISSUER: 'https://idp.corp.local',
      PROXMOX_JWT_AUDIENCE: 'mcp-proxmox-rest',
      PROXMOX_HTTP_ALLOWED_HOSTS: '127.0.0.1,localhost',
      PROXMOX_HTTP_ALLOWED_CIDRS: '127.0.0.0/8',
      SEMAPHORE_URL: 'https://semaphore.corp.local',
      SEMAPHORE_API_TOKEN: 'sem-secret',
      SEMAPHORE_PROJECT_ID: '2',
      SEMAPHORE_ALLOWED_TEMPLATE_IDS: '10,20',
    });
    expect(loaded.inventory.targets).toHaveLength(1);
    expect(loaded.toolsetProfile).toBe('secops-audit');
    expect(loaded.allowWrites).toBe(false);
    expect(loaded.approvalMode).toBe('code-only');
    expect(loaded.offline).toBe(true);
    expect(loaded.httpPort).toBe(8787);
    expect(loaded.semaphoreClient).toBeDefined();
    expect(loaded.httpAuth?.bearerToken).toBe(bearer);
    expect(loaded.httpAuth?.scopedTokensFile).toBe(rbacPath);
    expect(loaded.httpAuth?.jwtPubkeyFile).toBe(jwtPemPath);

    // Out-of-range HTTP port and invalid SEMAPHORE_PROJECT_ID fail closed (REQ-110)
    expect(() => loadRuntimeConfigFromEnv({ PROXMOX_HTTP_PORT: '99999' })).toThrow(
      /PROXMOX_HTTP_PORT/
    );
    expect(() =>
      loadRuntimeConfigFromEnv({
        SEMAPHORE_URL: 'https://semaphore.corp.local',
        SEMAPHORE_API_TOKEN: 'sem-tok',
        SEMAPHORE_PROJECT_ID: 'invalid',
      })
    ).toThrow(/SEMAPHORE_PROJECT_ID/);

    // Exercise comma-only CSV and full-handlers with semaphore + allowlists
    const edgeCfg = loadRuntimeConfigFromEnv({
      PROXMOX_ALLOWED_CIDRS: ' , , ',
      PROXMOX_APPROVAL_MODE: 'auto',
      SEMAPHORE_URL: 'https://semaphore.corp.local',
      SEMAPHORE_API_TOKEN: 'sem-tok',
      SEMAPHORE_PROJECT_ID: '1',
    });
    expect(edgeCfg.allowedCidrs).toBeUndefined();
    expect(edgeCfg.approvalMode).toBe('auto');
    expect(edgeCfg.semaphoreClient).toBeDefined();
    expect(Object.keys(createFullRuntimeHandlers(loaded))).toHaveLength(30);

    // Live HTTP runtime with explicit httpAllowedHosts & httpAllowedClientCidrs
    const restrictedHttp = await startMcpRuntime({
      mode: 'http',
      config: { ...loaded, httpPort: 0 },
    });
    await restrictedHttp.close();

    // Empty env defaults fail-closed on HTTP without auth
    const emptyCfg = loadRuntimeConfigFromEnv({});
    expect(emptyCfg.toolsetProfile).toBe('sre-ro');
    expect(emptyCfg.allowWrites).toBe(false);
    expect(emptyCfg.approvalMode).toBe('code-only');
    await expect(startMcpRuntime({ mode: 'http', config: emptyCfg })).rejects.toThrowError(
      /HTTP transport requires/
    );

    // parseServeFlags + runServeAsync --check
    expect(parseServeFlags(['--http', '--host', '127.0.0.1', '--port', '8888', '--check'])).toEqual(
      {
        mode: 'http',
        stdioExplicit: false,
        host: '127.0.0.1',
        port: 8888,
        checkOnly: true,
      }
    );
    let out = '';
    let err = '';
    const io = {
      isTTY: false,
      stdout: (c: string) => {
        out += c;
      },
      stderr: (c: string) => {
        err += c;
      },
    };
    const checked = await runServeAsync(['--stdio', '--check'], io, {
      PROXMOX_INVENTORY_FILE: invPath,
    });
    expect(checked).toBeNull();
    expect(JSON.parse(out)).toEqual({
      status: 'READY',
      mode: 'stdio',
      profile: 'sre-ro',
      allow_writes: false,
      targets: 1,
    });

    // Live HTTP runtime via runServeAsync on ephemeral port 0
    const liveHttp = await runServeAsync(['--http', '--host', '127.0.0.1', '--port', '0'], io, {
      PROXMOX_INVENTORY_FILE: invPath,
      PROXMOX_HTTP_TOKEN: bearer,
    });
    expect(liveHttp).not.toBeNull();
    expect(err).toContain(`mcp-proxmox-rest v${PACKAGE_VERSION} serving MCP on http://127.0.0.1:`);
    try {
      const base = `http://127.0.0.1:${String(liveHttp!.port)}`;
      const health = await fetch(`${base}/healthz`);
      expect(health.status).toBe(200);
      expect(await health.json()).toEqual({
        status: 'ok',
        service: '@sinfallas/mcp-proxmox-rest',
        version: PACKAGE_VERSION,
      });

      const unauth = await fetch(`${base}/mcp`, { method: 'POST', body: '{}' });
      expect(unauth.status).toBe(401);

      const authRes = await fetch(`${base}/mcp`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${bearer}`,
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
      });
      expect(authRes.status).toBe(200);
    } finally {
      await liveHttp!.close();
    }
  });

  it('REQ-025: verifies hardened non-root docker-compose.yml, .env.example & 100% local Docker publish (zero CI deploy)', () => {
    const root = process.cwd();
    const compose = fs.readFileSync(path.join(root, 'docker-compose.yml'), 'utf8');
    expect(compose).toMatch(/user:\s*['"]\$\{PROXMOX_UID:-10001\}:\$\{PROXMOX_GID:-10001\}['"]/);
    expect(compose).toContain('read_only: true');
    expect(compose).toContain('no-new-privileges:true');
    expect(compose).toContain('PROXMOX_ALLOW_WRITES: ${PROXMOX_ALLOW_WRITES:-false}');
    expect(compose).toContain('127.0.0.1:${PROXMOX_HTTP_PORT:-8787}:8787');

    const envExample = fs.readFileSync(path.join(root, '.env.example'), 'utf8');
    expect(envExample).toContain('PROXMOX_ALLOW_WRITES=false');
    expect(envExample).toContain('PROXMOX_HTTP_TOKEN=REPLACE_WITH');

    expect(fs.existsSync(path.join(root, '.github/workflows/release.yml'))).toBe(false);
    expect(fs.existsSync(path.join(root, '.gitlab-ci.yml'))).toBe(false);
    const publisher = fs.readFileSync(path.join(root, 'scripts/publicar-mcp.sh'), 'utf8');
    expect(publisher).toContain('pnpm publish --access public');
    expect(publisher).toContain('mcp-publisher');
  });
});
