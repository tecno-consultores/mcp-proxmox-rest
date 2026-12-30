// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Real-world behavioral regression suite for Convergence Loop Round 2 CRITICAL/HIGH findings.

import { execFileSync, spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { FleetTarget } from '../src/config/inventory.js';
import { createLiveMutationHandlers } from '../src/mcp/liveMutationHandlers.js';
import { createLiveRoHandlers } from '../src/mcp/liveRoHandlers.js';
import { createWave3Handlers } from '../src/mcp/wave3Handlers.js';
import { collectPveCisFull } from '../src/proxmox/liveCisCollector.js';
import {
  collectLiveFleetSnapshot,
  correlateInventoryPbsSnapshots,
  TargetClientPool,
} from '../src/proxmox/liveCollector.js';
import { createLiveSafeModeCallbacks } from '../src/proxmox/liveSafeMode.js';
import { PlanStore } from '../src/proxmox/planStore.js';
import { ProxmoxRestClient } from '../src/proxmox/restClient.js';
import {
  assertGuestMatchesEndpoint,
  createSignedRemediationPlan,
  extractGuestTargetFromEndpoint,
} from '../src/proxmox/safeMode.js';
import { loadRuntimeConfigFromEnv, startMcpRuntime } from '../src/runtime/bootstrap.js';
import { ProxmoxSecurityError } from '../src/security/errors.js';
import { assertAllowedProxmoxDocUrl } from '../src/security/externalFetch.js';
import { OidcJwksVerifier } from '../src/security/oidcJwks.js';
import { validateTargetUrl, validateTargetUrlPreDns } from '../src/security/ssrfGuard.js';
import { SemaphoreRestClient } from '../src/semaphore/client.js';
import type { ProxmoxServerContext } from '../src/server.js';
import { evaluateChangeBlastRadius } from '../src/services/blastRadius.js';
import { evaluateCisAudit } from '../src/services/cisAudit.js';
import type { FleetDiagnosticInput } from '../src/services/diagnostics.js';

const tempDirs: string[] = [];

function makeTempDir(prefix = 'mcp-conv-r2-'): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

const SIGNING_SECRET = 'FAKE_TEST_ONLY_ROUND2_PLAN_SIGNING_SECRET_MIN_32_CHARS';

const DEFAULT_PORTS: Readonly<Record<'pve' | 'pbs' | 'pdm', number>> = Object.freeze({
  pve: 8006,
  pbs: 8007,
  pdm: 8443,
});

function makeTarget(
  kind: 'pve' | 'pbs' | 'pdm',
  overrides: Partial<FleetTarget> = {}
): FleetTarget {
  return {
    id: `${kind}-r2`,
    name: `${kind.toUpperCase()} R2`,
    kind,
    host: `https://${kind}-r2.internal`,
    port: DEFAULT_PORTS[kind],
    tokenId: `ops@${kind}!tok`,
    tokenSecretEnv: `${kind.toUpperCase()}_R2_SECRET`,
    allowWrites: kind !== 'pdm',
    tags: [],
    ...overrides,
  };
}

function makeAdminCtx(
  targets: readonly FleetTarget[],
  overrides: Partial<ProxmoxServerContext> = {}
): ProxmoxServerContext {
  return {
    inventory: { targets },
    toolsetProfile: 'full',
    allowWrites: true,
    principal: {
      principalId: 'admin-r2',
      authMethod: 'bearer_token',
      role: 'admin',
      toolsetProfile: 'full',
      scopes: new Set(['proxmox:read', 'proxmox:audit', 'proxmox:mutate', 'proxmox:semaphore']),
    },
    ...overrides,
  };
}

function makeEmptySnapshot(nowMs = Date.now()): FleetDiagnosticInput {
  return {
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
    nowMs,
  };
}

describe('Convergence Loop Round 2: CRITICAL & HIGH behavioral regressions', () => {
  it('binds guest endpoints to plan.guest and rejects mismatched or omitted-guest tampering in safeMode & liveSafeMode', async () => {
    const autoPlan = createSignedRemediationPlan(
      {
        targetId: 'pve-r2',
        action: 'update_guest_config',
        resourceId: 'vm-105',
        findingIds: [],
        tags: [],
        method: 'PUT',
        endpoint: '/api2/json/nodes/pve1/qemu/105/config',
        body: { memory: 4096 },
      },
      SIGNING_SECRET
    );
    expect(autoPlan.guest).toEqual({ node: 'pve1', kind: 'qemu', vmid: 105 });
    expect(extractGuestTargetFromEndpoint('/api2/json/nodes/pve1/qemu/50/config')).toBeNull();
    expect(assertGuestMatchesEndpoint(null, '/api2/json/cluster/firewall/options')).toBeNull();

    expect(() =>
      createSignedRemediationPlan(
        {
          targetId: 'pve-r2',
          action: 'update_guest_config',
          resourceId: 'vm-105',
          findingIds: [],
          tags: [],
          guest: { node: 'pve1', kind: 'qemu', vmid: 101 },
          method: 'PUT',
          endpoint: '/api2/json/nodes/pve1/qemu/105/config',
          body: { memory: 4096 },
        },
        SIGNING_SECRET
      )
    ).toThrow(ProxmoxSecurityError);

    const pve = makeTarget('pve');
    const pool = new TargetClientPool({
      env: { PVE_R2_SECRET: 'FAKE_TEST_ONLY_SECRET' },
      clientOptions: {
        fetchFn: async () => ({ ok: true, status: 200, text: async () => '{"data":{}}' }),
      },
    });
    const forgedNoGuest = { ...autoPlan, guest: null };
    expect(() =>
      createLiveSafeModeCallbacks({
        target: pve,
        clientPool: pool,
        plan: forgedNoGuest,
        params: {
          method: 'PUT',
          endpoint: '/api2/json/nodes/pve1/qemu/105/config',
          body: { memory: 4096 },
        },
      })
    ).toThrow(/guest endpoint/i);

    const curatedPlan = createSignedRemediationPlan(
      {
        targetId: 'pve-r2',
        action: 'enable_datacenter_firewall',
        resourceId: 'cluster',
        findingIds: ['PVE-SEC-04'],
        tags: [],
      },
      SIGNING_SECRET
    );
    expect(() =>
      createLiveSafeModeCallbacks({
        target: pve,
        clientPool: pool,
        plan: curatedPlan,
        params: { verify_field: 'unrelated_field' },
      })
    ).toThrow(/verify_field/i);
    expect(() =>
      createLiveSafeModeCallbacks({
        target: pve,
        clientPool: pool,
        plan: curatedPlan,
        params: { verify_expected: 0 },
      })
    ).toThrow(/verify_expected/i);

    const validCbs = createLiveSafeModeCallbacks({
      target: pve,
      clientPool: pool,
      plan: curatedPlan,
      params: { verify_field: 'enable', verify_expected: 1 },
    });
    expect(validCbs).toBeDefined();
    await pool.close();
  });

  it('fails closed PVE-STOR-05 on guest snapshot or disk errors and PVE-HA-03 on /nodes 403', async () => {
    const pve = makeTarget('pve');
    const makeClient = (opts: { snapStatus?: number; diskStatus?: number; nodesStatus?: number }) =>
      new ProxmoxRestClient(pve, 'FAKE_TEST_ONLY_SECRET', {
        fetchFn: async (url) => {
          if (url.endsWith('/api2/json/nodes')) {
            const st = opts.nodesStatus ?? 200;
            return {
              ok: st === 200,
              status: st,
              text: async () =>
                st === 200 ? JSON.stringify({ data: [{ node: 'pve1', status: 'online' }] }) : '403',
            };
          }
          if (url.includes('/cluster/resources')) {
            return {
              ok: true,
              status: 200,
              text: async () =>
                JSON.stringify({
                  data: [{ type: 'qemu', node: 'pve1', vmid: 100, status: 'running' }],
                }),
            };
          }
          if (url.includes('/qemu/100/snapshot')) {
            const st = opts.snapStatus ?? 200;
            return {
              ok: st === 200,
              status: st,
              text: async () => (st === 200 ? '{"data":[]}' : 'error'),
            };
          }
          if (url.includes('/disks/list')) {
            const st = opts.diskStatus ?? 200;
            return {
              ok: st === 200,
              status: st,
              text: async () => (st === 200 ? '{"data":[]}' : 'error'),
            };
          }
          return { ok: true, status: 200, text: async () => '{"data":[]}' };
        },
      });

    const c1 = makeClient({ snapStatus: 500 });
    const cis1 = evaluateCisAudit(await collectPveCisFull(c1));
    expect(cis1.results.find((r) => r.id === 'PVE-STOR-05')?.status).not.toBe('PASS');
    await c1.close();

    const c2 = makeClient({ diskStatus: 403 });
    const cis2 = evaluateCisAudit(await collectPveCisFull(c2));
    expect(cis2.results.find((r) => r.id === 'PVE-STOR-05')?.status).toBe('FAIL_CLOSED');
    await c2.close();

    const c3 = makeClient({ nodesStatus: 403 });
    const cis3 = evaluateCisAudit(await collectPveCisFull(c3));
    expect(cis3.results.find((r) => r.id === 'PVE-HA-03')?.status).toBe('FAIL_CLOSED');
    await c3.close();
  });

  it('collects disks across multiple online PVE nodes, fails blast scope without /nodes, and isolates PBS namespaces/stores/host-backups', async () => {
    const pve = makeTarget('pve');
    const nowMs = Date.now();
    const pveClient = new ProxmoxRestClient(pve, 'FAKE_TEST_ONLY_SECRET', {
      fetchFn: async (url) => {
        if (url.endsWith('/api2/json/nodes')) {
          return {
            ok: true,
            status: 200,
            text: async () =>
              JSON.stringify({
                data: [
                  { node: 'pve1', status: 'online', maxmem: 32e9, mem: 8e9, maxcpu: 8, cpu: 0.2 },
                  { node: 'pve2', status: 'online', maxmem: 32e9, mem: 8e9, maxcpu: 8, cpu: 0.2 },
                  { node: 'pve3', status: 'offline', maxmem: 32e9, mem: 0, maxcpu: 8, cpu: 0 },
                ],
              }),
          };
        }
        if (url.includes('/nodes/pve1/disks/list')) {
          return {
            ok: true,
            status: 200,
            text: async () => JSON.stringify({ data: [{ devpath: '/dev/sda', health: 'PASSED' }] }),
          };
        }
        if (url.includes('/nodes/pve2/disks/list')) {
          return {
            ok: true,
            status: 200,
            text: async () =>
              JSON.stringify({
                data: [{ devpath: '/dev/nvme0n1', health: 'PASSED', wearout: 88 }],
              }),
          };
        }
        return { ok: true, status: 200, text: async () => '{"data":[]}' };
      },
    });
    const storageSnap = await collectLiveFleetSnapshot(pveClient, pve, nowMs, 'storage');
    expect(storageSnap.disks.map((d) => d.device).sort((a, b) => a.localeCompare(b))).toEqual([
      '/dev/nvme0n1',
      '/dev/sda',
    ]);
    await pveClient.close();

    const brokenNodesClient = new ProxmoxRestClient(pve, 'FAKE_TEST_ONLY_SECRET', {
      fetchFn: async (url) => {
        if (url.includes('/cluster/status')) {
          return {
            ok: true,
            status: 200,
            text: async () => JSON.stringify({ data: [{ type: 'cluster', quorate: 1 }] }),
          };
        }
        return { ok: false, status: 500, text: async () => 'boom' };
      },
    });
    await expect(collectLiveFleetSnapshot(brokenNodesClient, pve, nowMs, 'blast')).rejects.toThrow(
      /HTTP 500.*boom/i
    );
    await brokenNodesClient.close();

    const pbsGood = makeTarget('pbs', { id: 'pbs-good', host: 'https://pbs-good.internal' });
    const pbsBad = makeTarget('pbs', { id: 'pbs-bad', host: 'https://pbs-bad.internal' });
    const nowSec = Math.floor(nowMs / 1000);
    const pool = new TargetClientPool({
      env: { PBS_R2_SECRET: 'FAKE_TEST_ONLY_SECRET' },
      clientOptions: {
        fetchFn: async (url) => {
          if (url.includes('pbs-bad.internal')) {
            return { ok: false, status: 503, text: async () => 'unavailable' };
          }
          if (url.endsWith('/status/datastore-usage')) {
            return {
              ok: true,
              status: 200,
              text: async () =>
                JSON.stringify({
                  data: [
                    { store: 'store-a', total: 1000, used: 200 },
                    { store: 'store-b', total: 1000, used: 300 },
                  ],
                }),
            };
          }
          if (url.includes('/store-a/namespace')) {
            return {
              ok: true,
              status: 200,
              text: async () => JSON.stringify({ data: [{ ns: 'prod' }] }),
            };
          }
          if (url.includes('/store-a/snapshots?ns=prod')) {
            return {
              ok: true,
              status: 200,
              text: async () =>
                JSON.stringify({
                  data: [
                    {
                      'backup-type': 'vm',
                      'backup-id': '100',
                      'backup-time': nowSec - 3600,
                      verification: { state: 'ok' },
                    },
                    { 'backup-type': 'host', 'backup-id': '100', 'backup-time': nowSec },
                    { 'backup-type': 'ct', 'backup-id': '101', 'backup-time': 0 },
                  ],
                }),
            };
          }
          if (url.includes('/store-b/snapshots')) {
            return {
              ok: true,
              status: 200,
              text: async () =>
                JSON.stringify({
                  data: [
                    {
                      'backup-type': 'vm',
                      'backup-id': '100',
                      'backup-time': nowSec - 7200,
                      verification: { state: 'ok' },
                    },
                  ],
                }),
            };
          }
          return { ok: true, status: 200, text: async () => '{"data":[]}' };
        },
      },
    });
    const correlated = await correlateInventoryPbsSnapshots(
      makeEmptySnapshot(nowMs),
      { targets: [pbsGood, pbsBad] },
      pool,
      nowMs
    );
    expect((correlated.warnings ?? []).some((w) => w.includes('pbs-bad'))).toBe(true);
    expect(correlated.backups.filter((b) => b.vmid === 100)).toHaveLength(2);
    expect(correlated.backups.some((b) => b.vmid === 100 && b.namespace === 'prod')).toBe(true);
    expect(correlated.backups.find((b) => b.vmid === 101)?.lastBackupAgeHours).toBe(99_999);
    await pool.close();
  });

  it('enforces target kind on mutations, fail-closed blast telemetry on live migrate, online-only RAM, and single-node quorum', async () => {
    const pve = makeTarget('pve');
    const pbs = makeTarget('pbs');
    const pdm = makeTarget('pdm');
    const ctx = makeAdminCtx([pve, pbs, pdm]);

    const singleNodeBlast = evaluateChangeBlastRadius({
      action: 'upgrade_node',
      totalVotingNodes: 1,
      onlineVotingNodes: 1,
      nodesRemovedByAction: 1,
      clusterRamTotalGb: 64,
      clusterRamUsedGb: 16,
      targetNodeRamTotalGb: 64,
    });
    expect(singleNodeBlast.quorumSurvives).toBe(false);
    expect(singleNodeBlast.riskLevel).toBe('DESTRUCTIVE');

    const pool = new TargetClientPool({
      env: {
        PVE_R2_SECRET: 'FAKE_TEST_ONLY_SECRET',
        PBS_R2_SECRET: 'FAKE_TEST_ONLY_SECRET',
        PDM_R2_SECRET: 'FAKE_TEST_ONLY_SECRET',
      },
      clientOptions: {
        fetchFn: async (url) => {
          if (url.includes('/cluster/status')) {
            return {
              ok: true,
              status: 200,
              text: async () => JSON.stringify({ data: [{ type: 'cluster', quorate: 1 }] }),
            };
          }
          if (url.endsWith('/api2/json/nodes')) {
            return {
              ok: true,
              status: 200,
              text: async () =>
                JSON.stringify({
                  data: [
                    { node: 'pve1', status: 'online', maxmem: 64 * 1024 ** 3, mem: 32 * 1024 ** 3 },
                    { node: 'pve2', status: 'offline', maxmem: 256 * 1024 ** 3, mem: 0 },
                  ],
                }),
            };
          }
          return { ok: true, status: 200, text: async () => '{"data":[]}' };
        },
      },
    });

    const roHandlers = createLiveRoHandlers({ clientPool: pool });
    const blastRes = await roHandlers.proxmox_evaluate_change_blast_radius!(
      {
        target_id: 'pve-r2',
        params: {
          action: 'evacuate_node',
          totalVotingNodes: 3,
        },
      },
      ctx
    );
    expect(blastRes.status).toBe('OK');
    expect((blastRes.data as { readonly remainingRamRatio: number }).remainingRamRatio).toBe(1);

    const mutHandlers = createLiveMutationHandlers({ clientPool: pool });
    await expect(
      mutHandlers.proxmox_manage_snapshot!(
        {
          target_id: 'pbs-r2',
          params: {
            node: 'pve1',
            kind: 'qemu',
            vmid: 100,
            action: 'create',
            snapname: 'pre1',
          },
        },
        ctx
      )
    ).rejects.toThrow(/requires target kind 'pve'/i);

    await expect(
      mutHandlers.proxmox_trigger_backup_or_verify!(
        { target_id: 'pve-r2', params: { mode: 'pbs_verify', datastore: 'pbs-main' } },
        ctx
      )
    ).rejects.toThrow(/requires target kind 'pbs'/i);

    await expect(
      mutHandlers.proxmox_live_migrate_workload!(
        {
          target_id: 'pdm-r2',
          params: { node: 'pve1', kind: 'qemu', vmid: 100, target_node: 'pve2' },
        },
        ctx
      )
    ).rejects.toThrow(/requires target kind 'pve'/i);

    const brokenPool = new TargetClientPool({
      env: { PVE_R2_SECRET: 'FAKE_TEST_ONLY_SECRET' },
      clientOptions: {
        fetchFn: async (url) => {
          if (url.includes('/qemu/100/config')) {
            return { ok: true, status: 200, text: async () => '{"data":{"tags":""}}' };
          }
          return { ok: false, status: 500, text: async () => 'cluster down' };
        },
      },
    });
    const brokenMut = createLiveMutationHandlers({ clientPool: brokenPool });
    await expect(
      brokenMut.proxmox_live_migrate_workload!(
        {
          target_id: 'pve-r2',
          dry_run: false,
          params: {
            node: 'pve1',
            kind: 'qemu',
            vmid: 100,
            target_node: 'pve2',
            blast_radius: {
              totalVotingNodes: 3,
              onlineVotingNodes: 3,
              nodesRemovedByAction: 0,
              clusterRamTotalGb: 256,
              clusterRamUsedGb: 64,
              targetNodeRamTotalGb: 64,
            },
          },
        },
        makeAdminCtx([pve])
      )
    ).rejects.toThrow(/unable to verify authoritative cluster blast radius/i);

    const wave3 = createWave3Handlers({
      clientPool: pool,
      planStore: new PlanStore(16),
      planSigningSecret: SIGNING_SECRET,
      semaphoreClient: new SemaphoreRestClient({
        baseUrl: 'https://sem.internal',
        apiToken: 'FAKE_TEST_ONLY_SEM',
        projectId: 1,
        allowedTemplateIds: [1],
        fetchFn: async () => ({ ok: true, status: 200, text: async () => '{"id":1}' }),
      }),
    });
    expect(() =>
      wave3.proxmox_plan_remediation!(
        {
          target_id: 'pdm-r2',
          params: { action: 'enable_datacenter_firewall', resource_id: 'cluster' },
        },
        ctx
      )
    ).toThrow(/read-only/i);

    await expect(
      wave3.proxmox_semaphore_run_template!(
        { template_id: 1, dry_run: false, target_id: 'pve-r2', params: { mode: 'check' } },
        ctx
      )
    ).rejects.toThrow(/Conflicting Semaphore flags/i);

    await pool.close();
    await brokenPool.close();
  });

  it('blocks 4x percent-encoding in externalFetch, validates pre-DNS IP+host SSRF policies, and redacts malformed URLs', async () => {
    expect(() =>
      assertAllowedProxmoxDocUrl(
        'https://pve.proxmox.com/pve-docs/%2525252e%2525252e/secret',
        'pve'
      )
    ).toThrow(/forbidden characters/i);

    const combinedPolicy = {
      allowedHosts: ['pve.internal'],
      allowedCidrs: ['10.20.0.0/16'],
    };
    expect(
      validateTargetUrlPreDns('https://10.20.1.5:8006/api2/json', combinedPolicy).hostname
    ).toBe('10.20.1.5');
    expect(() =>
      validateTargetUrlPreDns('https://192.168.1.5:8006/api2/json', combinedPolicy)
    ).toThrow(/outside configured SSRF allowlist/i);
    expect(validateTargetUrlPreDns('https://pve.internal:8006', combinedPolicy).hostname).toBe(
      'pve.internal'
    );
    expect(() => validateTargetUrlPreDns('https://evil.internal:8006', combinedPolicy)).toThrow(
      /outside configured SSRF allowlist/i
    );

    let errMsg = '';
    try {
      validateTargetUrl('not-a-url PVEAPIToken=root@pam!a=FAKE_TEST_ONLY_LEAK_1234');
    } catch (err) {
      errMsg = err instanceof Error ? err.message : String(err);
    }
    expect(errMsg).toContain('[REDACTED]');
    expect(errMsg).not.toContain('FAKE_TEST_ONLY_LEAK_1234');

    const ipTarget = makeTarget('pve', { host: 'https://10.20.1.5' });
    const restClient = new ProxmoxRestClient(ipTarget, 'FAKE_TEST_ONLY_SECRET', {
      urlPolicy: combinedPolicy,
      fetchFn: async () => ({
        ok: true,
        status: 200,
        text: async () => '{"data":{"version":"8.3"}}',
      }),
    });
    expect(await restClient.getJson('/api2/json/version')).toEqual({ data: { version: '8.3' } });
    await restClient.close();

    const semClient = new SemaphoreRestClient({
      baseUrl: 'https://10.20.1.9',
      apiToken: 'FAKE_TEST_ONLY_SEM',
      projectId: 1,
      allowedTemplateIds: [1],
      urlPolicy: combinedPolicy,
      fetchFn: async () => ({ ok: true, status: 200, text: async () => '[]' }),
    });
    expect(await semClient.listAllowlistedTemplates()).toEqual([]);
    await semClient.close();

    let jwksFetched = false;
    const jwks = new OidcJwksVerifier({
      jwksUrl: 'https://10.20.1.20/jwks.json',
      issuer: 'https://idp.internal',
      audience: 'mcp',
      urlPolicy: combinedPolicy,
      fetchFn: async () => {
        jwksFetched = true;
        return { ok: true, status: 200, text: async () => '{"keys":[]}' };
      },
      dnsLookupFn: async () => [{ address: '10.20.1.20' }],
    });
    const fakeHeader = Buffer.from(
      JSON.stringify({ alg: 'RS256', kid: 'k-r2', typ: 'JWT' })
    ).toString('base64url');
    const fakeBody = Buffer.from(JSON.stringify({ sub: 'u1' })).toString('base64url');
    expect(await jwks.verifyToken(`${fakeHeader}.${fakeBody}.c2ln`)).toBeNull();
    expect(jwksFetched).toBe(true);
  });

  it('drains auditSink on HTTP runtime close() and sanitizes PBS datastore names/paths & IPv6 leaks', async () => {
    const dir = makeTempDir('mcp-r2-http-');
    const auditFile = path.join(dir, 'audit.ndjson');
    const cfg = loadRuntimeConfigFromEnv({
      PROXMOX_HTTP_HOST: '127.0.0.1',
      PROXMOX_HTTP_PORT: '0',
      PROXMOX_HTTP_TOKEN: 'FAKE_TEST_ONLY_HTTP_TOKEN_AT_LEAST_32_CHARS_LONG',
      PROXMOX_HTTP_AUDIT_LOG_FILE: auditFile,
    });
    const runtime = await startMcpRuntime({ mode: 'http', config: cfg });
    await fetch(`http://127.0.0.1:${runtime.port}/mcp`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer wrong-token-that-produces-401-audit-record',
        'Content-Type': 'application/json',
      },
      body: '{}',
    });
    await runtime.close();
    const auditText = fs.readFileSync(auditFile, 'utf8');
    expect(auditText.trim().length).toBeGreaterThan(0);

    const rawRoot = path.join(dir, 'raw');
    const outRoot = path.join(dir, 'out');
    fs.mkdirSync(path.join(rawRoot, 'pbs'), { recursive: true });
    fs.writeFileSync(
      path.join(rawRoot, 'pbs', 'api2__json__admin__datastore.json'),
      JSON.stringify({
        path: '/api2/json/admin/datastore',
        status: 200,
        body: {
          data: [
            { name: 'corp-prod-vault', path: '/mnt/corp-zfs/corp-prod-vault', comment: 'prod' },
          ],
        },
      })
    );
    execFileSync(process.execPath, ['scripts/sanear-capturas.mjs', rawRoot, outRoot], {
      stdio: 'pipe',
    });
    const sanitized = fs.readFileSync(
      path.join(outRoot, 'pbs', 'api2__json__admin__datastore.json'),
      'utf8'
    );
    expect(sanitized).not.toContain('corp-prod-vault');
    expect(sanitized).toContain('/mnt/datastore/pbs-main');

    const leakCheck = spawnSync(
      process.execPath,
      [
        '--input-type=module',
        '-e',
        `import { assertNoSensitiveLeaks } from './scripts/sanear-capturas.mjs';
         assertNoSensitiveLeaks('{"ip":"fd00:db8::1","mac":"aa:bb:cc:dd:ee:ff"}', 'ok');
         assertNoSensitiveLeaks('{"ip":"2001:db8:cafe::1"}', 'bad');`,
      ],
      { encoding: 'utf8' }
    );
    expect(leakCheck.status).not.toBe(0);
    expect(leakCheck.stderr).toMatch(/non-synthetic IPv6/i);
  });
});
