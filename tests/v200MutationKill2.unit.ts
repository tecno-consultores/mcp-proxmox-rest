// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { describe, expect, it } from 'vitest';
import type { FleetTarget } from '../src/config/inventory.js';
import { createLiveMutationHandlers } from '../src/mcp/liveMutationHandlers.js';
import { createLiveRoHandlers } from '../src/mcp/liveRoHandlers.js';
import { createWave3Handlers } from '../src/mcp/wave3Handlers.js';
import { TargetClientPool } from '../src/proxmox/liveCollector.js';
import { PlanStore } from '../src/proxmox/planStore.js';
import { assertReadonlyApiQuery } from '../src/proxmox/readonlyGuard.js';
import { EXIT_GUARDRAIL, ProxmoxSecurityError } from '../src/security/errors.js';
import type { ScopedPrincipal } from '../src/security/rbac.js';
import { SemaphoreRestClient } from '../src/semaphore/client.js';
import type { ProxmoxServerContext } from '../src/server.js';

const SECRET_32 = 'super-strong-signing-secret-0123456789abcdef';

function makeTarget(overrides: Partial<FleetTarget> = {}): FleetTarget {
  return {
    id: 'pve-mk2',
    name: 'PVE MK2',
    kind: 'pve',
    host: 'https://pve-mk2.internal',
    port: 8006,
    tokenId: 'auditor@pve!ro',
    tokenSecretEnv: 'PVE_MK2_SECRET',
    allowWrites: true,
    tags: ['lab'],
    ...overrides,
  };
}

function makeAdminPrincipal(): ScopedPrincipal {
  return {
    principalId: 'mk2-admin',
    role: 'admin',
    scopes: new Set(['proxmox:read', 'proxmox:audit', 'proxmox:mutate', 'proxmox:semaphore']),
    toolsetProfile: 'full',
    authMethod: 'scoped_token_env',
  };
}

describe('v2.0.0 Mutation Kill Pass 2 — Fast In-Memory Core (RO, Mutations, Wave3, Semaphore, ReadonlyGuard)', () => {
  it('kills liveRoHandlers docs filter/local-node/query/HA-boundary mutants', async () => {
    const localSchema =
      'const apiSchema = [{"path":"/cluster/status","info":{"GET":{"name":"clusterStatus","description":"Get cluster status"}}},{"path":"/local-only","info":{"POST":{"name":"localPost","description":"Local node schema endpoint","parameters":{"type":"object"}}}}];';
    const pool = new TargetClientPool({
      env: { PVE_MK2_SECRET: 'secret-mk2', PBS_MK2_SECRET: 'pbs-mk2' },
      clientOptions: {
        dnsLookupFn: async () => [{ address: '10.0.0.10', family: 4 }],
        fetchFn: async (url) => {
          if (url.includes('/pve-docs/api-viewer/apidoc.js')) {
            return { ok: true, status: 200, text: async () => localSchema };
          }
          return {
            ok: true,
            status: 200,
            text: async () => JSON.stringify({ data: { ok: true } }),
          };
        },
      },
    });
    const pveTarget = makeTarget();
    const pbsTarget = makeTarget({
      id: 'pbs-mk2',
      kind: 'pbs',
      port: 8007,
      tokenSecretEnv: 'PBS_MK2_SECRET',
    });
    const ctx: ProxmoxServerContext = {
      inventory: { targets: [pbsTarget, pveTarget] },
      toolsetProfile: 'full',
      allowWrites: false,
      principal: makeAdminPrincipal(),
    };

    const offlineHandlers = createLiveRoHandlers({ clientPool: pool, docsOffline: true });

    // Strict assertions on product, kind, method & max_results filters
    const pveOnly = await offlineHandlers.proxmox_search_docs!(
      { params: { query: 'cluster', product: 'pve', kind: 'api', max_results: 1 } },
      ctx
    );
    const pveMatches = pveOnly.data.results as Array<{ product: string; kind: string }>;
    expect(pveMatches).toHaveLength(1);
    expect(pveMatches.every((m) => m.product === 'pve' && m.kind === 'api')).toBe(true);

    const pbsOnly = await offlineHandlers.proxmox_search_docs!(
      { params: { query: 'datastore', product: 'pbs', kind: 'api', max_results: 2 } },
      ctx
    );
    const pbsMatches = pbsOnly.data.results as Array<{ product: string; kind: string }>;
    expect(pbsMatches.length).toBeGreaterThan(0);
    expect(pbsMatches.every((m) => m.product === 'pbs' && m.kind === 'api')).toBe(true);

    const guideOnly = await offlineHandlers.proxmox_search_docs!(
      { params: { query: 'firewall', product: 'all', kind: 'guide', max_results: 2 } },
      ctx
    );
    const guideMatches = guideOnly.data.results as Array<{ kind: string }>;
    expect(guideMatches.length).toBeGreaterThan(0);
    expect(guideMatches.every((m) => m.kind === 'guide')).toBe(true);

    const postOnly = await offlineHandlers.proxmox_search_docs!(
      {
        target_id: 'pve-mk2',
        params: { query: 'local-only', product: 'pve', kind: 'api', method: 'POST' },
      },
      ctx
    );
    expect(postOnly.data.source).toBe('local_node');
    expect((postOnly.data.results as Array<{ path: string }>)[0]?.path).toBe('/local-only');

    // Non-PVE explicit target_id must NOT use local PVE docs loader
    const pbsTargetDocs = await offlineHandlers.proxmox_search_docs!(
      { target_id: 'pbs-mk2', params: { query: 'local-only', product: 'pve', kind: 'api' } },
      ctx
    );
    expect(pbsTargetDocs.data.source).toBe('offline_fallback');

    // Online mode (docsOffline: false) without explicit target_id does not hijack to local PVE
    const onlineHandlers = createLiveRoHandlers({
      clientPool: pool,
      docsOffline: false,
      docsFetchFn: async () => new Response('not found', { status: 404 }),
      docsDnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
    });
    const onlineFallback = await onlineHandlers.proxmox_search_docs!(
      { params: { query: 'cluster', product: 'pve' } },
      ctx
    );
    expect(onlineFallback.data.source).toBe('offline_fallback');

    // Topic with product='pbs' and max_characters clamp
    const pbsTopic = await offlineHandlers.proxmox_get_doc_topic!(
      { params: { doc_path_or_url: '/admin/datastore', product: 'pbs', max_characters: 300 } },
      ctx
    );
    expect(pbsTopic.data.product).toBe('pbs');

    const htmlHandlers = createLiveRoHandlers({
      clientPool: pool,
      docsOffline: false,
      docsFetchFn: async () =>
        new Response(`<html><body><p>${'proxmox '.repeat(200)}</p></body></html>`, {
          status: 200,
          headers: { 'content-type': 'text/html' },
        }),
      docsDnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
    });
    const htmlTopic = await htmlHandlers.proxmox_get_doc_topic!(
      {
        params: {
          doc_path_or_url: 'https://pve.proxmox.com/pve-docs/chapter-pve-firewall.html',
          product: 'pve',
          max_characters: 260,
        },
      },
      ctx
    );
    expect(String(htmlTopic.data.content).length).toBeLessThanOrEqual(260);

    // query_readonly ignores non-object/null query values
    for (const rawQuery of [undefined, null, 'bad-string']) {
      const qr = await offlineHandlers.proxmox_query_readonly!(
        { target_id: 'pve-mk2', params: { path: '/api2/json/version', query: rawQuery } },
        ctx
      );
      expect((qr.data.plan as { apiPath: string }).apiPath).toBe('/api2/json/version');
    }

    // HA N+1 boundary: 2 online nodes where total - maxNode < used => false!
    const haNotSafe = await offlineHandlers.proxmox_inspect_ha_and_replication!(
      {
        params: {
          snapshot: {
            quorate: true,
            nodes: [
              {
                node: 'pve1',
                online: true,
                cpuRatio: 0.2,
                memRatio: 0.5,
                ramTotalGb: 64,
                ramUsedGb: 35,
                certNotAfterEpochMs: Date.now() + 9e9,
              },
              {
                node: 'pve2',
                online: true,
                cpuRatio: 0.2,
                memRatio: 0.5,
                ramTotalGb: 64,
                ramUsedGb: 30,
                certNotAfterEpochMs: Date.now() + 9e9,
              },
            ],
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
      ctx
    );
    expect(haNotSafe.data.n_plus_one_failover_safe).toBe(false);
    expect(haNotSafe.data.online_nodes).toBe(2);
    expect(haNotSafe.data.total_nodes).toBe(2);
  });

  it('kills liveMutationHandlers pbs_verify, null-UPID, LXC migrate, lock & override_destructive mutants', async () => {
    const calls: Array<{ method: string; url: string; body?: string }> = [];
    let cfgPayload: Record<string, unknown> = { tags: 'dev', lock: '' };
    let returnNullUpid = false;
    const pool = new TargetClientPool({
      env: { PVE_MK2_SECRET: 'secret-mk2' },
      clientOptions: {
        dnsLookupFn: async () => [{ address: '10.0.0.10', family: 4 }],
        fetchFn: async (url, init) => {
          calls.push({ method: init.method, url, ...(init.body ? { body: init.body } : {}) });
          if (url.endsWith('/config')) {
            return {
              ok: true,
              status: 200,
              text: async () => JSON.stringify({ data: cfgPayload }),
            };
          }
          if (url.includes('/tasks/') && url.endsWith('/status')) {
            return {
              ok: true,
              status: 200,
              text: async () => JSON.stringify({ data: { status: 'stopped', exitstatus: 'OK' } }),
            };
          }
          if (url.includes('/tasks/') && url.endsWith('/log')) {
            return { ok: true, status: 200, text: async () => JSON.stringify({ data: [] }) };
          }
          return {
            ok: true,
            status: 200,
            text: async () =>
              JSON.stringify({
                data: returnNullUpid ? null : 'UPID:pve1:001:002:003:mig::root@pam:',
              }),
          };
        },
      },
    });
    const ctx: ProxmoxServerContext = {
      inventory: { targets: [makeTarget()] },
      toolsetProfile: 'full',
      allowWrites: true,
      principal: makeAdminPrincipal(),
    };
    const handlers = createLiveMutationHandlers({
      clientPool: pool,
      pollOptions: { sleepFn: async () => {} },
    });

    // Missing required parameter message assertion
    await expect(
      handlers.proxmox_manage_snapshot!(
        { params: { vmid: 101, action: 'create', snapname: 's1' } },
        ctx
      )
    ).rejects.toThrow(/Missing required parameter 'node'/);
    await expect(
      handlers.proxmox_trigger_backup_or_verify!({ params: { mode: 'pbs_verify' } }, ctx)
    ).rejects.toThrow(/Missing required parameter 'datastore'/);

    // Dry-run snapshot exact shape & warnings
    const snapDry = await handlers.proxmox_manage_snapshot!(
      { params: { node: 'pve1', vmid: 101, action: 'create', snapname: 's1' } },
      ctx
    );
    expect(snapDry.warnings).toEqual([]);
    expect(snapDry.data).toMatchObject({
      dry_run: true,
      target_id: 'pve-mk2',
      action: 'create',
      snapname: 's1',
    });

    // Null UPID on snapshot & pbs_verify
    returnNullUpid = true;
    const snapNull = await handlers.proxmox_manage_snapshot!(
      { dry_run: false, params: { node: 'pve1', vmid: 101, action: 'create', snapname: 's1' } },
      ctx
    );
    expect(snapNull.data).toMatchObject({ executed: true, upid: null });

    const pbsTarget: FleetTarget = { ...makeTarget(), id: 'pbs-mk2', kind: 'pbs', port: 8007 };
    const pbsCtx: ProxmoxServerContext = {
      ...ctx,
      inventory: { targets: [makeTarget(), pbsTarget] },
    };
    const pbsVerify = await handlers.proxmox_trigger_backup_or_verify!(
      {
        target_id: 'pbs-mk2',
        dry_run: false,
        params: { mode: 'pbs_verify', datastore: 'store-a' },
      },
      pbsCtx
    );
    expect(pbsVerify.data).toEqual({
      executed: true,
      endpoint: '/api2/json/admin/datastore/store-a/verify',
      upid: null,
    });

    // Live LXC migrate with override_destructive=true & locked guest block
    returnNullUpid = false;
    cfgPayload = { tags: 'dev', ceph_degraded: true };
    const overrideRes = await handlers.proxmox_live_migrate_workload!(
      {
        dry_run: false,
        params: {
          node: 'pve1',
          kind: 'lxc',
          vmid: 105,
          target_node: 'pve2',
          override_destructive: true,
        },
      },
      ctx
    );
    expect(overrideRes.data.executed).toBe(true);
    expect(overrideRes.data.blast).toMatchObject({ riskLevel: 'DESTRUCTIVE' });
    expect(
      calls.some(
        (c) =>
          c.url.endsWith('/lxc/105/migrate') &&
          c.body !== undefined &&
          JSON.parse(c.body).target === 'pve2' &&
          JSON.parse(c.body).restart === 1
      )
    ).toBe(true);

    cfgPayload = { tags: 'dev', lock: 'backup' };
    await expect(
      handlers.proxmox_live_migrate_workload!(
        { dry_run: false, params: { node: 'pve1', vmid: 105, target_node: 'pve2' } },
        ctx
      )
    ).rejects.toMatchObject({ code: 'PERMISSION_DENIED' });
  });

  it('kills wave3Handlers plan fields, TTL, apply outcomes & Semaphore client error/replay mutants', async () => {
    const store = new PlanStore();
    let capturedCode = '';
    const nowMs = 100_000;
    const capturedBodies: string[] = [];
    let semMode: 'ok' | 'nonjson' | 'neterr' | 'huge' | 'badlist' | 'badtask' = 'ok';
    let semTaskOverride: Record<string, unknown> = {
      id: 77,
      template_id: 10,
      status: 'success',
      dry_run: true,
      end: new Date(nowMs - 60_000).toISOString(),
    };
    let semNow = nowMs;

    const sem = new SemaphoreRestClient({
      baseUrl: 'https://sem.internal',
      apiToken: 'FAKE_TEST_ONLY_SEM_SECRET_VALUE',
      projectId: 1,
      allowedTemplateIds: [10],
      nowMs: () => semNow,
      fetchFn: async (url, init) => {
        if (init.body) {
          capturedBodies.push(init.body);
        }
        if (semMode === 'neterr') {
          throw new Error('dial tcp failed with FAKE_TEST_ONLY_SEM_SECRET_VALUE');
        }
        if (semMode === 'nonjson') {
          return {
            ok: true,
            status: 200,
            text: async () => '<html>Bad Gateway Bearer FAKE_TEST_ONLY_SEM_SECRET_VALUE</html>',
          };
        }
        if (semMode === 'huge') {
          return { ok: true, status: 200, text: async () => 'a'.repeat(4 * 1024 * 1024 + 5) };
        }
        if (semMode === 'badlist') {
          return { ok: true, status: 200, text: async () => JSON.stringify({ not: 'an-array' }) };
        }
        if (init.method === 'GET' && url.includes('/tasks/')) {
          return { ok: true, status: 200, text: async () => JSON.stringify(semTaskOverride) };
        }
        return {
          ok: true,
          status: 201,
          text: async () => JSON.stringify({ id: 78, template_id: 10, status: 'waiting' }),
        };
      },
    });

    const ctx: ProxmoxServerContext = {
      inventory: { targets: [makeTarget()] },
      toolsetProfile: 'full',
      allowWrites: true,
      principal: makeAdminPrincipal(),
    };

    const w3 = createWave3Handlers({
      planSigningSecret: SECRET_32,
      approvalMode: 'code-only',
      planStore: store,
      nowMs: () => nowMs,
      approvalCodeNotifier: (info) => {
        capturedCode = info.approvalCode;
      },
      safeModeCallbacks: {
        takePreSnapshot: async () => 'snap-1',
        applyMutation: async () => ({ changed: true }),
        verifyPostFix: async () => false,
        rollback: async () => true,
      },
      semaphoreClient: sem,
    });

    // Plan with explicit target_id, resource_id fallback, method POST, ttlSeconds 30, body null ignored
    const planned = await w3.proxmox_plan_remediation!(
      {
        target_id: 'pve-mk2',
        params: {
          action: 'enable_datacenter_firewall',
          method: 'POST',
          endpoint: '/api2/json/cluster/firewall/options',
          body: null,
          ttlSeconds: 30,
          findingIds: ['PVE-SEC-04'],
        },
      },
      ctx
    );
    expect(planned.data.target_id).toBe('pve-mk2');
    expect(planned.data.resource_id).toBe('cluster');
    expect(planned.data.finding_ids).toEqual(['PVE-SEC-04']);
    const peeked = store.peek(String(planned.data.plan_id), nowMs, {
      domain: 'remediation',
      principalId: ctx.principal!.principalId,
    });
    expect(peeked?.method).toBe('POST');
    expect(peeked?.expiresAtMs).toBe(nowMs + 30_000);

    // Apply against empty inventory exercises findTarget undefined branch fail-closed (without consuming plan)
    const missingTarget = await w3.proxmox_apply_planned_change!(
      { params: { plan_id: planned.data.plan_id, approval_code: capturedCode } },
      { ...ctx, inventory: { targets: [] } }
    );
    expect(missingTarget.ok).toBe(false);
    expect(missingTarget.status).toBe('ERROR');
    expect(missingTarget.summary).toContain("Unknown target 'pve-mk2'");

    // Apply with valid approval_code triggers rollback (applied=false -> rolledBack=true)
    const applied = await w3.proxmox_apply_planned_change!(
      { params: { plan_id: planned.data.plan_id, approval_code: capturedCode } },
      ctx
    );
    expect(applied.data.applied).toBe(false);
    expect(applied.data.rolledBack).toBe(true);
    expect(applied.summary).toContain('Rolled back plan');

    // Semaphore default mode = 'check', message forwarded, invalid template_id rejected
    await expect(
      w3.proxmox_semaphore_run_template!({ params: { template_id: 'not-a-num' } }, ctx)
    ).rejects.toMatchObject({ code: 'PERMISSION_DENIED' });

    const checkRun = await w3.proxmox_semaphore_run_template!(
      { params: { template_id: 10, message: 'msg-check' } },
      ctx
    );
    expect(checkRun.ok).toBe(true);
    expect(
      capturedBodies.some(
        (b) => b.includes('"message":"msg-check"') && b.includes('"dry_run":true')
      )
    ).toBe(true);

    // Semaphore client error redaction, huge cap, badlist, invalid dry-run checks & replay
    semMode = 'badlist';
    expect(await sem.listAllowlistedTemplates()).toEqual([]);

    semMode = 'nonjson';
    await expect(sem.listAllowlistedTemplates()).rejects.toThrow(/non-JSON body \(HTTP 200\)/);
    try {
      await sem.listAllowlistedTemplates();
    } catch (err) {
      expect((err as Error).message).not.toContain('FAKE_TEST_ONLY_SEM_SECRET_VALUE');
    }

    semMode = 'neterr';
    await expect(sem.listAllowlistedTemplates()).rejects.toThrow(/Semaphore error:/);

    semMode = 'huge';
    await expect(sem.listAllowlistedTemplates()).rejects.toMatchObject({
      code: 'RESPONSE_TOO_LARGE',
    });

    semMode = 'ok';
    // Wrong template_id in dry-run receipt
    semTaskOverride = { id: 77, template_id: 99, status: 'success', dry_run: true };
    await expect(
      sem.dispatchTemplate({ templateId: 10, mode: 'apply', dryRunTaskId: 77 })
    ).rejects.toMatchObject({
      code: 'PERMISSION_DENIED',
    });
    // Non-success dry-run
    semTaskOverride = { id: 77, template_id: 10, status: 'error', dry_run: true };
    await expect(
      sem.dispatchTemplate({ templateId: 10, mode: 'apply', dryRunTaskId: 77 })
    ).rejects.toMatchObject({
      code: 'PERMISSION_DENIED',
    });
    // Not dry_run
    semTaskOverride = { id: 77, template_id: 10, status: 'success', dry_run: false };
    await expect(
      sem.dispatchTemplate({ templateId: 10, mode: 'apply', dryRunTaskId: 77 })
    ).rejects.toMatchObject({
      code: 'PERMISSION_DENIED',
    });
    // Expired (> 15m old) dry-run
    semTaskOverride = {
      id: 77,
      template_id: 10,
      status: 'success',
      dry_run: true,
      end: new Date(nowMs - 20 * 60_000).toISOString(),
    };
    await expect(
      sem.dispatchTemplate({ templateId: 10, mode: 'apply', dryRunTaskId: 77 })
    ).rejects.toMatchObject({
      code: 'PERMISSION_DENIED',
    });
    // Blank end/created timestamp fails closed (REQ-103)
    semTaskOverride = { id: 77, template_id: 10, status: 'success', dry_run: true, end: '' };
    await expect(
      sem.dispatchTemplate({ templateId: 10, mode: 'apply', dryRunTaskId: 77 })
    ).rejects.toMatchObject({
      code: 'PERMISSION_DENIED',
    });
    // Valid fresh dry-run (created fallback when end is blank) succeeds once, then replay blocked, then pruned after 15m
    semTaskOverride = {
      id: 77,
      template_id: 10,
      status: 'success',
      dry_run: true,
      end: '',
      created: new Date(nowMs - 1_000).toISOString(),
    };
    const receipt = await sem.dispatchTemplate({ templateId: 10, mode: 'apply', dryRunTaskId: 77 });
    expect(receipt.taskId).toBe(78);
    await expect(
      sem.dispatchTemplate({ templateId: 10, mode: 'apply', dryRunTaskId: 77 })
    ).rejects.toMatchObject({
      code: 'PERMISSION_DENIED',
    });
    semNow = nowMs + 16 * 60_000;
    semTaskOverride = {
      id: 77,
      template_id: 10,
      status: 'success',
      dry_run: true,
      end: new Date(semNow - 1_000).toISOString(),
    };
    const receiptAfterPrune = await sem.dispatchTemplate({
      templateId: 10,
      mode: 'apply',
      dryRunTaskId: 77,
    });
    expect(receiptAfterPrune.taskId).toBe(78);
  });

  it('kills all readonlyGuard error codes, trim & barrier messages', () => {
    expect(assertReadonlyApiQuery('  get  ', '  /api2/json/version  ').method).toBe('GET');

    const expectGuard = (method: string, apiPath: string, pattern: RegExp): void => {
      try {
        assertReadonlyApiQuery(method, apiPath);
        expect.fail(`Expected block for ${method} ${apiPath}`);
      } catch (err) {
        const sec = err as ProxmoxSecurityError;
        expect(sec.code).toBe('PERMISSION_DENIED');
        expect(sec.exitCode).toBe(EXIT_GUARDRAIL);
        expect(sec.message).toMatch(pattern);
      }
    };

    expectGuard('POST', '/api2/json/version', /permits strictly GET; received 'POST'/);
    expectGuard('GET', '/api2/json/nodes\nfoo', /forbidden control characters/);
    expectGuard('GET', '/api2/json/nodes/%252e%252e/access', /forbidden traversal or delimiter/);
    expectGuard('GET', '/api2/json/nodes?x=1', /forbidden traversal or delimiter/);
    expectGuard('GET', '/etc/passwd', /must start with '\/api2\/json\/'; received '\/etc\/passwd'/);
    expectGuard('GET', '/api2/json/access/ticket', /denylist|blocked|forbidden/i);
  });
});
