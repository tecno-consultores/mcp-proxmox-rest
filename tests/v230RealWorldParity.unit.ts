// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { describe, expect, it } from 'vitest';
import type { FleetTarget } from '../src/config/inventory.js';
import { createLiveRoHandlers } from '../src/mcp/liveRoHandlers.js';
import { createProvisionGuestHandler } from '../src/mcp/provisionHandler.js';
import { getToolInputSchema } from '../src/mcp/toolCatalog.js';
import { createWave3Handlers } from '../src/mcp/wave3Handlers.js';
import {
  executeGuestProvision,
  hasLxcDockerFeatures,
  needsManualDockerHandoff,
  runProvisionPreflight,
} from '../src/proxmox/guestProvisioner.js';
import { collectLiveFleetSnapshot, TargetClientPool } from '../src/proxmox/liveCollector.js';
import { createLiveSafeModeCallbacks } from '../src/proxmox/liveSafeMode.js';
import { PlanStore } from '../src/proxmox/planStore.js';
import {
  buildLxcCloneConfigPayload,
  buildLxcClonePayload,
  buildLxcCreatePayload,
  buildProvisionPlanBody,
  buildQemuCloudInitConfigPayload,
  validateProvisionSpec,
} from '../src/proxmox/provisionValidator.js';
import { ProxmoxRestClient, type RestFetchFn } from '../src/proxmox/restClient.js';
import {
  createSignedRemediationPlan,
  executeSafeModePlan,
  type SafeModeCallbacks,
} from '../src/proxmox/safeMode.js';
import { ProxmoxSecurityError } from '../src/security/errors.js';
import { ROLE_DEFAULT_SCOPES, type ScopedPrincipal } from '../src/security/rbac.js';
import type { ProxmoxServerContext } from '../src/server.js';
import {
  analyzeClusterHealth,
  analyzeNetworkAndFirewall,
  analyzeStorageAndCeph,
  run360Diagnostics,
} from '../src/services/diagnostics.js';

const PLAN_SECRET = 'dummy-v230-signing-secret-at-least-32-chars!!';
const VALID_ED25519 =
  'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockTestPublicKeyBlob0123456789ABCDEF ops@v230';

const PVE_TARGET: FleetTarget = {
  id: 'pve-prod-01',
  name: 'PVE Prod 01',
  kind: 'pve',
  host: 'https://10.250.3.2:8006',
  port: 8006,
  tokenId: 'mcp-ops@pve!full-ops',
  tokenSecretEnv: 'PVE_PROD_TOKEN',
  allowWrites: true,
  tags: ['prod'],
};

const ADMIN_PRINCIPAL: ScopedPrincipal = {
  principalId: 'operator-v230',
  authMethod: 'jwt_pem',
  role: 'admin',
  scopes: new Set(ROLE_DEFAULT_SCOPES.admin),
  toolsetProfile: 'full',
};

function makeCtx(allowWrites = true): ProxmoxServerContext {
  return {
    inventory: { targets: [PVE_TARGET] },
    allowWrites,
    toolsetProfile: 'full',
    principal: ADMIN_PRINCIPAL,
  };
}

function okJson(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function baseLxcCloneParams(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    kind: 'lxc',
    node: 'hv',
    hostname: 'postiz-01',
    cores: 2,
    memory_mb: 4096,
    storage: 'local',
    network: { bridge: 'vmbr0', ip: '10.250.3.105/24', gw: '10.250.3.1' },
    template_vmid: 100,
    ...overrides,
  };
}

function baseLxcOstemplateParams(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    kind: 'lxc',
    node: 'hv',
    hostname: 'app-01',
    cores: 2,
    memory_mb: 2048,
    disk_gb: 20,
    storage: 'local',
    network: { bridge: 'vmbr0', ip: 'dhcp' },
    ssh_public_keys: [VALID_ED25519],
    ostemplate: 'local:vztmpl/ubuntu-26.04-standard_26.04-1_amd64.tar.zst',
    ...overrides,
  };
}

function baseQemuParams(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    kind: 'qemu',
    node: 'hv',
    hostname: 'vm-01',
    cores: 2,
    memory_mb: 2048,
    disk_gb: 30,
    storage: 'local',
    network: { bridge: 'vmbr0', ip: 'dhcp' },
    ssh_public_keys: [VALID_ED25519],
    template_vmid: 9000,
    ...overrides,
  };
}

function createRouteFetch(
  routes: Record<
    string,
    (method: string, path: string, body: Record<string, unknown> | undefined) => Response
  >
): {
  readonly fetchFn: RestFetchFn;
  readonly calls: Array<{ method: string; path: string; body?: Record<string, unknown> }>;
} {
  const calls: Array<{ method: string; path: string; body?: Record<string, unknown> }> = [];
  const fetchFn: RestFetchFn = async (url, init) => {
    const method = (init?.method ?? 'GET').toUpperCase();
    const u = new URL(url);
    const fullPath = `${u.pathname}${u.search}`;
    const body =
      typeof init?.body === 'string' && init.body.length > 0
        ? (JSON.parse(init.body) as Record<string, unknown>)
        : undefined;
    calls.push({ method, path: fullPath, ...(body ? { body } : {}) });
    const handler = routes[`${method} ${fullPath}`] ?? routes[`${method} ${u.pathname}`];
    if (handler !== undefined) {
      return handler(method, fullPath, body);
    }
    return okJson({ data: [] });
  };
  return { fetchFn, calls };
}

describe('REQ-089 (BUG-01): Node RAM headroom uses memory.available -> total-used -> free precedence', () => {
  const gib = 1024 ** 3;

  function makePreflightClient(memory: Record<string, unknown>): ProxmoxRestClient {
    const { fetchFn } = createRouteFetch({
      'GET /api2/json/nodes/hv/status': () => okJson({ data: { memory, cpuinfo: { cpus: 8 } } }),
      'GET /api2/json/nodes/hv/storage': () =>
        okJson({ data: [{ storage: 'local', active: 1, enabled: 1, avail: 100 * gib }] }),
      'GET /api2/json/nodes/hv/network': () =>
        okJson({ data: [{ iface: 'vmbr0', type: 'bridge', active: 1 }] }),
      'GET /api2/json/cluster/nextid': () => okJson({ data: '105' }),
      'GET /api2/json/nodes/hv/storage/local/content': () =>
        okJson({
          data: [{ volid: 'local:vztmpl/ubuntu-26.04-standard_26.04-1_amd64.tar.zst' }],
        }),
    });
    return new ProxmoxRestClient(PVE_TARGET, 'dummy-token-secret', { fetchFn });
  }

  it('passes preflight when memory.available (10.2 GiB) satisfies 4096 MB despite small MemFree (2.8 GiB)', async () => {
    const client = makePreflightClient({
      total: 16_537_399_296,
      used: 5_592_145_920,
      free: 2_973_966_336,
      available: 10_945_253_376,
    });
    const res = await runProvisionPreflight(
      client,
      validateProvisionSpec(baseLxcOstemplateParams({ memory_mb: 4096 }))
    );
    expect(res.nodeRamFreeMb).toBe(Math.floor(10_945_253_376 / (1024 * 1024)));
    expect(res.nodeRamFreeMb).toBeGreaterThan(10_000);
  });

  it('falls back to total - used when memory.available is missing or negative, and to free when used is missing', async () => {
    const fallbackUsedClient = makePreflightClient({
      total: 16 * gib,
      used: 6 * gib,
      free: 2 * gib,
      available: -1,
    });
    const resUsed = await runProvisionPreflight(
      fallbackUsedClient,
      validateProvisionSpec(baseLxcOstemplateParams({ memory_mb: 4096 }))
    );
    expect(resUsed.nodeRamFreeMb).toBe(10 * 1024);

    const fallbackFreeClient = makePreflightClient({
      total: 16 * gib,
      free: 1 * gib,
    });
    await expect(
      runProvisionPreflight(
        fallbackFreeClient,
        validateProvisionSpec(baseLxcOstemplateParams({ memory_mb: 4096 }))
      )
    ).rejects.toThrow(/lacks RAM headroom/i);

    const lowAvailClient = makePreflightClient({
      total: 16 * gib,
      used: 2 * gib,
      free: 10 * gib,
      available: 2 * gib,
    });
    await expect(
      runProvisionPreflight(
        lowAvailClient,
        validateProvisionSpec(baseLxcOstemplateParams({ memory_mb: 4096 }))
      )
    ).rejects.toThrow(/lacks RAM headroom: 2048 MB free < 4096 MB/i);
  });
});

describe('REQ-090 (BUG-02): Safe Mode v2 reactive config-only fallback & mutated-key rollback on dir/raw storage', () => {
  const nowMs = 1_766_700_000_000;
  const pollOptions = { maxPolls: 2, pollIntervalMs: 0, sleepFn: async () => undefined };

  it('degrades to cfg_* on PUT .../config when snapshot UPID fails with snapshot feature is not available and emits warning', async () => {
    let configState: Record<string, unknown> = {
      arch: 'amd64',
      cores: 2,
      features: 'keyctl=1,nesting=1',
      unprivileged: 1,
      rootfs: 'local:105/vm-105-disk-0.raw,size=20G',
      memory: 2048,
      swap: 512,
      tags: 'app',
    };
    const { fetchFn, calls } = createRouteFetch({
      'GET /api2/json/nodes/hv/lxc/105/config': () => okJson({ data: configState }),
      'POST /api2/json/nodes/hv/lxc/105/snapshot': () =>
        okJson({ data: 'UPID:hv:003476F8:0A84BDCE:6B2EEB03:vzsnapshot:105:mcp-ops@pve!full-ops:' }),
      'GET /api2/json/nodes/hv/tasks/UPID%3Ahv%3A003476F8%3A0A84BDCE%3A6B2EEB03%3Avzsnapshot%3A105%3Amcp-ops%40pve!full-ops%3A/status':
        () =>
          okJson({ data: { status: 'stopped', exitstatus: 'snapshot feature is not available' } }),
      'PUT /api2/json/nodes/hv/lxc/105/config': (_m, _p, body) => {
        configState = { ...configState, ...body };
        return okJson({ data: null });
      },
    });
    const pool = new TargetClientPool({
      env: { PVE_PROD_TOKEN: 'dummy-pve-token' },
      clientOptions: { fetchFn },
    });
    const plannedBody = { memory: 4096, swap: 2048, onboot: 1, nameserver: '10.250.3.1' };
    const plan = createSignedRemediationPlan(
      {
        targetId: PVE_TARGET.id,
        action: 'tune-postiz-lxc-resources',
        resourceId: 'hv/lxc/105',
        findingIds: [],
        tags: [],
        guest: { node: 'hv', kind: 'lxc', vmid: 105 },
        method: 'PUT',
        endpoint: '/api2/json/nodes/hv/lxc/105/config',
        body: plannedBody,
      },
      PLAN_SECRET,
      nowMs
    );
    const callbacks = createLiveSafeModeCallbacks({
      target: PVE_TARGET,
      clientPool: pool,
      plan,
      params: { verify_field: 'memory', verify_expected: 4096 },
      plannedBody,
      pollOptions,
    });
    const receipt = await executeSafeModePlan(
      plan,
      PLAN_SECRET,
      { approvalMode: 'auto', nowMs },
      callbacks
    );
    expect(receipt.applied).toBe(true);
    expect(receipt.snapshotId).toMatch(/^cfg_pre_/);
    expect(receipt.warnings).toContain('snapshot_fallback: "config_only_storage_unsupported"');
    expect(calls.some((c) => c.method === 'PUT' && c.path.endsWith('/lxc/105/config'))).toBe(true);
  });

  it('rolls back cfg_* snapshot via executeConfigRollback restoring ONLY mutated keys + delete without resending features/unprivileged', async () => {
    const configState: Record<string, unknown> = {
      arch: 'amd64',
      features: 'keyctl=1,nesting=1',
      unprivileged: 1,
      rootfs: 'local:105/vm-105-disk-0.raw,size=20G',
      memory: 2048,
      swap: 512,
    };
    const putBodies: Array<Record<string, unknown>> = [];
    const { fetchFn, calls } = createRouteFetch({
      'GET /api2/json/nodes/hv/lxc/105/config': () => okJson({ data: configState }),
      'POST /api2/json/nodes/hv/lxc/105/snapshot': () =>
        okJson({ data: 'UPID:hv:1:2:3:vzsnapshot:105:tok:' }),
      'GET /api2/json/nodes/hv/tasks/UPID%3Ahv%3A1%3A2%3A3%3Avzsnapshot%3A105%3Atok%3A/status':
        () =>
          okJson({ data: { status: 'stopped', exitstatus: 'storage does not support snapshots' } }),
      'PUT /api2/json/nodes/hv/lxc/105/config': (_m, _p, body) => {
        if (body !== undefined) {
          putBodies.push(body);
          if (typeof body.delete === 'string') {
            for (const key of body.delete.split(',')) {
              delete configState[key];
            }
          }
          for (const [k, v] of Object.entries(body)) {
            if (k !== 'delete') {
              configState[k] = v;
            }
          }
        }
        return okJson({ data: null });
      },
    });
    const pool = new TargetClientPool({
      env: { PVE_PROD_TOKEN: 'dummy-pve-token' },
      clientOptions: { fetchFn },
    });
    const plannedBody = { memory: 4096, onboot: 1 };
    const plan = createSignedRemediationPlan(
      {
        targetId: PVE_TARGET.id,
        action: 'tune-lxc',
        resourceId: 'hv/lxc/105',
        findingIds: [],
        tags: [],
        guest: { node: 'hv', kind: 'lxc', vmid: 105 },
        method: 'PUT',
        endpoint: '/api2/json/nodes/hv/lxc/105/config',
        body: plannedBody,
      },
      PLAN_SECRET,
      nowMs
    );
    const callbacks = createLiveSafeModeCallbacks({
      target: PVE_TARGET,
      clientPool: pool,
      plan,
      // Deliberately mismatch expected value so post-fix verify fails and triggers rollback
      params: { verify_field: 'memory', verify_expected: 8192 },
      plannedBody,
      pollOptions,
    });
    const receipt = await executeSafeModePlan(
      plan,
      PLAN_SECRET,
      { approvalMode: 'auto', nowMs },
      callbacks
    );
    expect(receipt.applied).toBe(false);
    expect(receipt.rolledBack).toBe(true);
    expect(receipt.snapshotId).toMatch(/^cfg_pre_/);
    expect(calls.some((c) => c.path.includes('/snapshot/') && c.path.endsWith('/rollback'))).toBe(
      false
    );
    const rollbackPut = putBodies[1];
    expect(rollbackPut).toEqual({ memory: 2048, delete: 'onboot' });
    expect(rollbackPut).not.toHaveProperty('features');
    expect(rollbackPut).not.toHaveProperty('unprivileged');
    expect(rollbackPut).not.toHaveProperty('rootfs');
  });

  it('stays FAIL_CLOSED on protected tags, 403, UPID_TIMEOUT, and non-config POST endpoints', async () => {
    // 1. Protected tags checked before snapshot fallback
    const protectedFetch = createRouteFetch({
      'GET /api2/json/nodes/hv/lxc/105/config': () =>
        okJson({ data: { tags: 'prod;critical', memory: 2048 } }),
    }).fetchFn;
    const protectedPool = new TargetClientPool({
      env: { PVE_PROD_TOKEN: 'dummy-pve-token' },
      clientOptions: { fetchFn: protectedFetch },
    });
    const cfgPlan = createSignedRemediationPlan(
      {
        targetId: PVE_TARGET.id,
        action: 'tune-lxc',
        resourceId: 'hv/lxc/105',
        findingIds: [],
        tags: [],
        guest: { node: 'hv', kind: 'lxc', vmid: 105 },
        method: 'PUT',
        endpoint: '/api2/json/nodes/hv/lxc/105/config',
        body: { memory: 4096 },
      },
      PLAN_SECRET,
      nowMs
    );
    const protectedCb = createLiveSafeModeCallbacks({
      target: PVE_TARGET,
      clientPool: protectedPool,
      plan: cfgPlan,
      params: {},
      plannedBody: { memory: 4096 },
      pollOptions,
    });
    await expect(protectedCb.takePreSnapshot()).rejects.toThrow(/protected/i);

    // 2. HTTP 403 on snapshot fails closed (never degrades)
    const forbiddenFetch = createRouteFetch({
      'GET /api2/json/nodes/hv/lxc/105/config': () => okJson({ data: { memory: 2048 } }),
      'POST /api2/json/nodes/hv/lxc/105/snapshot': () =>
        okJson({ message: 'snapshot feature is not available' }, 403),
    }).fetchFn;
    const forbiddenCb = createLiveSafeModeCallbacks({
      target: PVE_TARGET,
      clientPool: new TargetClientPool({
        env: { PVE_PROD_TOKEN: 'dummy-pve-token' },
        clientOptions: { fetchFn: forbiddenFetch },
      }),
      plan: cfgPlan,
      params: {},
      plannedBody: { memory: 4096 },
      pollOptions,
    });
    await expect(forbiddenCb.takePreSnapshot()).rejects.toThrow(ProxmoxSecurityError);

    // 3. UPID_TIMEOUT on snapshot fails closed
    const timeoutFetch = createRouteFetch({
      'GET /api2/json/nodes/hv/lxc/105/config': () => okJson({ data: { memory: 2048 } }),
      'POST /api2/json/nodes/hv/lxc/105/snapshot': () =>
        okJson({ data: 'UPID:hv:1:2:3:vzsnapshot:105:tok:' }),
      'GET /api2/json/nodes/hv/tasks/UPID%3Ahv%3A1%3A2%3A3%3Avzsnapshot%3A105%3Atok%3A/status':
        () => okJson({ data: { status: 'running' } }),
    }).fetchFn;
    const timeoutCb = createLiveSafeModeCallbacks({
      target: PVE_TARGET,
      clientPool: new TargetClientPool({
        env: { PVE_PROD_TOKEN: 'dummy-pve-token' },
        clientOptions: { fetchFn: timeoutFetch },
      }),
      plan: cfgPlan,
      params: {},
      plannedBody: { memory: 4096 },
      pollOptions: { maxPolls: 1, pollIntervalMs: 0, sleepFn: async () => undefined },
    });
    await expect(timeoutCb.takePreSnapshot()).rejects.toThrow(/timed out/i);

    // 4. POST /resize endpoint fails closed even with snapshot feature is not available
    const postPlan = createSignedRemediationPlan(
      {
        targetId: PVE_TARGET.id,
        action: 'resize-disk',
        resourceId: 'hv/lxc/105',
        findingIds: [],
        tags: [],
        guest: { node: 'hv', kind: 'lxc', vmid: 105 },
        method: 'POST',
        endpoint: '/api2/json/nodes/hv/lxc/105/migrate',
        body: { target: 'hv2' },
      },
      PLAN_SECRET,
      nowMs
    );
    const nonConfigFetch = createRouteFetch({
      'GET /api2/json/nodes/hv/lxc/105/config': () => okJson({ data: {} }),
      'POST /api2/json/nodes/hv/lxc/105/snapshot': () =>
        okJson({ data: 'UPID:hv:1:2:3:vzsnapshot:105:tok:' }),
      'GET /api2/json/nodes/hv/tasks/UPID%3Ahv%3A1%3A2%3A3%3Avzsnapshot%3A105%3Atok%3A/status':
        () =>
          okJson({ data: { status: 'stopped', exitstatus: 'snapshot feature is not available' } }),
    }).fetchFn;
    const postCb = createLiveSafeModeCallbacks({
      target: PVE_TARGET,
      clientPool: new TargetClientPool({
        env: { PVE_PROD_TOKEN: 'dummy-pve-token' },
        clientOptions: { fetchFn: nonConfigFetch },
      }),
      plan: postPlan,
      params: {},
      plannedBody: { target: 'hv2' },
      pollOptions,
    });
    await expect(postCb.takePreSnapshot()).rejects.toThrow(/snapshot feature is not available/i);

    // 5. Direct Error matching snapshot-unsupported degrades cleanly on guest config PUT;
    //    enable_guest_firewall uses config-only firewall mode directly without disk snapshot (REQ-101)
    const directErrFetch: RestFetchFn = async (url, init) => {
      const m = (init?.method ?? 'GET').toUpperCase();
      if (m === 'POST' && url.includes('/snapshot')) {
        throw new Error('snapshots are not supported on dir storage');
      }
      if (m === 'GET' && url.includes('/feature?feature=snapshot')) {
        return okJson({ data: { hasFeature: 1 } });
      }
      if (m === 'GET' && url.includes('/firewall/options')) {
        return okJson({ data: { enable: 0 } });
      }
      if (m === 'GET' && url.includes('/qemu/105/config')) {
        return okJson({ data: { memory: 2048 } });
      }
      return okJson({ data: {} });
    };
    const cfgDirectPlan = createSignedRemediationPlan(
      {
        targetId: PVE_TARGET.id,
        action: 'update-memory',
        resourceId: 'hv/qemu/105',
        findingIds: [],
        tags: [],
        guest: { node: 'hv', kind: 'qemu', vmid: 105 },
        method: 'PUT',
        endpoint: '/api2/json/nodes/hv/qemu/105/config',
        body: { memory: 4096 },
      },
      PLAN_SECRET,
      nowMs
    );
    const cfgDirectCb = createLiveSafeModeCallbacks({
      target: PVE_TARGET,
      clientPool: new TargetClientPool({
        env: { PVE_PROD_TOKEN: 'dummy-pve-token' },
        clientOptions: { fetchFn: directErrFetch },
      }),
      plan: cfgDirectPlan,
      params: {},
      plannedBody: { memory: 4096 },
      pollOptions,
    });
    const cfgDirectSnap = await cfgDirectCb.takePreSnapshot();
    expect(cfgDirectSnap).toMatch(/^cfg_pre_/);
    expect(cfgDirectCb.getPreSnapshotWarnings?.()).toEqual([
      'snapshot_fallback: "config_only_storage_unsupported"',
    ]);

    const fwPlan = createSignedRemediationPlan(
      {
        targetId: PVE_TARGET.id,
        action: 'enable_guest_firewall',
        resourceId: 'hv/qemu/105',
        findingIds: [],
        tags: [],
        guest: { node: 'hv', kind: 'qemu', vmid: 105 },
      },
      PLAN_SECRET,
      nowMs
    );
    const fwCb = createLiveSafeModeCallbacks({
      target: PVE_TARGET,
      clientPool: new TargetClientPool({
        env: { PVE_PROD_TOKEN: 'dummy-pve-token' },
        clientOptions: { fetchFn: directErrFetch },
      }),
      plan: fwPlan,
      params: {},
      pollOptions,
    });
    const fwSnap = await fwCb.takePreSnapshot();
    expect(fwSnap).toMatch(/^cfg_pre_/);
    expect(fwCb.getPreSnapshotWarnings?.()).toEqual(['snapshot_mode: "config_only_firewall"']);

    // 6. executeSafeModePlan handles empty getPreSnapshotWarnings cleanly
    const plainCb: SafeModeCallbacks = {
      takePreSnapshot: async () => 'pre_plain',
      getPreSnapshotWarnings: () => [],
      applyMutation: async () => ({ ok: true }),
      verifyPostFix: async () => true,
      rollback: async () => true,
    };
    const plainReceipt = await executeSafeModePlan(
      fwPlan,
      PLAN_SECRET,
      { approvalMode: 'auto', nowMs },
      plainCb
    );
    expect(plainReceipt.applied).toBe(true);
    expect(plainReceipt.warnings).toEqual([]);
  });
});

describe('REQ-091 (BUG-03): PlanStore persists plannedBody and proxmox_apply_planned_change hydrates plan_id', () => {
  const nowMs = 1_766_700_000_000;

  it('stores isolated deep-cloned plannedBody in PlanStore and expires/consumes it cleanly', () => {
    const store = new PlanStore();
    const mutableBody: Record<string, unknown> = { memory: 4096, nested: { a: 1 } };
    const plan = createSignedRemediationPlan(
      {
        targetId: PVE_TARGET.id,
        action: 'tune-lxc',
        resourceId: 'hv/lxc/105',
        findingIds: [],
        tags: [],
        method: 'PUT',
        endpoint: '/api2/json/nodes/hv/lxc/105/config',
        body: mutableBody,
      },
      PLAN_SECRET,
      nowMs
    );
    const receipt = store.put(plan, PLAN_SECRET, nowMs, mutableBody);
    mutableBody.memory = 9999;
    (mutableBody.nested as Record<string, unknown>).a = 99;

    const peeked = store.peekBody(receipt.planId, nowMs);
    expect(peeked).toEqual({ memory: 4096, nested: { a: 1 } });
    expect(store.peekBody('plan_missing', nowMs)).toBeUndefined();
    expect(store.peekBody(receipt.planId, nowMs + 400_000)).toBeUndefined();

    const noBodyPlan = createSignedRemediationPlan(
      {
        targetId: PVE_TARGET.id,
        action: 'enable_datacenter_firewall',
        resourceId: 'cluster',
        findingIds: [],
        tags: [],
      },
      PLAN_SECRET,
      nowMs
    );
    const noBodyRec = store.put(noBodyPlan, PLAN_SECRET, nowMs);
    expect(store.peekBody(noBodyRec.planId, nowMs)).toBeUndefined();

    store.consume({
      planId: receipt.planId,
      approvalCode: receipt.approvalCode,
      signingSecret: PLAN_SECRET,
      nowMs,
      requireCode: true,
    });
    expect(store.peekBody(receipt.planId, nowMs)).toBeUndefined();
  });

  it('hydrates endpoint/method/body from PlanStore when apply passes only plan_id + approval_code and blocks tampering', async () => {
    const planStore = new PlanStore();
    let capturedCode = '';
    const { fetchFn, calls } = createRouteFetch({
      'GET /api2/json/nodes/hv/lxc/105/config': () =>
        okJson({ data: { memory: 4096, swap: 2048 } }),
      'POST /api2/json/nodes/hv/lxc/105/snapshot': () => okJson({ data: null }),
      'PUT /api2/json/nodes/hv/lxc/105/config': () => okJson({ data: null }),
    });
    const pool = new TargetClientPool({
      env: { PVE_PROD_TOKEN: 'dummy-pve-token' },
      clientOptions: { fetchFn },
    });
    const handlers = createWave3Handlers({
      planSigningSecret: PLAN_SECRET,
      approvalMode: 'code-only',
      planStore,
      nowMs: () => nowMs,
      approvalCodeNotifier: (info) => {
        capturedCode = info.approvalCode;
      },
      safeModeCallbacksFactory: (target, plan, params, plannedBody) =>
        createLiveSafeModeCallbacks({
          target,
          clientPool: pool,
          plan,
          params,
          ...(plannedBody !== undefined ? { plannedBody } : {}),
        }),
    });

    const planRes = await handlers.proxmox_plan_remediation!(
      {
        target_id: PVE_TARGET.id,
        params: {
          action: 'tune-postiz-lxc-resources',
          resource_id: 'hv/lxc/105',
          guest: { node: 'hv', kind: 'lxc', vmid: 105 },
          method: 'PUT',
          endpoint: '/api2/json/nodes/hv/lxc/105/config',
          body: { memory: 4096, swap: 2048 },
        },
      },
      makeCtx()
    );
    expect(planRes.ok).toBe(true);
    expect(planRes.data).not.toHaveProperty('body');
    expect(planRes.data).not.toHaveProperty('approvalCode');
    const planId = String(planRes.data.plan_id);

    // Tampered explicit body must fail closed before consuming the plan
    await expect(
      handlers.proxmox_apply_planned_change!(
        {
          target_id: PVE_TARGET.id,
          params: {
            plan_id: planId,
            approval_code: capturedCode,
            body: { memory: 65536 },
          },
        },
        makeCtx()
      )
    ).rejects.toThrow(/do not match signed plan/i);

    // Applying with ONLY plan_id + approval_code + verify_field hydrates everything cleanly
    const applyRes = await handlers.proxmox_apply_planned_change!(
      {
        target_id: PVE_TARGET.id,
        params: {
          plan_id: planId,
          approval_code: capturedCode,
          verify_field: 'memory',
          verify_expected: 4096,
        },
      },
      makeCtx()
    );
    expect(applyRes.ok).toBe(true);
    const putCall = calls.find((c) => c.method === 'PUT' && c.path.endsWith('/lxc/105/config'));
    expect(putCall?.body).toEqual({ memory: 4096, swap: 2048 });
  });
});

describe('REQ-092 (GAP-04): Curated LXC template_vmid cloning, Docker features inheritance & optional grow-only resize', () => {
  const gib = 1024 ** 3;

  it('validates mutually exclusive ostemplate vs template_vmid and rejects ssh_public_keys on LXC clone', () => {
    expect(() =>
      validateProvisionSpec(
        baseLxcCloneParams({
          ostemplate: 'local:vztmpl/ubuntu-26.04-standard_26.04-1_amd64.tar.zst',
        })
      )
    ).toThrow(/either 'ostemplate' or 'template_vmid', not both/i);

    expect(() =>
      validateProvisionSpec({
        kind: 'lxc',
        node: 'hv',
        hostname: 'no-src',
        storage: 'local',
        network: { bridge: 'vmbr0', ip: 'dhcp' },
        ssh_public_keys: [VALID_ED25519],
      })
    ).toThrow(/requires 'ostemplate' or 'template_vmid'/i);

    expect(() =>
      validateProvisionSpec(baseLxcCloneParams({ ssh_public_keys: [VALID_ED25519] }))
    ).toThrow(/ssh_public_keys.*not supported when cloning an LXC template/i);

    const parsed = validateProvisionSpec(
      baseLxcCloneParams({
        swap_mb: 2048,
        onboot: true,
        nameserver: '10.250.3.1, 1.1.1.1',
        description: 'Postiz app CT',
        tags: ['postiz'],
      })
    );
    expect(parsed.templateVmid).toBe(100);
    expect(parsed.sshPublicKeys).toEqual([]);
    expect(parsed.diskGbExplicit).toBe(false);
    expect(parsed.downloadTemplateIfMissing).toBe(false);

    expect(buildLxcClonePayload(parsed, 105)).toEqual({
      newid: 105,
      hostname: 'postiz-01',
      full: 1,
      storage: 'local',
      description: 'Postiz app CT',
    });
    const cloneCfg = buildLxcCloneConfigPayload(parsed);
    expect(cloneCfg).toEqual({
      cores: 2,
      memory: 4096,
      net0: 'name=eth0,bridge=vmbr0,ip=10.250.3.105/24,gw=10.250.3.1,firewall=1',
      tags: 'postiz',
      onboot: 1,
      description: 'Postiz app CT',
      swap: 2048,
      nameserver: '10.250.3.1 1.1.1.1',
    });
    expect(cloneCfg).not.toHaveProperty('features');
    expect(cloneCfg).not.toHaveProperty('unprivileged');
    expect(cloneCfg).not.toHaveProperty('ssh-public-keys');

    // Zod schema allows omitting ssh_public_keys for LXC clone
    const schema = getToolInputSchema('proxmox_provision_guest');
    expect(
      schema.safeParse({ target_id: PVE_TARGET.id, params: baseLxcCloneParams() }).success
    ).toBe(true);

    expect(hasLxcDockerFeatures('keyctl=1,nesting=1')).toBe(true);
    expect(hasLxcDockerFeatures('nesting=1')).toBe(false);
    expect(hasLxcDockerFeatures('')).toBe(false);
    expect(hasLxcDockerFeatures(undefined)).toBe(false);
    expect(
      needsManualDockerHandoff(
        validateProvisionSpec(baseLxcCloneParams({ require_docker_features: true })),
        { templateHasDockerFeatures: true }
      )
    ).toBe(false);
    expect(
      needsManualDockerHandoff(
        validateProvisionSpec(baseLxcCloneParams({ require_docker_features: true })),
        { templateHasDockerFeatures: false }
      )
    ).toBe(true);
    expect(needsManualDockerHandoff(validateProvisionSpec(baseQemuParams()), {})).toBe(false);
  });

  it('enforces template=1 and privileged-template guardrail in preflight', async () => {
    function makeClientWithTpl(
      tplConfig: Record<string, unknown>,
      storageGb = 10
    ): ProxmoxRestClient {
      const { fetchFn } = createRouteFetch({
        'GET /api2/json/nodes/hv/status': () =>
          okJson({
            data: { memory: { total: 16 * gib, available: 10 * gib }, cpuinfo: { cpus: 8 } },
          }),
        'GET /api2/json/nodes/hv/storage': () =>
          okJson({ data: [{ storage: 'local', active: 1, enabled: 1, avail: storageGb * gib }] }),
        'GET /api2/json/nodes/hv/network': () =>
          okJson({ data: [{ iface: 'vmbr0', type: 'bridge', active: 1 }] }),
        'GET /api2/json/cluster/nextid': () => okJson({ data: '105' }),
        'GET /api2/json/nodes/hv/lxc/100/config': () => okJson({ data: tplConfig }),
      });
      return new ProxmoxRestClient(PVE_TARGET, 'dummy-token', { fetchFn });
    }

    await expect(
      runProvisionPreflight(makeClientWithTpl({}), validateProvisionSpec(baseLxcCloneParams()))
    ).rejects.toThrow(/LXC template VMID 100 not found/i);

    await expect(
      runProvisionPreflight(
        makeClientWithTpl({ template: 0, unprivileged: 1 }),
        validateProvisionSpec(baseLxcCloneParams())
      )
    ).rejects.toThrow(/not a template \(template=1 required\)/i);

    await expect(
      runProvisionPreflight(
        makeClientWithTpl({ template: 1, unprivileged: 0 }),
        validateProvisionSpec(baseLxcCloneParams())
      )
    ).rejects.toThrow(/privileged LXC template.*blocked/i);

    // Omitted disk_gb allows 10 GB storage (< 20 GB default) and succeeds when privileged approved
    const okPriv = await runProvisionPreflight(
      makeClientWithTpl({ template: 1, unprivileged: 0 }, 10),
      validateProvisionSpec(baseLxcCloneParams({ approve_privileged_lxc: true }))
    );
    expect(okPriv.templatePresent).toBe(true);
    expect(okPriv.templateHasDockerFeatures).toBe(false);
  });

  it('clones golden Docker LXC template autonomously (omits manual_next_step, starts CT, inherits rootfs when disk_gb omitted, supports grow-only resize)', async () => {
    const planStore = new PlanStore();
    let capturedCode = '';
    const nowMs = 1_766_700_000_000;
    const { fetchFn, calls } = createRouteFetch({
      'GET /api2/json/nodes/hv/status': () =>
        okJson({
          data: { memory: { total: 16 * gib, available: 10 * gib }, cpuinfo: { cpus: 8 } },
        }),
      'GET /api2/json/nodes/hv/storage': () =>
        okJson({ data: [{ storage: 'local', active: 1, enabled: 1, avail: 80 * gib }] }),
      'GET /api2/json/nodes/hv/network': () =>
        okJson({ data: [{ iface: 'vmbr0', type: 'bridge', active: 1 }] }),
      'GET /api2/json/cluster/nextid': () => okJson({ data: '105' }),
      'GET /api2/json/cluster/resources': () =>
        okJson({ data: [{ vmid: 100, node: 'hv', type: 'lxc' }] }),
      'GET /api2/json/nodes/hv/lxc/100/config': () =>
        okJson({
          data: {
            template: 1,
            unprivileged: 1,
            features: 'keyctl=1,nesting=1',
            rootfs: 'local:100/base-100-disk-0.raw,size=32G',
          },
        }),
      'POST /api2/json/nodes/hv/lxc/100/clone': () => okJson({ data: null }),
      'PUT /api2/json/nodes/hv/lxc/105/config': () => okJson({ data: null }),
      'GET /api2/json/nodes/hv/lxc/105/config': () =>
        okJson({
          data: {
            unprivileged: 1,
            features: 'keyctl=1,nesting=1',
            rootfs: 'local:105/vm-105-disk-0.raw,size=32G',
          },
        }),
      'PUT /api2/json/nodes/hv/lxc/105/resize': () => okJson({ data: null }),
      'GET /api2/json/nodes/hv/lxc/105/status/current': () =>
        okJson({ data: { status: 'stopped' } }),
      'POST /api2/json/nodes/hv/lxc/105/status/start': () => okJson({ data: null }),
      'GET /api2/json/cluster/backup': () =>
        okJson({ data: [{ id: 'nightly', all: 1, enabled: 1 }] }),
    });
    const pool = new TargetClientPool({
      env: { PVE_PROD_TOKEN: 'dummy-pve-token' },
      clientOptions: { fetchFn },
    });
    const handler = createProvisionGuestHandler({
      clientPool: pool,
      planSigningSecret: PLAN_SECRET,
      approvalMode: 'code-only',
      planStore,
      nowMs: () => nowMs,
      approvalCodeNotifier: (info) => {
        capturedCode = info.approvalCode;
      },
    });

    // 1. Dry-run with omitted disk_gb & require_docker_features=true
    const dryRes = await handler(
      {
        target_id: PVE_TARGET.id,
        dry_run: true,
        params: baseLxcCloneParams({ require_docker_features: true, start: true }),
      },
      makeCtx()
    );
    expect(dryRes.ok).toBe(true);
    expect(dryRes.data.manual_next_step).toBeUndefined();
    expect((dryRes.data.execution_preview as Record<string, unknown>).endpoint).toBe(
      '/api2/json/nodes/hv/lxc/100/clone'
    );

    // 2. Live apply: clones, configures, does NOT resize (disk_gb omitted), starts CT directly!
    const liveRes = await handler(
      {
        target_id: PVE_TARGET.id,
        dry_run: false,
        params: baseLxcCloneParams({
          require_docker_features: true,
          start: true,
          plan_id: String(dryRes.data.plan_id),
          approval_code: capturedCode,
        }),
      },
      makeCtx()
    );
    expect(liveRes.ok).toBe(true);
    expect(liveRes.data.manual_next_step).toBeUndefined();
    expect(
      calls.some((c) => c.method === 'POST' && c.path === '/api2/json/nodes/hv/lxc/100/clone')
    ).toBe(true);
    expect(
      calls.some((c) => c.method === 'PUT' && c.path === '/api2/json/nodes/hv/lxc/105/config')
    ).toBe(true);
    expect(
      calls.some((c) => c.method === 'PUT' && c.path === '/api2/json/nodes/hv/lxc/105/resize')
    ).toBe(false);
    expect(
      calls.some(
        (c) => c.method === 'POST' && c.path === '/api2/json/nodes/hv/lxc/105/status/start'
      )
    ).toBe(true);

    // 3. Explicit grow-only resize (40G > 32G) invokes PUT /resize
    const client = pool.getClient(PVE_TARGET);
    const growSpec = validateProvisionSpec(baseLxcCloneParams({ disk_gb: 40, start: false }));
    const growPre = await runProvisionPreflight(client, growSpec);
    await executeGuestProvision(client, growSpec, growPre);
    expect(
      calls.some(
        (c) =>
          c.method === 'PUT' &&
          c.path === '/api2/json/nodes/hv/lxc/105/resize' &&
          c.body?.disk === 'rootfs' &&
          c.body?.size === '40G'
      )
    ).toBe(true);

    // 4. Explicit shrink (16G < 32G) fails closed
    const shrinkSpec = validateProvisionSpec(baseLxcCloneParams({ disk_gb: 16, start: false }));
    const shrinkPre = await runProvisionPreflight(client, shrinkSpec);
    await expect(executeGuestProvision(client, shrinkSpec, shrinkPre)).rejects.toThrow(
      /LXC disk resize is strictly grow-only/i
    );
  });
});

describe('REQ-093 (GAP-05): Optional swap_mb/nameserver (LXC-only) and onboot/description (LXC+QEMU), HMAC-signed', () => {
  it('supports swap_mb, nameserver, onboot, description on LXC and onboot/description on QEMU while rejecting LXC-only fields on QEMU', () => {
    const lxcSpec = validateProvisionSpec(
      baseLxcOstemplateParams({
        swap_mb: 0,
        onboot: false,
        nameserver: '10.250.3.1 2001:4860:4860::8888',
        description: 'Managed LXC service',
      })
    );
    const lxcPayload = buildLxcCreatePayload(lxcSpec, 106);
    expect(lxcPayload.swap).toBe(0);
    expect(lxcPayload.onboot).toBe(0);
    expect(lxcPayload.nameserver).toBe('10.250.3.1 2001:4860:4860::8888');
    expect(lxcPayload.description).toBe('Managed LXC service');

    const qemuSpec = validateProvisionSpec(
      baseQemuParams({ onboot: true, description: 'Managed QEMU VM' })
    );
    const qemuPayload = buildQemuCloudInitConfigPayload(qemuSpec);
    expect(qemuPayload.onboot).toBe(1);
    expect(qemuPayload.description).toBe('Managed QEMU VM');

    expect(() => validateProvisionSpec(baseQemuParams({ swap_mb: 1024 }))).toThrow(
      /swap_mb.*only supported for kind 'lxc'/i
    );
    expect(() => validateProvisionSpec(baseQemuParams({ nameserver: '1.1.1.1' }))).toThrow(
      /nameserver.*only supported for kind 'lxc'/i
    );
    expect(() => validateProvisionSpec(baseLxcOstemplateParams({ swap_mb: -1 }))).toThrow(
      /swap_mb/i
    );
    expect(() =>
      validateProvisionSpec(baseLxcOstemplateParams({ nameserver: 'not-an-ip' }))
    ).toThrow(/valid IPv4\/IPv6/i);
    expect(() =>
      validateProvisionSpec(baseLxcOstemplateParams({ nameserver: '1.1.1.1;id' }))
    ).toThrow(/Invalid parameter 'nameserver'/i);
    expect(() => validateProvisionSpec(baseLxcOstemplateParams({ nameserver: 123 }))).toThrow(
      /nameserver.*must be a string/i
    );
    expect(() => validateProvisionSpec(baseLxcOstemplateParams({ onboot: 'yes' }))).toThrow(
      /onboot.*must be a boolean/i
    );
    expect(() => validateProvisionSpec(baseLxcOstemplateParams({ description: 42 }))).toThrow(
      /description.*must be a string/i
    );
    expect(() => validateProvisionSpec(baseLxcOstemplateParams({ description: '   ' }))).toThrow(
      /Invalid parameter 'description'/i
    );
    expect(() =>
      validateProvisionSpec(
        baseLxcOstemplateParams({ description: '-----BEGIN RSA PRIVATE KEY-----' })
      )
    ).toThrow(/Private key material/i);

    const planBody = buildProvisionPlanBody(lxcSpec, 106);
    expect(planBody.swap_mb).toBe(0);
    expect(planBody.onboot).toBe(false);
    expect(planBody.nameserver).toBe('10.250.3.1 2001:4860:4860::8888');
    expect(planBody.description).toBe('Managed LXC service');
    expect(planBody.disk_gb_explicit).toBe(true);
  });
});

describe('REQ-094 (GAP-06): Additive RO summaries (nodes[], storages[], bridges[]) & RO query allowlist', () => {
  const gib = 1024 ** 3;

  it('returns nodes[], storages[], and bridges[] from live snapshot and diagnostics without breaking existing fields', async () => {
    const nowMs = 1_766_700_000_000;
    const { fetchFn } = createRouteFetch({
      'GET /api2/json/cluster/status': () => okJson({ data: [{ type: 'cluster', quorate: 1 }] }),
      'GET /api2/json/nodes': () =>
        okJson({
          data: [
            {
              node: 'hv',
              status: 'online',
              cpu: 0.12,
              maxcpu: 8,
              mem: 5 * gib,
              maxmem: 16 * gib,
            },
          ],
        }),
      'GET /api2/json/cluster/resources': () =>
        okJson({
          data: [
            {
              type: 'storage',
              storage: 'local',
              plugintype: 'dir',
              disk: 40 * gib,
              maxdisk: 200 * gib,
              status: 'available',
              content: 'vztmpl,iso,rootdir,backup',
            },
          ],
        }),
      'GET /api2/json/nodes/hv/network': () =>
        okJson({
          data: [
            {
              iface: 'vmbr0',
              type: 'bridge',
              active: 1,
              cidr: '10.250.3.2/24',
              address: '10.250.3.2',
              bridge_ports: 'enp1s0',
              bridge_vlan_aware: 1,
            },
            { iface: 'enp1s0', type: 'eth', active: 1 },
          ],
        }),
      'GET /api2/json/nodes/hv/certificates/info': () =>
        okJson({ data: [{ notafter: Math.floor((nowMs + 90 * 86_400_000) / 1000) }] }),
      'GET /api2/json/cluster/firewall/options': () => okJson({ data: { enable: 1 } }),
      'GET /api2/json/cluster/firewall/rules': () => okJson({ data: [] }),
      'GET /api2/json/cluster/tasks': () => okJson({ data: [] }),
    });
    const client = new ProxmoxRestClient(PVE_TARGET, 'dummy-token', { fetchFn });
    const snap = await collectLiveFleetSnapshot(client, PVE_TARGET, nowMs);

    const cluster = analyzeClusterHealth(snap.quorate, snap.nodes, snap.failedTaskCount, nowMs);
    expect(cluster.nodeCount).toBe(1);
    expect(cluster.nodes).toEqual([
      {
        node: 'hv',
        online: true,
        cpuRatio: 0.12,
        cpuCores: 8,
        memRatio: 0.3125,
        ramTotalGb: 16,
        ramUsedGb: 5,
        ramAvailGb: 11,
      },
    ]);

    const storage = analyzeStorageAndCeph(snap.storagePools, snap.disks, snap.cephHealth);
    expect(storage.highUsagePools).toEqual([]);
    expect(storage.storages).toEqual([
      {
        name: 'local',
        type: 'dir',
        usedRatio: 0.2,
        health: 'ONLINE',
        totalGb: 200,
        usedGb: 40,
        availGb: 160,
        content: ['vztmpl', 'iso', 'rootdir', 'backup'],
      },
    ]);

    const network = analyzeNetworkAndFirewall(
      snap.datacenterFirewallEnabled,
      snap.firewallRules,
      snap.bridges
    );
    expect(network.bridges).toEqual([
      {
        node: 'hv',
        iface: 'vmbr0',
        type: 'bridge',
        active: true,
        cidr: '10.250.3.2/24',
        address: '10.250.3.2',
        bridgePorts: 'enp1s0',
        vlanAware: true,
      },
    ]);

    const full360 = run360Diagnostics(snap);
    expect((full360.network as Record<string, unknown>).bridges).toEqual(network.bridges);
  });

  it('allows content, timeframe, cf and target query params in proxmox_query_readonly and keeps /api2/json/ fail-closed', async () => {
    const { fetchFn, calls } = createRouteFetch({
      'GET /api2/json/nodes/hv/storage/local/content?content=vztmpl': () =>
        okJson({ data: [{ volid: 'local:vztmpl/ubuntu-26.04-standard_26.04-1_amd64.tar.zst' }] }),
      'GET /api2/json/nodes/hv/rrddata?timeframe=hour&cf=AVERAGE&target=hv': () =>
        okJson({ data: [{ cpu: 0.1 }] }),
    });
    const pool = new TargetClientPool({
      env: { PVE_PROD_TOKEN: 'dummy-pve-token' },
      clientOptions: { fetchFn },
    });
    const handlers = createLiveRoHandlers({ clientPool: pool });

    const resVztmpl = await handlers.proxmox_query_readonly!(
      {
        target_id: PVE_TARGET.id,
        params: {
          path: '/api2/json/nodes/hv/storage/local/content',
          query: { content: 'vztmpl' },
        },
      },
      makeCtx(false)
    );
    expect(resVztmpl.ok).toBe(true);
    expect(calls[0]?.path).toBe('/api2/json/nodes/hv/storage/local/content?content=vztmpl');

    const resRrd = await handlers.proxmox_query_readonly!(
      {
        target_id: PVE_TARGET.id,
        params: {
          path: '/api2/json/nodes/hv/rrddata',
          query: { timeframe: 'hour', cf: 'AVERAGE', target: 'hv' },
        },
      },
      makeCtx(false)
    );
    expect(resRrd.ok).toBe(true);

    // Still fail-closed for non-/api2/json/ path and non-allowlisted query keys
    await expect(
      handlers.proxmox_query_readonly!(
        {
          target_id: PVE_TARGET.id,
          params: { path: '/nodes/hv/status' },
        },
        makeCtx(false)
      )
    ).rejects.toThrow(/must start with '\/api2\/json\/'/i);

    await expect(
      handlers.proxmox_query_readonly!(
        {
          target_id: PVE_TARGET.id,
          params: {
            path: '/api2/json/nodes/hv/storage/local/content',
            query: { evil: '1' },
          },
        },
        makeCtx(false)
      )
    ).rejects.toThrow(/not in the read-only query allowlist/i);
  });
});
