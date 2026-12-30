// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { AddressInfo } from 'node:net';
import { describe, expect, it } from 'vitest';
import type { FleetTarget } from '../src/config/inventory.js';
import { createStreamableHttpServer } from '../src/mcp/httpTransport.js';
import { createProvisionGuestHandler } from '../src/mcp/provisionHandler.js';
import { createWave3Handlers } from '../src/mcp/wave3Handlers.js';
import { executeGuestProvision, runProvisionPreflight } from '../src/proxmox/guestProvisioner.js';
import { collectPveCisFull } from '../src/proxmox/liveCisCollector.js';
import { TargetClientPool, collectLiveFleetSnapshot } from '../src/proxmox/liveCollector.js';
import { createLiveSafeModeCallbacks } from '../src/proxmox/liveSafeMode.js';
import { PlanStore } from '../src/proxmox/planStore.js';
import { validateProvisionSpec } from '../src/proxmox/provisionValidator.js';
import { assertReadonlyApiQuery } from '../src/proxmox/readonlyGuard.js';
import {
  ProxmoxRestClient,
  buildPinnedTlsConnectOptions,
  type RestFetchFn,
} from '../src/proxmox/restClient.js';
import { createSignedRemediationPlan, executeSafeModePlan } from '../src/proxmox/safeMode.js';
import { pollUpidTask } from '../src/proxmox/upidPoller.js';
import { ProxmoxSecurityError } from '../src/security/errors.js';
import { redactString, redactUnknown } from '../src/security/redactor.js';
import { SemaphoreRestClient, type SemaphoreFetchFn } from '../src/semaphore/client.js';
import { generateRemediationBundle } from '../src/services/remediationExport.js';

const SIGNING_SECRET = 'v232-test-plan-signing-secret-0123456789abcdef';
const HTTP_TOKEN = 'v232-test-http-bearer-token-0123456789abcdef';
const SSH_KEY =
  'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@lab';

const PVE_WRITE_TARGET: FleetTarget = {
  id: 'pve-p0',
  name: 'PVE P0 Lab',
  kind: 'pve',
  host: 'https://10.10.0.10:8006',
  port: 8006,
  tokenId: 'ops@pve!mcp',
  tokenSecretEnv: 'PVE_P0_SECRET',
  allowWrites: true,
  tags: [],
};

const ADMIN_PRINCIPAL = {
  principalId: 'p0-admin',
  authMethod: 'bearer_token' as const,
  role: 'admin' as const,
  scopes: new Set([
    'proxmox:read',
    'proxmox:audit',
    'proxmox:mutate',
    'proxmox:semaphore',
  ] as const),
  toolsetProfile: 'full' as const,
};

function okJson(body: unknown, status = 200) {
  return {
    status,
    ok: status >= 200 && status < 300,
    text: async () => JSON.stringify(body),
  };
}

describe('REQ-098: Unpinned TLS hostname verification (CWE-297)', () => {
  it('REQ-098: omits custom checkServerIdentity when unpinned while keeping TLSv1.2 & rejectUnauthorized', () => {
    const unpinned = buildPinnedTlsConnectOptions();
    expect(unpinned.minVersion).toBe('TLSv1.2');
    expect(unpinned.rejectUnauthorized).toBe(true);
    expect(unpinned.checkServerIdentity).toBeUndefined();
  });
});

describe('REQ-099: Percent-encoding, trailing-slash, expanded denylist & signed verify overrides', () => {
  it('REQ-099: blocks 4x percent-encoding bypasses in readonlyGuard and Safe Mode plan creation', () => {
    expect(() =>
      assertReadonlyApiQuery('GET', '/api2/json/nodes/pve1/qemu/100/%25252576ncproxy')
    ).toThrow(ProxmoxSecurityError);
    expect(() => assertReadonlyApiQuery('GET', '/api2/json/access/%25252574icket')).toThrow(
      ProxmoxSecurityError
    );

    for (const blocked of [
      '/api2/json/nodes/pve1/disks/%25252577ipedisk',
      '/api2/json/nodes/pve1/status/',
      '/api2/json/nodes/pve1/qemu/100/monitor',
      '/api2/json/nodes/pve1/execute',
      '/api2/json/nodes/pve1/services/pveproxy/stop',
      '/api2/json/nodes/pve1/certificates/custom',
      '/api2/json/cluster/config/join',
      '/api2/json/cluster/config/nodes',
      '/api2/json/config/access/ldap',
      '/api2/json/config/access/ad',
    ]) {
      expect(
        () =>
          createSignedRemediationPlan(
            {
              targetId: 'pve-p0',
              action: 'custom_mutation',
              resourceId: 'node:pve1',
              findingIds: ['PVE-SEC-01'],
              tags: [],
              method: 'POST',
              endpoint: blocked,
              body: {},
            },
            SIGNING_SECRET,
            1_000_000
          ),
        `Expected '${blocked}' to be rejected`
      ).toThrow(ProxmoxSecurityError);
    }
  });

  it('REQ-099: rejects unsigned apply-time verify_endpoint redirect while honoring signed verify config', async () => {
    const plan = createSignedRemediationPlan(
      {
        targetId: 'pve-p0',
        action: 'enable_datacenter_firewall',
        resourceId: 'cluster',
        findingIds: ['PVE-SEC-04'],
        tags: [],
      },
      SIGNING_SECRET,
      1_000_000
    );
    const pool = new TargetClientPool({
      env: { PVE_P0_SECRET: 'tok-secret' },
      clientOptions: { fetchFn: async () => okJson({ data: { enable: 1 } }) },
    });

    expect(() =>
      createLiveSafeModeCallbacks({
        target: PVE_WRITE_TARGET,
        clientPool: pool,
        plan,
        params: {
          verify_endpoint: '/api2/json/version',
          verify_field: 'version',
          verify_expected: '8.3.1',
        },
      })
    ).toThrow(/verify_endpoint/i);

    expect(() =>
      createSignedRemediationPlan(
        {
          targetId: 'pve-p0',
          action: 'custom_mutation',
          resourceId: 'node:pve1',
          findingIds: ['PVE-SEC-01'],
          tags: [],
          method: 'POST',
          endpoint: '/api2/json/nodes/%ZZ',
          body: {},
        },
        SIGNING_SECRET,
        1_000_000
      )
    ).toThrow(/malformed percent-encoding/i);

    const signedVerifyPlan = createSignedRemediationPlan(
      {
        targetId: 'pve-p0',
        action: 'custom_update',
        resourceId: 'cluster',
        findingIds: ['PVE-SEC-04'],
        tags: [],
        method: 'PUT',
        endpoint: '/api2/json/cluster/options',
        body: { keyboard: 'en-us' },
        verifyEndpoint: '/api2/json/cluster/options',
        verifyField: 'keyboard',
        verifyExpected: 'en-us',
      },
      SIGNING_SECRET,
      1_000_000
    );
    expect(signedVerifyPlan.verifyEndpoint).toBe('/api2/json/cluster/options');
    expect(() =>
      createLiveSafeModeCallbacks({
        target: PVE_WRITE_TARGET,
        clientPool: pool,
        plan: signedVerifyPlan,
        params: { verify_field: 'tampered' },
      })
    ).toThrow(ProxmoxSecurityError);
    expect(() =>
      createLiveSafeModeCallbacks({
        target: PVE_WRITE_TARGET,
        clientPool: pool,
        plan: signedVerifyPlan,
        params: { verify_expected: 'tampered' },
      })
    ).toThrow(/verify_expected/i);
  });
});

describe('REQ-100: Right-to-left X-Forwarded-For & CLI direct secret-flag enforcement', () => {
  it('REQ-100: blocks forged leftmost X-Forwarded-For spoofing behind trustedProxies', async () => {
    const auditIps: string[] = [];
    const server = createStreamableHttpServer({
      auth: { bearerToken: HTTP_TOKEN },
      allowedHosts: ['127.0.0.1', 'localhost'],
      allowedClientCidrs: ['10.10.0.0/24'],
      trustedProxies: ['127.0.0.1/32'],
      auditSink: (rec) => {
        auditIps.push(rec.clientIp);
      },
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address() as AddressInfo;
    try {
      // Attacker sends leftmost allowlisted IP; trusted proxy appended real attacker IP 203.0.113.99
      const forgedRes = await fetch(`http://127.0.0.1:${port}/healthz`, {
        headers: { 'x-forwarded-for': '10.10.0.5, 203.0.113.99' },
      });
      expect(forgedRes.status).toBe(403);

      // Legitimate client 10.10.0.5 routed via proxy chain with trusted hop on right
      const legitRes = await fetch(`http://127.0.0.1:${port}/healthz`, {
        headers: { 'x-forwarded-for': '198.51.100.2, 10.10.0.5, ::FFFF:127.0.0.1' },
      });
      expect(legitRes.status).toBe(200);
      expect(auditIps).toContain('203.0.113.99');
      expect(auditIps).toContain('10.10.0.5');
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});

describe('REQ-101: Safe Mode v2 firewall config-only rollback, digest strip, rollback catch & UPID error', () => {
  it('REQ-101: never calls POST .../snapshot for guest firewall mutations even on snapshot-capable storage', async () => {
    const calls: string[] = [];
    const fetchMock: RestFetchFn = async (url, init) => {
      const u = new URL(url);
      const key = `${init.method} ${u.pathname}`;
      calls.push(key);
      if (key === 'GET /api2/json/nodes/hv/qemu/105/config') {
        return okJson({ data: { tags: 'dev' } });
      }
      if (key === 'GET /api2/json/nodes/hv/qemu/105/firewall/options') {
        return okJson({ data: { enable: 0, digest: 'stale-digest-1234' } });
      }
      if (key === 'PUT /api2/json/nodes/hv/qemu/105/firewall/options') {
        return okJson({ data: null });
      }
      return okJson({ data: {} });
    };
    const pool = new TargetClientPool({
      env: { PVE_P0_SECRET: 'tok-secret' },
      clientOptions: { fetchFn: fetchMock },
    });
    const plan = createSignedRemediationPlan(
      {
        targetId: 'pve-p0',
        action: 'enable_guest_firewall',
        resourceId: 'qemu:105',
        findingIds: ['PVE-SEC-13'],
        tags: ['dev'],
        guest: { node: 'hv', kind: 'qemu', vmid: 105 },
      },
      SIGNING_SECRET,
      1_000_000
    );
    const callbacks = createLiveSafeModeCallbacks({
      target: PVE_WRITE_TARGET,
      clientPool: pool,
      plan,
      params: {},
    });
    const snapId = await callbacks.takePreSnapshot();
    expect(snapId.startsWith('cfg_')).toBe(true);
    expect(calls.some((c) => c.includes('/snapshot'))).toBe(false);
    expect(calls.some((c) => c.includes('/feature'))).toBe(false);
  });

  it('REQ-101: strips stale digest on cluster/node config rollback and never deletes pre-existing keys on pre-GET failure', async () => {
    const putBodies: Record<string, unknown>[] = [];
    const fetchMock: RestFetchFn = async (url, init) => {
      const u = new URL(url);
      if (init.method === 'GET' && u.pathname === '/api2/json/cluster/firewall/options') {
        return okJson({
          data: { enable: 0, digest: 'pre-mutation-sha1-digest' },
        });
      }
      if (init.method === 'PUT' && u.pathname === '/api2/json/cluster/firewall/options') {
        putBodies.push(JSON.parse(init.body ?? '{}') as Record<string, unknown>);
        return okJson({ data: null });
      }
      return okJson({ data: {} });
    };
    const pool = new TargetClientPool({
      env: { PVE_P0_SECRET: 'tok-secret' },
      clientOptions: { fetchFn: fetchMock },
    });
    const plan = createSignedRemediationPlan(
      {
        targetId: 'pve-p0',
        action: 'enable_datacenter_firewall',
        resourceId: 'cluster',
        findingIds: ['PVE-SEC-04'],
        tags: [],
      },
      SIGNING_SECRET,
      1_000_000
    );
    const callbacks = createLiveSafeModeCallbacks({
      target: PVE_WRITE_TARGET,
      clientPool: pool,
      plan,
      params: {},
    });
    const snapId = await callbacks.takePreSnapshot();
    await callbacks.rollback(snapId);
    expect(putBodies.length).toBe(1);
    expect(putBodies[0]).not.toHaveProperty('digest');
    expect(putBodies[0]).toEqual({ enable: 0 });

    // Pre-GET failure: must fail closed and NOT emit delete on rollback
    const failGetBodies: Record<string, unknown>[] = [];
    const failPool = new TargetClientPool({
      env: { PVE_P0_SECRET: 'tok-secret' },
      clientOptions: {
        fetchFn: async (_url, init) => {
          if (init.method === 'GET') {
            return okJson({ message: 'internal error' }, 500);
          }
          failGetBodies.push(JSON.parse(init.body ?? '{}') as Record<string, unknown>);
          return okJson({ data: null });
        },
      },
    });
    const failCallbacks = createLiveSafeModeCallbacks({
      target: PVE_WRITE_TARGET,
      clientPool: failPool,
      plan,
      params: {},
    });
    const failSnap = await failCallbacks.takePreSnapshot();
    const rolledBack = await failCallbacks.rollback(failSnap);
    expect(rolledBack).toBe(false);
    expect(failGetBodies).toHaveLength(0);
  });

  it('REQ-101: catches rollback exceptions returning receipt and skips rollback on transient UPID poll failure', async () => {
    const plan = createSignedRemediationPlan(
      {
        targetId: 'pve-p0',
        action: 'enable_datacenter_firewall',
        resourceId: 'cluster',
        findingIds: ['PVE-SEC-04'],
        tags: [],
      },
      SIGNING_SECRET,
      1_000_000
    );

    const receiptWithRollbackErr = await executeSafeModePlan(
      plan,
      SIGNING_SECRET,
      { approvalMode: 'auto', nowMs: 1_000_010 },
      {
        takePreSnapshot: async () => 'cfg_pre_1',
        applyMutation: async () => {
          throw new Error('mutation failed with PVEAPIToken=root@pam!t=secret123');
        },
        verifyPostFix: async () => false,
        rollback: async () => {
          throw new Error('rollback HTTP 400 Bearer leaked-tok');
        },
      }
    );
    expect(receiptWithRollbackErr.applied).toBe(false);
    expect(receiptWithRollbackErr.rolledBack).toBe(false);
    expect(receiptWithRollbackErr.snapshotId).toBe('cfg_pre_1');
    expect(receiptWithRollbackErr.warnings.join(' ')).toContain('rollback');
    expect(receiptWithRollbackErr.warnings.join(' ')).not.toContain('secret123');
    expect(receiptWithRollbackErr.warnings.join(' ')).not.toContain('leaked-tok');

    // pollUpidTask wraps transient status-GET transport error as UPID_POLL_ERROR
    const flakyUpidClient = new ProxmoxRestClient(PVE_WRITE_TARGET, 'sec', {
      fetchFn: async () => {
        throw new Error('ECONNRESET during UPID poll');
      },
    });
    await expect(
      pollUpidTask(flakyUpidClient, 'pve1', 'UPID:pve1:001:002:003:fw::root@pam:', {
        maxPolls: 1,
        pollIntervalMs: 0,
        sleepFn: async () => undefined,
      })
    ).rejects.toMatchObject({ code: 'UPID_POLL_ERROR' });

    // Transient network error while polling already-dispatched UPID must NOT trigger rollback
    let rollbackCalled = false;
    const upidPollErr = new ProxmoxSecurityError('UPID_POLL_ERROR', 'socket reset during poll', 4);
    const indeterminate = await executeSafeModePlan(
      plan,
      SIGNING_SECRET,
      { approvalMode: 'auto', nowMs: 1_000_010 },
      {
        takePreSnapshot: async () => 'pre_snap_2',
        applyMutation: async () => {
          throw upidPollErr;
        },
        verifyPostFix: async () => false,
        rollback: async () => {
          rollbackCalled = true;
          return true;
        },
      }
    );
    expect(rollbackCalled).toBe(false);
    expect(indeterminate.applied).toBe('unknown');
    expect(indeterminate.rolledBack).toBe(false);
  });
});

describe('REQ-102: Fail-closed LXC unprivileged, configure_existing_vm protected tags & QEMU template=1', () => {
  it('REQ-102: treats omitted LXC unprivileged as privileged across provisioning, CIS PVE-SEC-08 & liveCollector', async () => {
    // 1. guestProvisioner blocks cloning LXC template without unprivileged=1
    const privTemplateFetch: RestFetchFn = async (url) => {
      const p = new URL(url).pathname;
      if (p.endsWith('/nodes/pve1/storage')) {
        return okJson({
          data: [{ storage: 'local-zfs', active: 1, enabled: 1, avail: 100 * 1024 ** 3 }],
        });
      }
      if (p.endsWith('/network')) {
        return okJson({ data: [{ iface: 'vmbr0', type: 'bridge', active: 1 }] });
      }
      if (p.endsWith('/cluster/nextid')) {
        return okJson({ data: '250' });
      }
      if (p.endsWith('/lxc/9000/config')) {
        // Real PVE privileged template omits `unprivileged`
        return okJson({ data: { template: 1, ostype: 'ubuntu' } });
      }
      return okJson({ data: [] });
    };
    const client = new ProxmoxRestClient(PVE_WRITE_TARGET, 'sec', { fetchFn: privTemplateFetch });
    const spec = validateProvisionSpec({
      kind: 'lxc',
      node: 'pve1',
      hostname: 'app-priv-test',
      storage: 'local-zfs',
      template_vmid: 9000,
      network: { bridge: 'vmbr0', ip: 'dhcp' },
    });
    await expect(runProvisionPreflight(client, spec)).rejects.toThrow(/privileged/i);

    // 2. liveCisCollector marks PVE-SEC-08 false when unprivileged is omitted
    const cisFetch: RestFetchFn = async (url) => {
      const p = new URL(url).pathname;
      if (p === '/api2/json/cluster/resources') {
        return okJson({ data: [{ type: 'lxc', node: 'pve1', vmid: 201, status: 'running' }] });
      }
      if (p === '/api2/json/nodes/pve1/lxc/201/config') {
        return okJson({ data: { ostype: 'debian', hostname: 'priv-ct' } });
      }
      if (p === '/api2/json/nodes/pve1/lxc/201/firewall/options') {
        return okJson({ data: { enable: 1 } });
      }
      return okJson({ data: [] });
    };
    const cisClient = new ProxmoxRestClient(PVE_WRITE_TARGET, 'sec', { fetchFn: cisFetch });
    const cisInput = await collectPveCisFull(cisClient, 1_766_000_000_000);
    expect(cisInput.checks['PVE-SEC-08']).toBe(false);

    // 3. liveCollector marks workload unprivileged: false when omitted
    const snap = await collectLiveFleetSnapshot(cisClient, PVE_WRITE_TARGET, 1_766_000_000_000);
    expect(snap.workloads[0]?.unprivileged).toBe(false);
  });

  it('REQ-102: blocks configure_existing_vm=true on prod-tagged VM and rejects non-template QEMU clone', async () => {
    const fetchMock: RestFetchFn = async (url) => {
      const p = new URL(url).pathname;
      if (p.endsWith('/nodes/pve1/storage')) {
        return okJson({
          data: [{ storage: 'local-lvm', active: 1, enabled: 1, avail: 100 * 1024 ** 3 }],
        });
      }
      if (p.endsWith('/cluster/resources')) {
        return okJson({
          data: [{ type: 'qemu', node: 'pve1', vmid: 105, status: 'stopped', tags: 'prod' }],
        });
      }
      if (p.endsWith('/cluster/nextid')) {
        return okJson({ data: '251' });
      }
      if (p.endsWith('/network')) {
        return okJson({ data: [{ iface: 'vmbr0', type: 'bridge', active: 1 }] });
      }
      if (p.endsWith('/qemu/105/config')) {
        return okJson({
          data: { name: 'prod-db', tags: 'prod', scsi0: 'local-lvm:vm-105-disk-0,size=20G' },
        });
      }
      if (p.endsWith('/qemu/106/config')) {
        // Live VM, NOT a template (no template: 1)
        return okJson({ data: { name: 'live-vm', memory: 4096 } });
      }
      return okJson({ data: [] });
    };

    const client = new ProxmoxRestClient(PVE_WRITE_TARGET, 'sec', { fetchFn: fetchMock });
    const cloneLiveSpec = validateProvisionSpec({
      kind: 'qemu',
      node: 'pve1',
      hostname: 'clone-of-live',
      storage: 'local-lvm',
      template_vmid: 106,
      ssh_public_keys: SSH_KEY,
      network: { bridge: 'vmbr0', ip: 'dhcp' },
    });
    await expect(runProvisionPreflight(client, cloneLiveSpec)).rejects.toThrow(/template=1/i);

    const planStore = new PlanStore();
    let capturedCode = '';
    const pool = new TargetClientPool({
      env: { PVE_P0_SECRET: 'sec' },
      clientOptions: { fetchFn: fetchMock },
    });
    const handler = createProvisionGuestHandler({
      clientPool: pool,
      planSigningSecret: SIGNING_SECRET,
      approvalMode: 'code-only',
      planStore,
      approvalCodeNotifier: (n) => {
        capturedCode = n.approvalCode;
      },
      nowMs: () => 1_000_000,
    });
    const baseParams = {
      kind: 'qemu',
      node: 'pve1',
      vmid: 105,
      hostname: 'prod-db',
      storage: 'local-lvm',
      configure_existing_vm: true,
      ssh_public_keys: SSH_KEY,
      network: { bridge: 'vmbr0', ip: 'dhcp' },
      start: false,
    };
    const ctx = {
      inventory: { targets: [PVE_WRITE_TARGET] },
      allowWrites: true,
      toolsetProfile: 'full' as const,
      principal: ADMIN_PRINCIPAL,
    };
    const preview = await handler({ target_id: 'pve-p0', dry_run: true, params: baseParams }, ctx);
    const planId = String(preview.data.plan_id);
    await expect(
      handler(
        {
          target_id: 'pve-p0',
          dry_run: false,
          params: { ...baseParams, plan_id: planId, approval_code: capturedCode },
        },
        ctx
      )
    ).rejects.toThrow(/protected/i);
  });
});

describe('REQ-103: Semaphore dual dry_run, TOCTOU anti-replay, fail-closed freshness & integer task ID', () => {
  it('REQ-103: sends params.dry_run + dry_run, accepts v2.10+ params receipt, blocks TOCTOU & missing timestamps', async () => {
    const postedBodies: Record<string, unknown>[] = [];
    let getCalls = 0;
    let releaseTask101!: () => void;
    const task101Gate = new Promise<void>((r) => {
      releaseTask101 = r;
    });
    let markTask101Entered!: () => void;
    const task101Entered = new Promise<void>((r) => {
      markTask101Entered = r;
    });
    const fetchMock: SemaphoreFetchFn = async (url, init) => {
      if (init.method === 'POST') {
        postedBodies.push(JSON.parse(init.body ?? '{}') as Record<string, unknown>);
        return okJson({ id: 500 + postedBodies.length, status: 'waiting' });
      }
      if (url.endsWith('/tasks/101')) {
        getCalls += 1;
        markTask101Entered();
        await task101Gate;
        return okJson({
          id: 101,
          template_id: 10,
          status: 'success',
          params: { dry_run: true },
          end: new Date(1_000_000).toISOString(),
        });
      }
      if (url.endsWith('/tasks/102')) {
        return okJson({
          id: 102,
          template_id: 10,
          status: 'success',
          dry_run: true,
          end: '',
          created: '',
        });
      }
      return okJson({}, 404);
    };

    const client = new SemaphoreRestClient({
      baseUrl: 'https://semaphore.internal',
      apiToken: 'sem-secret',
      projectId: 1,
      allowedTemplateIds: [10],
      nowMs: () => 1_000_100,
      fetchFn: fetchMock,
    });

    await client.dispatchTemplate({ templateId: 10, mode: 'check' });
    expect(postedBodies[0]).toMatchObject({
      template_id: 10,
      dry_run: true,
      params: { dry_run: true },
    });

    // Concurrent apply with same dryRunTaskId: exactly ONE must succeed (zero TOCTOU, deterministic gate)
    const p1 = client.dispatchTemplate({ templateId: 10, mode: 'apply', dryRunTaskId: 101 });
    await task101Entered;
    const p2 = client.dispatchTemplate({ templateId: 10, mode: 'apply', dryRunTaskId: 101 });
    releaseTask101();
    const settled = await Promise.allSettled([p1, p2]);
    const fulfilled = settled.filter((s) => s.status === 'fulfilled');
    const rejected = settled.filter((s) => s.status === 'rejected');
    expect(fulfilled).toHaveLength(1);
    expect(rejected).toHaveLength(1);
    expect(getCalls).toBe(1);

    // Missing/empty timestamps must fail closed
    await expect(
      client.dispatchTemplate({ templateId: 10, mode: 'apply', dryRunTaskId: 102 })
    ).rejects.toThrow(ProxmoxSecurityError);

    // Invalid dryRunTaskId rejected
    for (const badId of [0, -5, 1.5, Number.NaN]) {
      await expect(
        client.dispatchTemplate({ templateId: 10, mode: 'apply', dryRunTaskId: badId })
      ).rejects.toThrow(ProxmoxSecurityError);
    }
  });
});

describe('REQ-104: Redactor JSON/URL/cookie/PEM/DAG hardening & YAML/HCL injection guard', () => {
  it('REQ-104: redacts quoted JSON, URL userinfo, PBS/PDM cookies, truncated PEM & preserves shared DAG refs', async () => {
    expect(redactString('{"password":"SuperSecret123"}')).not.toContain('SuperSecret123');
    expect(redactString('api_key="my-secret-key"')).not.toContain('my-secret-key');
    expect(redactString('https://admin:TopSecret99@pve.local:8006')).not.toContain('TopSecret99');
    expect(
      redactString('Cookie: PBSAuthCookie=pbs-cookie-val; PDMAuthCookie=pdm-cookie-val')
    ).not.toContain('pbs-cookie-val');
    expect(redactString('Cookie: PDMAuthCookie=pdm-cookie-val')).not.toContain('pdm-cookie-val');
    expect(redactString('https://x.test/a?api_key=leak1&secret=leak2')).not.toContain('leak1');
    expect(redactString('https://x.test/a?api_key=leak1&secret=leak2')).not.toContain('leak2');

    const truncatedPem = `Error: -----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj`;
    expect(redactString(truncatedPem)).not.toContain('MIIEvQIBADAN');

    // restClient redacts BEFORE slicing 200 chars so PEM starting early does not leak
    const longPemBody = `err -----BEGIN PRIVATE KEY-----\n${'A'.repeat(400)}\n-----END PRIVATE KEY-----`;
    const restClient = new ProxmoxRestClient(PVE_WRITE_TARGET, 'sec', {
      fetchFn: async () => ({ status: 500, ok: false, text: async () => longPemBody }),
    });
    await expect(restClient.getJson('/api2/json/version')).rejects.toThrow(/REDACTED/);
    try {
      await restClient.getJson('/api2/json/version');
    } catch (err) {
      expect((err as Error).message).not.toContain('AAAA');
    }

    // Shared non-circular DAG reference preserved
    const shared = { status: 'ok' };
    const dag = redactUnknown({ first: shared, second: shared }) as Record<string, unknown>;
    expect(dag.first).toEqual({ status: 'ok' });
    expect(dag.second).toEqual({ status: 'ok' });

    // Real circular reference still caught
    const cyclic: Record<string, unknown> = { a: 1 };
    cyclic.self = cyclic;
    const redactedCyclic = redactUnknown(cyclic) as Record<string, unknown>;
    expect(redactedCyclic.self).toBe('[CIRCULAR]');
  });

  it('REQ-104: rejects YAML/HCL injection payloads in finding_ids and target.id', () => {
    expect(() =>
      generateRemediationBundle([PVE_WRITE_TARGET], ['PVE-SEC-01\n  - name: pwn'])
    ).toThrow(ProxmoxSecurityError);

    const evilTarget: FleetTarget = { ...PVE_WRITE_TARGET, id: 'pve1\n        evil: true' };
    expect(() => generateRemediationBundle([evilTarget], ['PVE-SEC-01'])).toThrow(
      ProxmoxSecurityError
    );
  });
});

describe('REQ-105: Wave 3 handler signed verify field propagation', () => {
  it('REQ-105: wave3Handlers executes plan_remediation with signed verify fields cleanly', async () => {
    const handlers = createWave3Handlers({
      planSigningSecret: SIGNING_SECRET,
      approvalMode: 'code-only',
      approvalCodeNotifier: () => undefined,
      nowMs: () => 1_000_000,
    });
    const res = await handlers.proxmox_plan_remediation!(
      {
        target_id: 'pve-p0',
        params: {
          action: 'custom_opt',
          resource_id: 'cluster',
          method: 'PUT',
          endpoint: '/api2/json/cluster/options',
          body: { keyboard: 'en-us' },
          verify_endpoint: '/api2/json/cluster/options',
          verify_field: 'keyboard',
          verify_expected: 'en-us',
        },
      },
      {
        inventory: { targets: [PVE_WRITE_TARGET] },
        allowWrites: true,
        toolsetProfile: 'full',
        principal: ADMIN_PRINCIPAL,
      }
    );
    expect(res.ok).toBe(true);
    expect(executeGuestProvision).toBeTypeOf('function');
  });
});
