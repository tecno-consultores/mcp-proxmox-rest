// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { describe, expect, it } from 'vitest';
import type { FleetTarget } from '../src/config/inventory.js';
import {
  TargetClientPool,
  collectLiveCisInput,
  collectLiveComponents,
  collectLiveFleetSnapshot,
  collectLiveTaskLogs,
} from '../src/proxmox/liveCollector.js';
import { ProxmoxRestClient, type RestFetchFn } from '../src/proxmox/restClient.js';
import { pollUpidTask } from '../src/proxmox/upidPoller.js';
import { EXIT_TRANSPORT, ProxmoxSecurityError } from '../src/security/errors.js';

const PVE_TARGET: FleetTarget = {
  id: 'pve-01',
  name: 'PVE 01',
  kind: 'pve',
  host: 'https://10.10.0.10:8006',
  port: 8006,
  tokenId: 'auditor@pve!ro',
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
  tokenId: 'auditor@pbs!ro',
  tokenSecretEnv: 'PBS_01_SECRET',
  allowWrites: false,
  tags: ['backup'],
};

function okJson(data: unknown) {
  return { status: 200, ok: true, text: async () => JSON.stringify(data) };
}

describe('REQ-021 & REQ-022: REST writes, bounded UPID poller & live PVE/PBS collector', () => {
  it('REQ-021: executes authenticated POST/DELETE JSON requests and exposes target metadata', async () => {
    const calls: Array<{
      method: string;
      url: string;
      headers: Readonly<Record<string, string>>;
      body?: string;
    }> = [];
    const fetchFn: RestFetchFn = async (url, init) => {
      calls.push({
        method: init.method,
        url,
        headers: init.headers,
        ...(init.body !== undefined ? { body: init.body } : {}),
      });
      return okJson({ data: 'UPID:pve1:00001:snap' });
    };
    const client = new ProxmoxRestClient(PVE_TARGET, 'pve-secret-value', { fetchFn });
    expect(client.getTarget().id).toBe('pve-01');

    const postRes = await client.postJson('/api2/json/nodes/pve1/qemu/101/snapshot', {
      snapname: 'pre-fix',
    });
    expect(postRes).toEqual({ data: 'UPID:pve1:00001:snap' });
    expect(calls[0]).toEqual({
      method: 'POST',
      url: 'https://10.10.0.10:8006/api2/json/nodes/pve1/qemu/101/snapshot',
      headers: {
        Authorization: 'PVEAPIToken=auditor@pve!ro=pve-secret-value',
        Accept: 'application/json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ snapname: 'pre-fix' }),
    });

    await client.deleteJson('/api2/json/nodes/pve1/qemu/101/snapshot/pre-fix');
    expect(calls[1]!.method).toBe('DELETE');
    expect(calls[1]!.headers['Content-Type']).toBeUndefined();
    expect(calls[1]!.body).toBeUndefined();
  });

  it('REQ-021: polls UPID tasks until stopped, redacts logs, and fails closed on errors/timeout', async () => {
    let statusCalls = 0;
    const sleeps: number[] = [];
    const seenUrls: string[] = [];
    const fetchFn: RestFetchFn = async (url) => {
      seenUrls.push(url);
      if (url.includes('/status')) {
        statusCalls += 1;
        return okJson({
          data: statusCalls < 2 ? { status: 'running' } : { status: 'stopped', exitstatus: 'OK' },
        });
      }
      return okJson({
        data: [
          { n: 1, t: 'Starting task with PVEAPIToken=root@pam!a=secret-val' },
          { n: 2, t: 12345 },
          { n: 3, t: 'TASK OK' },
        ],
      });
    };
    const client = new ProxmoxRestClient(PVE_TARGET, 'tok', { fetchFn });
    const result = await pollUpidTask(client, 'pve1', 'UPID:pve1:1:ok', {
      maxPolls: 5,
      pollIntervalMs: 25,
      logLimit: 20,
      sleepFn: async (ms) => {
        sleeps.push(ms);
      },
    });
    expect(result).toEqual({
      upid: 'UPID:pve1:1:ok',
      node: 'pve1',
      status: 'stopped',
      exitstatus: 'OK',
      outcome: 'ok',
      warnings: [],
      polls: 2,
      logs: ['Starting task with [REDACTED]', 'TASK OK'],
    });
    expect(sleeps).toEqual([25]);
    expect(seenUrls).toContain(
      'https://10.10.0.10:8006/api2/json/nodes/pve1/tasks/UPID%3Apve1%3A1%3Aok/log?limit=20'
    );

    // Log limit clamping: default 50, >100 -> 100, <1 -> 1; failing log returns []
    const logUrls: string[] = [];
    const instantClient = new ProxmoxRestClient(PVE_TARGET, 'tok', {
      fetchFn: async (url) => {
        logUrls.push(url);
        if (url.includes('/status')) {
          return okJson({ data: { status: 'stopped', exitstatus: 'OK' } });
        }
        return url.includes('limit=100')
          ? { status: 500, ok: false, text: async () => 'log fail' }
          : okJson({ data: null });
      },
    });
    const defRes = await pollUpidTask(instantClient, 'pve1', 'UPID:pve1:d');
    expect(defRes.polls).toBe(1);
    expect(defRes.logs).toEqual([]);
    expect(logUrls[1]).toContain('/log?limit=50');

    const highLim = await pollUpidTask(instantClient, 'pve1', 'UPID:pve1:h', { logLimit: 500 });
    expect(highLim.logs).toEqual([]);
    expect(logUrls[3]).toContain('/log?limit=100');

    await pollUpidTask(instantClient, 'pve1', 'UPID:pve1:l', { logLimit: 0 });
    expect(logUrls[5]).toContain('/log?limit=1');

    // Non-OK exitstatus fails closed with TRANSPORT_ERROR
    const failClient = new ProxmoxRestClient(PVE_TARGET, 'tok', {
      fetchFn: async (url) =>
        url.includes('/status')
          ? okJson({ data: { status: 'stopped', exitstatus: 'disk full Bearer secret-tok' } })
          : { status: 500, ok: false, text: async () => 'log unavailable' },
    });
    try {
      await pollUpidTask(failClient, 'pve1', 'UPID:pve1:2:err', {
        sleepFn: async () => undefined,
      });
      expect.fail('Expected non-OK exitstatus error');
    } catch (err) {
      const sec = err as ProxmoxSecurityError;
      expect(sec.code).toBe('TRANSPORT_ERROR');
      expect(sec.exitCode).toBe(EXIT_TRANSPORT);
      expect(sec.message).toContain('[REDACTED]');
    }

    // Missing exitstatus defaults to UNKNOWN and fails closed
    const unknownExitClient = new ProxmoxRestClient(PVE_TARGET, 'tok', {
      fetchFn: async (url) =>
        url.includes('/status') ? okJson({ data: { status: 'stopped' } }) : okJson({ data: null }),
    });
    await expect(
      pollUpidTask(unknownExitClient, 'pve1', 'UPID:pve1:3:unk', {
        sleepFn: async () => undefined,
      })
    ).rejects.toThrowError(/exitstatus 'UNKNOWN'/);

    // Bounded timeout after maxPolls fails closed with exact sleep count (maxPolls - 1) & TRANSPORT_ERROR
    const timeoutSleeps: number[] = [];
    const hangingClient = new ProxmoxRestClient(PVE_TARGET, 'tok', {
      fetchFn: async () => okJson(null),
    });
    try {
      await pollUpidTask(hangingClient, 'pve1', 'UPID:pve1:4:timeout', {
        maxPolls: 2,
        pollIntervalMs: 7,
        sleepFn: async (ms) => {
          timeoutSleeps.push(ms);
        },
      });
      expect.fail('Expected timeout error');
    } catch (err) {
      const sec = err as ProxmoxSecurityError;
      expect(sec.code).toBe('UPID_TIMEOUT');
      expect(sec.exitCode).toBe(EXIT_TRANSPORT);
      expect(sec.message).toContain('timed out');
    }
    expect(timeoutSleeps).toEqual([7]);
  });

  it('REQ-022: collects live PVE & PBS fleet snapshots, CIS checks (403 FAIL_CLOSED), versions & task logs', async () => {
    const nowMs = 1_766_000_000_000;
    const requestedUrls: string[] = [];
    const pveFetch: RestFetchFn = async (url) => {
      requestedUrls.push(url);
      if (url.endsWith('/cluster/status')) {
        return okJson({ data: [{ type: 'cluster', quorate: 1 }] });
      }
      if (url.endsWith('/nodes')) {
        return okJson({
          data: [
            {
              node: 'pve1',
              status: 'online',
              cpu: 0.35,
              mem: 16 * 1024 ** 3,
              maxmem: 64 * 1024 ** 3,
            },
            {
              status: 'offline',
              cpu: Number.NaN,
              mem: 0,
              maxmem: 0,
            },
          ],
        });
      }
      if (url.endsWith('/cluster/resources')) {
        return okJson({
          data: [
            {
              type: 'storage',
              storage: 'local-zfs',
              plugintype: 'zfspool',
              disk: 20,
              maxdisk: 100,
              status: 'available',
            },
            { type: 'storage', id: 'nfs-1', disk: 50, maxdisk: 100, status: 'degraded' },
            { type: 'storage', disk: 0, maxdisk: 0 },
            {
              type: 'qemu',
              vmid: 101,
              name: 'web-01',
              node: 'pve1',
              status: 'running',
              tags: ' prod ; ; managed-by:opentofu ',
            },
            { type: 'lxc', vmid: 201, status: 'stopped', tags: '   ' },
            { type: 'qemu', vmid: 301, node: 'pve1', status: 'stopped', tags: 123 },
          ],
        });
      }
      if (url.endsWith('/cluster/firewall/options')) {
        return okJson({ data: { enable: 1 } });
      }
      if (url.endsWith('/cluster/firewall/rules')) {
        return okJson({
          data: [
            { enable: 1, action: 'ACCEPT', source: '10.0.0.0/24', dport: '8006' },
            { enable: 0, action: 'REJECT', source: '0.0.0.0/0', dport: '22' },
            { enable: 1, action: 'INVALID' },
          ],
        });
      }
      if (url.endsWith('/cluster/tasks')) {
        return okJson({ data: [{ status: 'OK' }, { status: 'ERROR: backup failed' }] });
      }
      if (url.endsWith('/access/users?full=1')) {
        return { status: 403, ok: false, text: async () => 'Forbidden' };
      }
      if (url.endsWith('/nodes/pve1/certificates/info')) {
        return okJson({ data: [{ notafter: Math.floor((nowMs + 90 * 86_400_000) / 1000) }] });
      }
      if (url.endsWith('/access/tfa')) {
        return okJson({ data: [{ userid: 'admin@pam' }] });
      }
      if (url.endsWith('/version')) {
        return okJson({ data: { version: '8.3.0' } });
      }
      if (url.includes('/tasks/UPID%3Apve1%3A1/log')) {
        return okJson({ data: [{ t: 'Done Bearer topsecret-abc' }, { t: '' }] });
      }
      if (url.includes('/tasks?limit=')) {
        return okJson({ data: [{ upid: 'UPID:pve1:1', status: 'OK' }] });
      }
      return okJson({ data: [] });
    };

    const pool = new TargetClientPool({
      env: { PVE_01_SECRET: 'pve-secret', PBS_01_SECRET: 'pbs-secret' },
      clientOptions: { fetchFn: pveFetch },
    });
    expect(pool.getCircuitState('pve-01')).toBe('CLOSED');
    const pveClient = pool.getClient(PVE_TARGET);
    expect(pool.getClient(PVE_TARGET)).toBe(pveClient);
    expect(pool.getCircuitState('pve-01')).toBe('CLOSED');

    const snap = await collectLiveFleetSnapshot(pveClient, PVE_TARGET, nowMs);
    expect(snap.quorate).toBe(true);
    expect(snap.nodes).toEqual([
      {
        node: 'pve1',
        online: true,
        cpuRatio: 0.35,
        memRatio: 0.25,
        ramTotalGb: 64,
        ramUsedGb: 16,
        certNotAfterEpochMs: nowMs + 90 * 86_400_000,
      },
      {
        node: 'unknown',
        online: false,
        cpuRatio: 0,
        memRatio: 0,
        ramTotalGb: 0,
        ramUsedGb: 0,
        certNotAfterEpochMs: 0,
      },
    ]);
    expect(snap.storagePools).toEqual([
      {
        name: 'local-zfs',
        type: 'zfspool',
        usedRatio: 0.2,
        health: 'ONLINE',
        totalGb: 0,
        usedGb: 0,
        availGb: 0,
      },
      {
        name: 'nfs-1',
        type: 'storage',
        usedRatio: 0.5,
        health: 'DEGRADED',
        totalGb: 0,
        usedGb: 0,
        availGb: 0,
      },
      { name: 'storage', type: 'storage', usedRatio: 0, health: 'UNKNOWN' },
    ]);
    expect(snap.workloads).toEqual([
      {
        vmid: 101,
        name: 'web-01',
        node: 'pve1',
        kind: 'qemu',
        status: 'running',
        guestAgentEnabled: false,
        tags: ['prod', 'managed-by:opentofu'],
      },
      {
        vmid: 201,
        name: 'lxc-201',
        node: 'unknown',
        kind: 'lxc',
        status: 'stopped',
        tags: [],
      },
      {
        vmid: 301,
        name: 'qemu-301',
        node: 'pve1',
        kind: 'qemu',
        status: 'stopped',
        guestAgentEnabled: false,
        tags: [],
      },
    ]);
    expect(snap.datacenterFirewallEnabled).toBe(true);
    expect(snap.firewallRules).toEqual([
      {
        scope: 'datacenter',
        enabled: true,
        direction: 'in',
        action: 'ACCEPT',
        source: '10.0.0.0/24',
        dport: '8006',
      },
      {
        scope: 'datacenter',
        enabled: false,
        direction: 'in',
        action: 'REJECT',
        source: '0.0.0.0/0',
        dport: '22',
      },
      {
        scope: 'datacenter',
        enabled: true,
        direction: 'in',
        action: 'DROP',
        source: '0.0.0.0/0',
        dport: '',
      },
    ]);
    expect(snap.failedTaskCount).toBe(1);

    const cis = await collectLiveCisInput(pveClient, PVE_TARGET);
    expect(cis.forbiddenEndpoints).toEqual(['access_tokens', 'access_users']);
    expect(cis.checks['PVE-SEC-04']).toBe(true);
    expect(cis.checks['PVE-SEC-03']).toBe(true);
    expect(cis.checks['PVE-HA-01']).toBe(true);

    const comps = await collectLiveComponents(pveClient, PVE_TARGET);
    expect(comps).toEqual([{ component: 'pve-manager', version: '8.3.0' }]);

    const logsOnly = await collectLiveTaskLogs(pveClient, PVE_TARGET, { node: 'pve1', limit: 150 });
    expect(logsOnly).toEqual({
      node: 'pve1',
      tasks: [{ upid: 'UPID:pve1:1', status: 'OK' }],
    });
    expect(requestedUrls).toContain('https://10.10.0.10:8006/api2/json/nodes/pve1/tasks?limit=100');

    const logsWithUpid = await collectLiveTaskLogs(pveClient, PVE_TARGET, {
      limit: 10,
      upid: 'UPID:pve1:1',
    });
    expect(logsWithUpid.node).toBe('pve1');
    expect(logsWithUpid.upidLogs).toEqual(['Done [REDACTED]']);
    expect(requestedUrls).toContain(
      'https://10.10.0.10:8006/api2/json/nodes/pve1/tasks/UPID%3Apve1%3A1/log?limit=10'
    );

    // PBS collector + defaults + 403 FAIL_CLOSED + non-403 HTTP 500 + circuit OPEN state
    const pbsFetch: RestFetchFn = async (url) => {
      if (url.endsWith('/status/datastore-usage')) {
        return okJson({
          data: [
            {
              store: 'pbs-main',
              used: 400,
              total: 1000,
              'gc-status': { 'index-data-bytes': 1000, 'disk-bytes': 400 },
            },
            {
              used: 0,
              total: 0,
              'prune-configured': false,
            },
          ],
        });
      }
      if (url.endsWith('/admin/verify')) {
        return okJson({
          data: [
            {
              store: 'pbs-main',
              'last-run-endtime': Math.floor((nowMs - 12 * 3_600_000) / 1000),
            },
          ],
        });
      }
      if (url.endsWith('/admin/prune')) {
        return okJson({ data: [{ store: 'pbs-main' }] });
      }
      if (url.endsWith('/admin/datastore/pbs-main/gc')) {
        return okJson({
          data: { 'last-run-endtime': Math.floor((nowMs - 3 * 86_400_000) / 1000) },
        });
      }
      if (url.endsWith('/nodes/localhost/tasks')) {
        return okJson({ data: [{ status: 'OK' }] });
      }
      if (url.endsWith('/admin/datastore')) {
        return { status: 403, ok: false, text: async () => 'Forbidden' };
      }
      if (url.endsWith('/version')) {
        return okJson({ data: { version: '3.2.7' } });
      }
      return okJson({ data: [] });
    };
    const pbsClient = new ProxmoxRestClient(PBS_TARGET, 'pbs-sec', { fetchFn: pbsFetch });
    const pbsSnap = await collectLiveFleetSnapshot(pbsClient, PBS_TARGET, nowMs);
    expect(pbsSnap.quorate).toBe(true);
    expect(pbsSnap.datacenterFirewallEnabled).toBe(true);
    expect(pbsSnap.pbsDatastores).toEqual([
      {
        name: 'pbs-main',
        usedRatio: 0.4,
        dedupFactor: 2.5,
        lastVerifyAgeHours: 12,
        pruneConfigured: true,
        gcLastAgeDays: 3,
      },
      {
        name: 'datastore',
        usedRatio: 0,
        dedupFactor: 1,
        lastVerifyAgeHours: 99_999,
        pruneConfigured: false,
        gcLastAgeDays: 0,
      },
    ]);

    const pbsCis403 = await collectLiveCisInput(pbsClient, PBS_TARGET);
    expect(pbsCis403.forbiddenEndpoints).toEqual(['pbs_coverage']);

    const pbsOkClient = new ProxmoxRestClient(PBS_TARGET, 'pbs-sec', {
      fetchFn: async (url) =>
        url.endsWith('/admin/datastore')
          ? okJson({ data: [{ name: 'pbs-main' }] })
          : { status: 500, ok: false, text: async () => 'err' },
    });
    const pbsCisOk = await collectLiveCisInput(pbsOkClient, PBS_TARGET);
    expect(pbsCisOk.checks['PBS-BAK-01']).toBe(true);
    // Repeated 500s open circuit breaker so subsequent snapshot encryption probe fails closed (REQ-054, REQ-116)
    expect(pbsCisOk.circuitOpenEndpoints).toEqual(['pbs_encryption']);
    expect(await collectLiveComponents(pbsOkClient, PBS_TARGET)).toEqual([]);
    expect(await collectLiveComponents(pbsClient, PBS_TARGET)).toEqual([
      { component: 'proxmox-backup-server', version: '3.2.7' },
    ]);

    const pbsTasks = await collectLiveTaskLogs(pbsClient, PBS_TARGET);
    expect(pbsTasks.node).toBe('localhost');

    // Non-quorate cluster (quorate: 0), empty cluster status, single-node fallback, non-403 CIS error & circuit OPEN
    const degradedClusterClient = new ProxmoxRestClient(PVE_TARGET, 'tok', {
      fetchFn: async (url) => {
        if (url.endsWith('/cluster/status')) {
          return okJson({ data: [{ type: 'cluster', quorate: 0 }] });
        }
        return { status: 500, ok: false, text: async () => 'Internal Server Error' };
      },
    });
    const degSnap = await collectLiveFleetSnapshot(degradedClusterClient, PVE_TARGET);
    expect(degSnap.quorate).toBe(false);
    expect(degSnap.nodes).toEqual([]);
    const degCis = await collectLiveCisInput(degradedClusterClient, PVE_TARGET);
    // REQ-054 & REQ-116: CIRCUIT_OPEN explicitly surfaces endpoints as FAIL_CLOSED in circuitOpenEndpoints
    expect(degCis.circuitOpenEndpoints).toContain('access_tokens');
    expect(degCis.circuitOpenEndpoints?.length).toBeGreaterThanOrEqual(18);

    const singleNodeClient = new ProxmoxRestClient(PVE_TARGET, 'tok', {
      fetchFn: async (url) => {
        if (url.endsWith('/cluster/status')) {
          return okJson({ data: [{ type: 'node', name: 'pve-solo' }] });
        }
        if (url.endsWith('/version')) {
          return okJson({ data: { version: '' } });
        }
        return okJson({ data: [] });
      },
    });
    const soloSnap = await collectLiveFleetSnapshot(singleNodeClient, PVE_TARGET);
    expect(soloSnap.quorate).toBe(true);
    expect(await collectLiveComponents(singleNodeClient, PVE_TARGET)).toEqual([]);

    const emptyClusterClient = new ProxmoxRestClient(PVE_TARGET, 'tok', {
      fetchFn: async () => okJson({ data: [] }),
    });
    expect((await collectLiveFleetSnapshot(emptyClusterClient, PVE_TARGET)).quorate).toBe(false);

    // Pool circuit state reflects OPEN after consecutive transport failures
    const failingPool = new TargetClientPool({
      env: { PVE_01_SECRET: 'pve-sec' },
      clientOptions: {
        fetchFn: async () => ({ status: 503, ok: false, text: async () => 'down' }),
      },
    });
    const fClient = failingPool.getClient(PVE_TARGET);
    for (let i = 0; i < 3; i += 1) {
      await expect(fClient.getJson('/api2/json/version')).rejects.toThrow();
    }
    expect(failingPool.getCircuitState('pve-01')).toBe('OPEN');
  });
});
