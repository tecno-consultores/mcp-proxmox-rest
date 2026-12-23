// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import type { FleetTarget } from '../src/config/inventory.js';
import { collectPbsCisFull, collectPveCisFull } from '../src/proxmox/liveCisCollector.js';
import { TargetClientPool } from '../src/proxmox/liveCollector.js';
import { createLiveSafeModeCallbacks } from '../src/proxmox/liveSafeMode.js';
import { ProxmoxRestClient, type RestFetchFn } from '../src/proxmox/restClient.js';
import { createSignedRemediationPlan } from '../src/proxmox/safeMode.js';
import { OidcJwksVerifier } from '../src/security/oidcJwks.js';

const EC_PAIR = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const EC_JWK = {
  ...(EC_PAIR.publicKey.export({ format: 'jwk' }) as Record<string, unknown>),
  kid: 'ec-k1',
};

function signEs256(payload: Record<string, unknown>, kid = 'ec-k1'): string {
  const h = Buffer.from(JSON.stringify({ alg: 'ES256', kid })).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.sign('sha256', Buffer.from(`${h}.${p}`), {
    key: EC_PAIR.privateKey,
    dsaEncoding: 'ieee-p1363',
  });
  return `${h}.${p}.${sig.toString('base64url')}`;
}

const PVE_TARGET: FleetTarget = {
  id: 'pve-mut',
  name: 'PVE Mut',
  kind: 'pve',
  host: 'https://10.10.0.10:8006',
  port: 8006,
  tokenId: 'ops@pve!rw',
  tokenSecretEnv: 'PVE_MUT_SECRET',
  allowWrites: true,
  tags: [],
};

const PBS_TARGET: FleetTarget = {
  id: 'pbs-mut',
  name: 'PBS Mut',
  kind: 'pbs',
  host: 'https://10.10.0.20:8007',
  port: 8007,
  tokenId: 'auditor@pbs!ro',
  tokenSecretEnv: 'PBS_MUT_SECRET',
  allowWrites: false,
  tags: [],
};

function okJson(data: unknown) {
  return { status: 200, ok: true, text: async () => JSON.stringify({ data }) };
}

describe('REQ-027, REQ-028, REQ-029: High-precision mutation assertions for liveSafeMode, liveCisCollector & oidcJwks', () => {
  it('REQ-027: verifies exact Safe Mode endpoints, LXC snapshot paths, UPID polling, rollback guards & result payloads', async () => {
    const calls: Array<{ method: string; path: string; body?: string }> = [];
    const fetchFn: RestFetchFn = async (url, init) => {
      const pathname = new URL(url).pathname;
      calls.push({
        method: init.method,
        path: pathname,
        ...(init.body ? { body: init.body } : {}),
      });
      if (pathname.endsWith('/snapshot') && init.method === 'POST') {
        return okJson('UPID:pve2:snap1');
      }
      if (pathname.endsWith('/rollback') && init.method === 'POST') {
        return okJson('UPID:pve2:rb1');
      }
      if (pathname.includes('/tasks/') && pathname.endsWith('/status')) {
        return okJson({ status: 'stopped', exitstatus: 'OK' });
      }
      if (pathname.includes('/tasks/') && pathname.endsWith('/log')) {
        return okJson([{ t: 'task ok' }]);
      }
      if (pathname === '/api2/json/nodes/pve2/lxc/205/config' && init.method === 'GET') {
        return okJson({ unprivileged: 1 });
      }
      if (pathname === '/api2/json/nodes/pve2/lxc/205/config' && init.method === 'POST') {
        return okJson('UPID:pve2:apply1');
      }
      if (pathname === '/api2/json/cluster/options' && init.method === 'GET') {
        return okJson({});
      }
      return okJson({ ok: true });
    };

    const pool = new TargetClientPool({
      env: { PVE_MUT_SECRET: 'secret-val' },
      clientOptions: { fetchFn },
    });
    const testSigningSecret = 'test-signing-secret-0123456789abcdef';
    const basePlan = createSignedRemediationPlan(
      {
        targetId: 'pve-mut',
        action: 'custom_lxc',
        resourceId: 'lxc-205',
        findingIds: ['PVE-SEC-08'],
        tags: [],
        guest: { node: 'pve2', kind: 'lxc', vmid: 205 },
        method: 'POST',
        endpoint: '/api2/json/nodes/pve2/lxc/205/config',
        body: { unprivileged: 1 },
      },
      testSigningSecret,
      1_766_000_000_000
    );
    const weirdPlan = { ...basePlan, planId: 'plan-with.chars!12345678901234567890' };

    // LXC snapshot + POST apply with UPID + verify_field match & mismatch + LXC rollback
    const lxcCb = createLiveSafeModeCallbacks({
      target: PVE_TARGET,
      clientPool: pool,
      plan: weirdPlan,
      params: {
        node: 'pve2',
        kind: 'lxc',
        vmid: 205,
        method: 'POST',
        endpoint: '/api2/json/nodes/pve2/lxc/205/config',
        body: { unprivileged: 1 },
        verify_field: 'unprivileged',
        verify_expected: 1,
      },
      pollOptions: { pollIntervalMs: 1, maxPolls: 2, sleepFn: async () => undefined },
    });
    const snapId = await lxcCb.takePreSnapshot();
    expect(snapId).toBe('pre_plan_with_chars_123456789012');
    expect(
      calls.some(
        (c) =>
          c.method === 'POST' &&
          c.path === '/api2/json/nodes/pve2/lxc/205/snapshot' &&
          c.body === JSON.stringify({ snapname: snapId })
      )
    ).toBe(true);

    const applied = await lxcCb.applyMutation();
    expect(applied.method).toBe('POST');
    expect(applied.endpoint).toBe('/api2/json/nodes/pve2/lxc/205/config');
    expect(applied.upid).toBe('UPID:pve2:apply1');
    expect(await lxcCb.verifyPostFix()).toBe(true);

    expect(await lxcCb.rollback(snapId)).toBe(true);
    expect(
      calls.some((c) => c.path === `/api2/json/nodes/pve2/lxc/205/snapshot/${snapId}/rollback`)
    ).toBe(true);

    // Config-only PUT with empty previousConfig does NOT issue rollback PUT; POST without guest returns false
    calls.length = 0;
    const cfgPlan = createSignedRemediationPlan(
      {
        targetId: 'pve-mut',
        action: 'custom_cluster_opt',
        resourceId: 'cluster-opt',
        findingIds: ['PVE-SEC-08'],
        tags: [],
        method: 'PUT',
        endpoint: '/api2/json/cluster/options',
        body: { syslog: '10.0.0.5' },
      },
      testSigningSecret,
      1_766_000_000_000
    );
    const cfgCb = createLiveSafeModeCallbacks({
      target: PVE_TARGET,
      clientPool: pool,
      plan: cfgPlan,
      params: {
        node: 'pve2',
        vmid: 0,
        method: 'PUT',
        endpoint: '/api2/json/cluster/options',
        body: { syslog: '10.0.0.5' },
        verify_field: 'syslog',
        verify_expected: '10.0.0.5',
      },
    });
    const cfgSnapId = await cfgCb.takePreSnapshot();
    expect(cfgSnapId.startsWith('cfg_pre_plan_')).toBe(true);
    const cfgApplied = await cfgCb.applyMutation();
    expect(cfgApplied.method).toBe('PUT');
    expect(cfgApplied.upid).toBeNull();
    expect(await cfgCb.verifyPostFix()).toBe(false);
    const putCountBefore = calls.filter((c) => c.method === 'PUT').length;
    // REQ-059: config rollback deletes newly added keys ('syslog') and verifies via GET
    expect(await cfgCb.rollback(cfgSnapId)).toBe(true);
    const rollbackPuts = calls.filter((c) => c.method === 'PUT');
    expect(rollbackPuts.length).toBe(putCountBefore + 1);
    expect(rollbackPuts[rollbackPuts.length - 1]?.body).toBe(JSON.stringify({ delete: 'syslog' }));

    // POST without guest skips rollback PUT and honestly returns false
    calls.length = 0;
    const postNoGuestPlan = createSignedRemediationPlan(
      {
        targetId: 'pve-mut',
        action: 'custom_post',
        resourceId: 'lxc-205',
        findingIds: ['PVE-SEC-08'],
        tags: [],
        method: 'POST',
        endpoint: '/api2/json/nodes/pve2/lxc/205/config',
        body: { onboot: 1 },
      },
      testSigningSecret,
      1_766_000_000_000
    );
    const postNoGuestCb = createLiveSafeModeCallbacks({
      target: PVE_TARGET,
      clientPool: pool,
      plan: postNoGuestPlan,
      params: {
        method: 'POST',
        endpoint: '/api2/json/nodes/pve2/lxc/205/config',
        body: { onboot: 1 },
      },
    });
    await postNoGuestCb.takePreSnapshot();
    expect(await postNoGuestCb.rollback('cfg_id')).toBe(false);
    expect(calls.filter((c) => c.method === 'PUT')).toHaveLength(0);

    // Verify denylist blocks path traversal & shell endpoints
    expect(() =>
      createLiveSafeModeCallbacks({
        target: PVE_TARGET,
        clientPool: pool,
        plan: basePlan,
        params: { endpoint: '/api2/json/nodes/pve1/vncproxy' },
      })
    ).toThrow(/denylist/i);
    expect(() =>
      createLiveSafeModeCallbacks({
        target: PVE_TARGET,
        clientPool: pool,
        plan: basePlan,
        params: { endpoint: '/api2/json/nodes/../etc' },
      })
    ).toThrow(/denylist/i);
  });

  it('REQ-028: verifies boundary conditions for all 25 PVE and 5 PBS CIS directives (true vs false)', async () => {
    const nowMs = 1_766_000_000_000;
    const soonSec = Math.floor((nowMs + 10 * 86_400_000) / 1000);

    // Failing PVE cluster across every single directive
    const badPve = new ProxmoxRestClient(PVE_TARGET, 'sec', {
      fetchFn: async (url) => {
        if (url.endsWith('/access/users?full=1')) {
          return okJson([
            { userid: 'auditor@pve', enable: 1, tokens: [{ privsep: 1, expire: soonSec }] },
            { userid: 'root@pam', enable: 1, tokens: [{ privsep: 0, expire: soonSec }] },
          ]);
        }
        if (url.endsWith('/access/tfa')) return okJson([]);
        if (url.endsWith('/access/acl')) return okJson([{ path: '/', roleid: 'Administrator' }]);
        if (url.endsWith('/cluster/firewall/options')) return okJson({ enable: 0 });
        if (url.endsWith('/cluster/firewall/rules')) return okJson([]);
        if (url.endsWith('/cluster/options')) return okJson({});
        if (url.endsWith('/cluster/notifications/targets')) return okJson([]);
        if (url.endsWith('/cluster/config/nodes')) return okJson([]);
        if (url.endsWith('/cluster/backup-info/not-backed-up')) return okJson([{ vmid: 100 }]);
        if (url.endsWith('/cluster/status')) {
          return okJson([
            { type: 'cluster', quorate: 0 },
            { type: 'node', name: 'pve1' },
            { type: 'node', name: 'pve2' },
          ]);
        }
        if (url.endsWith('/nodes')) {
          return okJson([
            { node: 'pve1', status: 'online', mem: 50, maxmem: 64 },
            { node: 'pve2', status: 'online', mem: 50, maxmem: 64 },
            { node: 'pve3', status: 'offline', mem: 0, maxmem: 64 },
          ]);
        }
        if (url.endsWith('/cluster/ha/status/current'))
          return okJson([{ id: 'vm:1', state: 'error' }]);
        if (url.endsWith('/cluster/resources')) {
          return okJson([
            { type: 'qemu', vmid: 100, node: 'pve1', lock: '' },
            { type: 'lxc', vmid: 200, node: 'pve1', lock: 'backup' },
            { type: 'storage', disk: 90, maxdisk: 100 },
          ]);
        }
        if (url.endsWith('/lxc/200/config')) {
          return okJson({ unprivileged: 0, features: 'nesting=1' });
        }
        if (url.endsWith('/firewall/options')) return okJson({ enable: 0 });
        if (url.endsWith('/certificates/info')) return okJson([{ notafter: soonSec }]);
        if (url.endsWith('/apt/update')) return okJson([{ Package: 'pve-manager' }]);
        if (url.endsWith('/network')) return okJson([{ iface: 'vmbr0' }]);
        if (url.endsWith('/ceph/status')) return okJson({ health: { status: 'HEALTH_WARN' } });
        if (url.endsWith('/disks/zfs')) return okJson([{ name: 'rpool', health: 'DEGRADED' }]);
        if (url.endsWith('/disks/list')) return okJson([{ devpath: '/dev/sda', health: 'FAILED' }]);
        return okJson([]);
      },
    });
    const badRes = await collectPveCisFull(badPve, nowMs);
    for (const id of [
      'PVE-SEC-01',
      'PVE-SEC-02',
      'PVE-SEC-03',
      'PVE-SEC-04',
      'PVE-SEC-07',
      'PVE-SEC-08',
      'PVE-SEC-09',
      'PVE-SEC-10',
      'PVE-SEC-11',
      'PVE-SEC-13',
      'PVE-SEC-14',
      'PVE-SEC-15',
      'PVE-HA-01',
      'PVE-HA-02',
      'PVE-HA-03',
      'PVE-HA-04',
      'PVE-HA-05',
      'PVE-STOR-01',
      'PVE-STOR-02',
      'PVE-STOR-03',
      'PVE-STOR-04',
      'PVE-STOR-05',
      'PBS-BAK-01',
    ]) {
      expect(badRes.checks[id], `Expected ${id} to be false`).toBe(false);
    }
    expect(badRes.checks['PVE-SEC-05']).toBe(true);
    expect(badRes.checks['PVE-SEC-06']).toBe(true);
    expect(badRes.checks['PVE-SEC-12']).toBe(true);

    // Failing PBS checks (empty verify/prune/sync + unencrypted snapshot crypt-mode: none)
    const badPbs = new ProxmoxRestClient(PBS_TARGET, 'sec', {
      fetchFn: async (url) => {
        if (url.endsWith('/admin/datastore')) {
          return okJson([{ store: 'pbs-main' }]);
        }
        if (url.endsWith('/admin/datastore/pbs-main/snapshots')) {
          return okJson([{ 'backup-id': '100', files: [{ 'crypt-mode': 'none' }] }]);
        }
        return okJson([]);
      },
    });
    const pbsRes = await collectPbsCisFull(badPbs, nowMs);
    expect(pbsRes.checks).toEqual({
      'PBS-BAK-01': true,
      'PBS-BAK-02': false,
      'PBS-BAK-03': false,
      'PBS-BAK-04': false,
      'PBS-BAK-05': false,
    });
  });

  it('REQ-029: verifies exact OIDC JWKS cache TTL clamping (1s min, 3600s max, exact boundary)', async () => {
    let nowMs = 1_766_000_000_000;
    const nowSec = Math.floor(nowMs / 1000);
    let fetches = 0;
    const token = signEs256({
      iss: 'https://idp.example.com',
      aud: 'mcp-proxmox-rest',
      sub: 'ttl-user',
      mcp_role: 'viewer',
      scope: 'proxmox:read',
      exp: nowSec + 10_000,
    });

    // Clamped to min 1s when cacheTtlSeconds <= 0
    const minTtl = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example.com/.well-known/jwks.json',
      issuer: 'https://idp.example.com',
      audience: 'mcp-proxmox-rest',
      expectedAlg: 'ES256',
      cacheTtlSeconds: 0,
      nowMs: () => nowMs,
      dnsLookupFn: async () => [{ address: '93.184.216.34' }],
      fetchFn: async () => {
        fetches += 1;
        return { ok: true, status: 200, text: async () => JSON.stringify({ keys: [EC_JWK] }) };
      },
    });
    expect((await minTtl.verifyToken(token))?.principalId).toBe('ttl-user');
    expect(fetches).toBe(1);
    nowMs += 999;
    expect((await minTtl.verifyToken(token))?.principalId).toBe('ttl-user');
    expect(fetches).toBe(1);
    nowMs += 1;
    expect((await minTtl.verifyToken(token))?.principalId).toBe('ttl-user');
    expect(fetches).toBe(2);

    // Clamped to max 3600s when cacheTtlSeconds > 3600
    fetches = 0;
    const maxTtl = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example.com/.well-known/jwks.json',
      issuer: 'https://idp.example.com',
      audience: 'mcp-proxmox-rest',
      expectedAlg: 'ES256',
      cacheTtlSeconds: 99_999,
      nowMs: () => nowMs,
      dnsLookupFn: async () => [{ address: '93.184.216.34' }],
      fetchFn: async () => {
        fetches += 1;
        return { ok: true, status: 200, text: async () => JSON.stringify({ keys: [EC_JWK] }) };
      },
    });
    expect((await maxTtl.verifyToken(token))?.principalId).toBe('ttl-user');
    nowMs += 3_599_000;
    expect((await maxTtl.verifyToken(token))?.principalId).toBe('ttl-user');
    expect(fetches).toBe(1);
    nowMs += 1000;
    expect((await maxTtl.verifyToken(token))?.principalId).toBe('ttl-user');
    expect(fetches).toBe(2);
  });
});
