// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Unit & loopback HTTPS integration tests for SPEC-V310-PDM-GA-FEDERATION (REQ-124, REQ-125, REQ-126).

import { execFileSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as https from 'node:https';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { parseFleetInventoryContent, type FleetTarget } from '../src/config/inventory.js';
import { collectLiveFleetSnapshot } from '../src/proxmox/liveCollector.js';
import { ProxmoxRestClient, type RestFetchResponse } from '../src/proxmox/restClient.js';
import { ProxmoxSecurityError } from '../src/security/errors.js';

const NOW_MS = 1_766_000_000_000;
const GIB = 1024 * 1024 * 1024;

const PDM_TARGET: FleetTarget = {
  id: 'pdm-ga',
  name: 'PDM GA',
  kind: 'pdm',
  host: 'https://pdm.internal.example:8443',
  port: 8443,
  tokenId: 'auditor@pdm!ga',
  tokenSecretEnv: 'PDM_GA_SECRET',
  allowWrites: false,
  tags: [],
};

function jsonRes(body: unknown, status = 200): RestFetchResponse {
  return {
    status,
    ok: status >= 200 && status < 300,
    text: async () => JSON.stringify(body),
  };
}

const tempDirs: string[] = [];

afterAll(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('REQ-124, REQ-125, REQ-126: Proxmox Datacenter Manager (PDM) 1.0 GA Read-Only Federation', () => {
  it('REQ-124 & REQ-125: correlates PDM 1.0 GA remotes, nodes, QEMU/LXC workloads, storage, PBS datastores, worst Ceph health, SDN & 24h failed tasks', async () => {
    const seenUrls: string[] = [];
    const client = new ProxmoxRestClient(PDM_TARGET, 'pdm-secret-value', {
      fetchFn: async (url) => {
        seenUrls.push(url);
        if (url.endsWith('/api2/json/remotes')) {
          return jsonRes({
            data: [
              { id: 'dc-east', type: 'pve', folder: 'prod/us-east' },
              { id: 'dc-west', type: 'pbs', folder: 'prod/us-west', disable: true },
              { id: 'dc-dr', type: 'pve', status: 'offline' },
            ],
          });
        }
        if (url.endsWith('/api2/json/resources')) {
          return jsonRes({
            data: [
              {
                type: 'node',
                remote: 'dc-east',
                node: 'pve-01',
                status: 'online',
                cpu: 0.35,
                maxcpu: 32,
                mem: 16 * GIB,
                maxmem: 64 * GIB,
              },
              {
                type: 'node',
                remote: '',
                node: 'standalone-node',
                status: 'offline',
                cpu: 0,
                mem: 0,
                maxmem: 0,
              },
              {
                type: 'qemu',
                remote: 'dc-east',
                node: 'pve-01',
                vmid: 101,
                name: 'db-primary',
                status: 'running',
                lock: 'backup',
                tags: 'prod;db',
              },
              {
                type: 'lxc',
                remote: 'dc-dr',
                id: 'lxc/205',
                node: 'pve-dr-01',
                status: 'stopped',
              },
              {
                type: 'storage',
                remote: 'dc-east',
                storage: 'ceph-rbd',
                plugintype: 'rbd',
                status: 'available',
                disk: 500 * GIB,
                maxdisk: 1000 * GIB,
              },
              {
                type: 'storage',
                remote: 'dc-dr',
                name: 'nfs-archive',
                status: 'inactive',
                disk: 0,
                maxdisk: 0,
              },
              {
                type: 'pbs-datastore',
                remote: 'dc-west',
                datastore: 'main-backups',
                disk: 250 * GIB,
                maxdisk: 1000 * GIB,
                dedup: 3.2,
                last_verify_age_hours: 6,
                prune_configured: true,
                gc_last_age_days: 1,
              },
            ],
          });
        }
        if (url.endsWith('/api2/json/ceph')) {
          return jsonRes({
            data: [
              { remote: 'dc-east', health: { status: 'HEALTH_OK' } },
              { remote: 'dc-dr', status: 'HEALTH_ERR' },
              { remote: 'dc-other', status: 'HEALTH_WARN' },
              { remote: 'dc-empty', status: 'UNKNOWN' },
            ],
          });
        }
        if (url.endsWith('/api2/json/sdn')) {
          return jsonRes({
            data: [
              { remote: 'dc-east', zone: 'vxlan-prod', status: 'ok' },
              { remote: 'dc-dr', zone: 'evpn-dr', status: 'degraded' },
            ],
          });
        }
        if (url.endsWith('/api2/json/nodes/localhost/tasks')) {
          return jsonRes({
            data: [
              { status: 'OK', starttime: Math.floor(NOW_MS / 1000) - 60 },
              { status: 'WARNINGS: 1', starttime: Math.floor(NOW_MS / 1000) - 60 },
              { status: 'ERROR: remote sync failed', starttime: Math.floor(NOW_MS / 1000) - 300 },
              { status: 'ERROR: old failure', starttime: Math.floor(NOW_MS / 1000) - 200_000 },
              { status: 'ERROR: no timestamp', starttime: 0 },
            ],
          });
        }
        return jsonRes({ data: {} }, 404);
      },
    });

    const snap = await collectLiveFleetSnapshot(client, PDM_TARGET, NOW_MS);
    expect(seenUrls.some((u) => u.endsWith('/api2/json/resources'))).toBe(true);
    expect(seenUrls.some((u) => u.endsWith('/api2/json/resources/list'))).toBe(false);
    expect(snap.quorate).toBe(true);
    expect(snap.cephHealth).toBe('HEALTH_ERR');
    expect(snap.failedTaskCount).toBe(2);

    expect(snap.nodes).toEqual([
      {
        node: 'dc-east/pve-01',
        online: true,
        cpuRatio: 0.35,
        cpuCores: 32,
        memRatio: 0.25,
        ramTotalGb: 64,
        ramUsedGb: 16,
      },
      {
        node: 'standalone-node',
        online: false,
        cpuRatio: 0,
        memRatio: 0,
        ramTotalGb: 0,
        ramUsedGb: 0,
      },
    ]);

    expect(snap.workloads).toEqual([
      {
        vmid: 101,
        name: 'db-primary',
        node: 'dc-east/pve-01',
        kind: 'qemu',
        status: 'running',
        locked: true,
        tags: ['prod', 'db', 'remote:dc-east', 'folder:prod/us-east'],
      },
      {
        vmid: 205,
        name: 'lxc-205',
        node: 'dc-dr/pve-dr-01',
        kind: 'lxc',
        status: 'stopped',
        tags: ['remote:dc-dr'],
      },
    ]);

    expect(snap.storagePools).toEqual([
      {
        name: 'dc-east/ceph-rbd',
        type: 'rbd',
        usedRatio: 0.5,
        health: 'ONLINE',
        totalGb: 1000,
        usedGb: 500,
        availGb: 500,
      },
      {
        name: 'dc-dr/nfs-archive',
        type: 'storage',
        usedRatio: 0,
        health: 'INACTIVE',
      },
    ]);

    expect(snap.pbsDatastores).toEqual([
      {
        name: 'dc-west/main-backups',
        usedRatio: 0.25,
        dedupFactor: 3.2,
        lastVerifyAgeHours: 6,
        pruneConfigured: true,
        gcLastAgeDays: 1,
      },
    ]);

    expect(snap.warnings).toEqual([
      "PDM remote 'dc-west' is disabled; telemetry may be stale.",
      "PDM remote 'dc-dr' is offline.",
      "PDM SDN zone 'dc-dr/evpn-dr' reported status 'degraded'.",
    ]);
  });

  it('REQ-124 & REQ-125: falls back to /api2/json/resources/list with nested resources object, object Ceph health, HTTP 403 RBAC warning, and fails loud when all core probes fail', async () => {
    const client = new ProxmoxRestClient(PDM_TARGET, 'pdm-secret-value', {
      fetchFn: async (url) => {
        if (url.endsWith('/api2/json/remotes')) {
          return jsonRes({ data: [{ id: 'dc-1', name: 'dc-1', status: 'online' }] });
        }
        if (url.endsWith('/api2/json/resources')) {
          return jsonRes({ error: 'not found' }, 404);
        }
        if (url.endsWith('/api2/json/resources/list')) {
          return jsonRes({
            data: {
              resources: [
                {
                  type: 'datastore',
                  remote: 'dc-1',
                  name: '',
                  id: 'ds-a',
                  used: 100,
                  total: 400,
                  'dedup-factor': 1.5,
                },
                {
                  type: 'qemu',
                  remote: '',
                  id: 'qemu-no-num',
                  node: 'n1',
                  status: 'stopped',
                },
              ],
            },
          });
        }
        if (url.endsWith('/api2/json/ceph')) {
          return jsonRes({ data: { health: { status: 'HEALTH_WARN' } } });
        }
        if (url.endsWith('/api2/json/sdn')) {
          return jsonRes({ error: 'permission check failed' }, 403);
        }
        if (url.endsWith('/api2/json/resources/status')) {
          return jsonRes({ data: { failed_tasks: 3 } });
        }
        return jsonRes({ error: 'not found' }, 404);
      },
    });

    const snap = await collectLiveFleetSnapshot(client, PDM_TARGET, NOW_MS);
    // No node resources in /resources/list -> falls back cleanly to /remotes mapping
    expect(snap.nodes).toEqual([
      {
        node: 'dc-1',
        online: true,
        cpuRatio: 0,
        memRatio: 0,
        ramTotalGb: 0,
        ramUsedGb: 0,
      },
    ]);
    expect(snap.pbsDatastores[0]).toMatchObject({
      name: 'dc-1',
      usedRatio: 0.25,
      dedupFactor: 1.5,
      lastVerifyAgeHours: 99_999,
      pruneConfigured: false,
      gcLastAgeDays: 0,
    });
    expect(snap.workloads[0]).toMatchObject({
      vmid: 0,
      name: 'qemu-0',
      node: 'n1',
      tags: [],
    });
    expect(snap.cephHealth).toBe('HEALTH_WARN');
    expect(snap.failedTaskCount).toBe(3);
    expect(snap.warnings).toContain(
      'PDMAPIToken permission check failed (HTTP 403): grant Auditor/ResourceAuditor role on /resource or /folder/{path} in PDM Access Control.'
    );

    // 403 on primary /resources does NOT fall back to /resources/list; fails loud when all core probes fail
    const allFailUrls: string[] = [];
    const brokenClient = new ProxmoxRestClient(PDM_TARGET, 'pdm-secret-value', {
      fetchFn: async (url) => {
        allFailUrls.push(url);
        return jsonRes({ error: 'permission check failed' }, 403);
      },
    });
    await expect(collectLiveFleetSnapshot(brokenClient, PDM_TARGET, NOW_MS)).rejects.toThrow(
      ProxmoxSecurityError
    );
    expect(allFailUrls.some((u) => u.endsWith('/api2/json/resources/list'))).toBe(false);
  });

  it('REQ-124 & REQ-126: executes real loopback HTTPS PDM 1.0 GA handshake with PDMAPIToken and enforces fail-closed allow_writes=false', async () => {
    // REQ-126 fail-closed inventory check: PDM target cannot enable allow_writes
    expect(() =>
      parseFleetInventoryContent(
        JSON.stringify({
          targets: [
            {
              id: 'pdm-bad',
              kind: 'pdm',
              host: 'https://127.0.0.1:8443',
              token_id: 'auditor@pdm!ga',
              token_secret_env: 'PDM_TOK',
              allow_writes: true,
            },
          ],
        })
      )
    ).toThrow(/strictly read-only/i);

    // Real loopback HTTPS PDM 1.0 GA server verifying PDMAPIToken header & TLS TOFU pin
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pdm-ga-loopback-'));
    tempDirs.push(dir);
    const keyPath = path.join(dir, 'srv.key');
    const certPath = path.join(dir, 'srv.crt');
    execFileSync('openssl', [
      'req',
      '-x509',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:prime256v1',
      '-keyout',
      keyPath,
      '-out',
      certPath,
      '-days',
      '1',
      '-nodes',
      '-subj',
      '/CN=127.0.0.1',
    ]);
    const certPem = fs.readFileSync(certPath);
    const fp = new crypto.X509Certificate(certPem).fingerprint256.replaceAll(':', '').toLowerCase();
    let seenAuth = '';

    const srv = https.createServer({ key: fs.readFileSync(keyPath), cert: certPem }, (req, res) => {
      seenAuth = String(req.headers.authorization ?? '');
      if (seenAuth !== 'PDMAPIToken=auditor@pdm!ga:loopback-secret') {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      if (req.url === '/api2/json/remotes') {
        res.end(JSON.stringify({ data: [{ id: 'dc-loop', type: 'pve', folder: 'lab/local' }] }));
        return;
      }
      if (req.url === '/api2/json/resources') {
        res.end(
          JSON.stringify({
            data: [
              {
                type: 'node',
                remote: 'dc-loop',
                node: 'pve-loop-01',
                status: 'online',
                cpu: 0.12,
                maxcpu: 8,
                mem: 2 * GIB,
                maxmem: 16 * GIB,
              },
              {
                type: 'qemu',
                remote: 'dc-loop',
                node: 'pve-loop-01',
                vmid: 301,
                name: 'web-loop',
                status: 'running',
              },
            ],
          })
        );
        return;
      }
      if (req.url === '/api2/json/nodes/localhost/tasks') {
        res.end(JSON.stringify({ data: [] }));
        return;
      }
      res.end(JSON.stringify({ data: {} }));
    });

    await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve));
    const addr = srv.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;

    try {
      const target: FleetTarget = {
        id: 'pdm-loopback',
        name: 'PDM Loopback',
        kind: 'pdm',
        host: `https://127.0.0.1:${port}`,
        port,
        tokenId: 'auditor@pdm!ga',
        tokenSecretEnv: 'PDM_LOOP_TOK',
        tlsFingerprintSha256: fp,
        allowWrites: false,
        tags: [],
      };
      const client = new ProxmoxRestClient(target, 'loopback-secret', {
        urlPolicy: { allowedCidrs: ['127.0.0.1/32'] },
      });
      try {
        const snap = await collectLiveFleetSnapshot(client, target, NOW_MS);
        expect(seenAuth).toBe('PDMAPIToken=auditor@pdm!ga:loopback-secret');
        expect(snap.nodes).toHaveLength(1);
        expect(snap.nodes[0]?.node).toBe('dc-loop/pve-loop-01');
        expect(snap.workloads).toHaveLength(1);
        expect(snap.workloads[0]?.tags).toEqual(['remote:dc-loop', 'folder:lab/local']);
      } finally {
        await client.close();
      }
    } finally {
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    }
  });
});
