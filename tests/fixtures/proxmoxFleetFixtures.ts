// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Sanitized Proxmox VE 8.3 / PBS 3.2 / PDM 0.1 REST API parity fixtures (QA-MOCK-PARITY-01).

import type { RestFetchFn, RestFetchResponse } from '../../src/proxmox/restClient.js';

function jsonRes(body: unknown, status = 200): RestFetchResponse {
  return {
    status,
    ok: status >= 200 && status < 300,
    text: async () => JSON.stringify(body),
  };
}

export function createSanitizedPve83Fetch(nowMs: number): RestFetchFn {
  const futureEpochSec = Math.floor((nowMs + 120 * 86_400_000) / 1000);
  const oldSnapSec = Math.floor((nowMs - 10 * 86_400_000) / 1000);
  return async (url) => {
    if (url.endsWith('/cluster/status')) {
      return jsonRes({
        data: [
          { type: 'cluster', name: 'pve-prod', quorate: 1 },
          { type: 'node', name: 'pve1', online: 1 },
          { type: 'node', name: 'pve2', online: 1 },
          { type: 'node', name: 'pve3', online: 1 },
        ],
      });
    }
    if (url.endsWith('/nodes')) {
      return jsonRes({
        data: [
          {
            node: 'pve1',
            status: 'online',
            cpu: 0.25,
            mem: 16 * 1024 ** 3,
            maxmem: 64 * 1024 ** 3,
          },
          { node: 'pve2', status: 'online', cpu: 0.2, mem: 16 * 1024 ** 3, maxmem: 64 * 1024 ** 3 },
          {
            node: 'pve3',
            status: 'online',
            cpu: 0.15,
            mem: 16 * 1024 ** 3,
            maxmem: 64 * 1024 ** 3,
          },
        ],
      });
    }
    if (url.endsWith('/cluster/resources')) {
      return jsonRes({
        data: [
          {
            type: 'storage',
            storage: 'ceph-vm',
            plugintype: 'rbd',
            disk: 300,
            maxdisk: 1000,
            status: 'available',
          },
          {
            type: 'qemu',
            vmid: 101,
            name: 'app-01',
            node: 'pve1',
            status: 'running',
            tags: 'prod',
          },
          {
            type: 'lxc',
            vmid: 201,
            name: 'proxy-01',
            node: 'pve1',
            status: 'running',
            unprivileged: 1,
            features: '',
          },
        ],
      });
    }
    if (url.endsWith('/access/users')) {
      return jsonRes({
        data: [
          {
            userid: 'auditor@pve',
            enable: 1,
            tokens: [{ tokenid: 'mcp-ro', privsep: 1, expire: futureEpochSec }],
          },
        ],
      });
    }
    if (url.endsWith('/access/tfa')) {
      return jsonRes({ data: [{ userid: 'admin@pam' }] });
    }
    if (url.endsWith('/access/acl')) {
      return jsonRes({ data: [{ path: '/vms', roleid: 'PVEAuditor', ugid: 'auditor@pve' }] });
    }
    if (url.endsWith('/cluster/firewall/options')) {
      return jsonRes({ data: { enable: 1 } });
    }
    if (url.endsWith('/cluster/firewall/rules')) {
      return jsonRes({
        data: [{ enable: 1, action: 'ACCEPT', source: '10.10.0.0/24', dport: '8006' }],
      });
    }
    if (url.endsWith('/cluster/options')) {
      return jsonRes({ data: { syslog: '10.10.0.50:514' } });
    }
    if (url.endsWith('/cluster/ha/status/current')) {
      return jsonRes({ data: [{ id: 'vm:101', state: 'started' }] });
    }
    if (url.endsWith('/cluster/tasks')) {
      return jsonRes({ data: [{ status: 'OK' }] });
    }
    if (url.endsWith('/certificates/info')) {
      return jsonRes({ data: [{ filename: 'pve-ssl.pem', notafter: futureEpochSec }] });
    }
    if (url.endsWith('/apt/update')) {
      return jsonRes({ data: [] });
    }
    if (url.endsWith('/apt/versions')) {
      return jsonRes({
        data: [
          { Package: 'pve-manager', Version: '8.2.2' },
          { Package: 'pve-qemu-kvm', Version: '9.0.0-1' },
          { Package: 'qemu-server', Version: '8.2.1' },
          { Package: 'ceph-common', Version: '18.2.2' },
          { Package: 'unrelated-pkg', Version: '1.0.0' },
        ],
      });
    }
    if (url.endsWith('/network')) {
      return jsonRes({ data: [{ iface: 'vmbr0' }, { iface: 'vmbr1' }] });
    }
    if (url.endsWith('/ceph/status')) {
      return jsonRes({ data: { health: { status: 'HEALTH_OK' } } });
    }
    if (url.endsWith('/disks/zfs')) {
      return jsonRes({ data: [{ name: 'rpool', health: 'ONLINE' }] });
    }
    if (url.endsWith('/disks/list')) {
      return jsonRes({
        data: [
          { devpath: '/dev/nvme0n1', health: 'PASSED', wearout: 12, used: 'ZFS' },
          { devpath: '/dev/sdb', health: 'PASSED', used: '', orphan: true },
        ],
      });
    }
    if (url.endsWith('/qemu/101/snapshot')) {
      return jsonRes({
        data: [{ name: 'pre-upgrade', snaptime: oldSnapSec }, { name: 'current' }],
      });
    }
    if (url.endsWith('/version')) {
      return jsonRes({ data: { version: '8.3.0' } });
    }
    return jsonRes({ data: [] });
  };
}

export function createSanitizedPbs32Fetch(nowMs: number): RestFetchFn {
  const recentBackupSec = Math.floor((nowMs - 4 * 3_600_000) / 1000);
  return async (url) => {
    if (url.endsWith('/admin/datastore')) {
      return jsonRes({ data: [{ name: 'pbs-main' }] });
    }
    if (url.endsWith('/status/datastore-usage')) {
      return jsonRes({
        data: [
          {
            store: 'pbs-main',
            used: 350,
            total: 1000,
            'dedup-factor': 3.2,
            'last-verify-age-hours': 6,
            'prune-configured': true,
            'gc-last-age-days': 2,
            encrypted: true,
          },
        ],
      });
    }
    if (url.endsWith('/admin/datastore/pbs-main/snapshots')) {
      return jsonRes({
        data: [
          { 'backup-id': '101', 'backup-time': recentBackupSec, verification: { state: 'ok' } },
          { 'backup-id': 'invalid', 'backup-time': recentBackupSec },
        ],
      });
    }
    if (url.endsWith('/config/verify')) {
      return jsonRes({ data: [{ id: 'verify-daily' }] });
    }
    if (url.endsWith('/config/prune')) {
      return jsonRes({ data: [{ id: 'prune-weekly' }] });
    }
    if (url.endsWith('/config/sync')) {
      return jsonRes({ data: [{ id: 'sync-offsite' }] });
    }
    if (url.endsWith('/nodes/localhost/tasks')) {
      return jsonRes({ data: [{ status: 'OK' }] });
    }
    if (url.endsWith('/version')) {
      return jsonRes({ data: { version: '3.2.9' } });
    }
    return jsonRes({ data: [] });
  };
}
