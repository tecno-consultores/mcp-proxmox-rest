// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { describe, expect, it } from 'vitest';
import type { FleetTarget } from '../src/config/inventory.js';
import {
  collectLiveCisInput,
  collectLiveComponents,
  collectLiveFleetSnapshot,
} from '../src/proxmox/liveCollector.js';
import { ProxmoxRestClient } from '../src/proxmox/restClient.js';
import { evaluateCisAudit } from '../src/services/cisAudit.js';
import {
  OFFLINE_CVE_CATALOG,
  checkFleetCves,
  isVersionLessThan,
} from '../src/services/cveMatcher.js';
import { analyzeNetworkAndFirewall, analyzeWorkloads } from '../src/services/diagnostics.js';
import { generateRemediationBundle } from '../src/services/remediationExport.js';
import { createPbsReplayFetch, createPveReplayFetch } from './fixtures/replayFetch.js';

const PVE_TARGET: FleetTarget = {
  id: 'pve-real',
  name: 'PVE 8.3 Replay',
  kind: 'pve',
  host: 'https://10.200.0.11:8006',
  port: 8006,
  tokenId: 'auditor@pve!ro',
  tokenSecretEnv: 'PVE_SECRET',
  allowWrites: false,
  tags: ['prod'],
};

const PBS_TARGET: FleetTarget = {
  id: 'pbs-real',
  name: 'PBS 3.2 Replay',
  kind: 'pbs',
  host: 'https://10.200.0.21:8007',
  port: 8007,
  tokenId: 'auditor@pbs!ro',
  tokenSecretEnv: 'PBS_SECRET',
  allowWrites: false,
  tags: ['backup'],
};

describe('Wave C (REQ-070..REQ-072): Real PVE 8.3 / PBS 3.2 API Parity & Strict Replay', () => {
  it('REQ-070: strict replay returns HTTP 404 for uncaptured paths or missing query params', async () => {
    const fetchFn = createPveReplayFetch(1_766_000_000_000);
    // /access/users without ?full=1 is NOT captured and MUST return 404 (no catch-all 200)
    const missingQuery = await fetchFn('https://10.200.0.11:8006/api2/json/access/users', {
      method: 'GET',
      headers: {},
      signal: AbortSignal.timeout(1000),
    });
    expect(missingQuery.status).toBe(404);

    const exact = await fetchFn('https://10.200.0.11:8006/api2/json/access/users?full=1', {
      method: 'GET',
      headers: {},
      signal: AbortSignal.timeout(1000),
    });
    expect(exact.status).toBe(200);
  });

  it('REQ-071: evaluates hardened PVE 8.3 and PBS 3.2 real-schema captures to 100% score with cross-product NOT_APPLICABLE', async () => {
    const nowMs = 1_766_000_000_000;
    const pveClient = new ProxmoxRestClient(PVE_TARGET, 'tok', {
      fetchFn: createPveReplayFetch(nowMs),
    });
    const pveCleanClient = new ProxmoxRestClient(PVE_TARGET, 'tok', {
      fetchFn: createPveReplayFetch(nowMs, {
        '/api2/json/nodes/pve-node-1/qemu/101/snapshot': {
          status: 200,
          body: { data: [{ name: 'current' }] },
        },
        '/api2/json/nodes/pve-node-1/disks/list': {
          status: 200,
          body: {
            data: [{ devpath: '/dev/nvme0n1', health: 'PASSED', wearout: 12, used: 'ZFS' }],
          },
        },
      }),
    });
    const pbsClient = new ProxmoxRestClient(PBS_TARGET, 'tok', {
      fetchFn: createPbsReplayFetch(nowMs),
    });

    // Default capture has a 10d stale snapshot + orphan /dev/sdb -> PVE-STOR-05 honestly reports FAIL (REQ-116)
    const pveDefaultReport = evaluateCisAudit(
      await collectLiveCisInput(pveClient, PVE_TARGET, nowMs)
    );
    expect(pveDefaultReport.failed).toBe(1);
    expect(pveDefaultReport.results.find((r) => r.status === 'FAIL')?.id).toBe('PVE-STOR-05');
    expect(pveDefaultReport.failClosed).toBe(0);

    // Clean hardened PVE applies 26 directives (25 PVE-* + PBS-BAK-01 via /cluster/backup-info/not-backed-up); PBS-BAK-02..05 are NOT_APPLICABLE
    const pveCisInput = await collectLiveCisInput(pveCleanClient, PVE_TARGET, nowMs);
    const pveReport = evaluateCisAudit(pveCisInput);
    expect(pveReport.failed).toBe(0);
    expect(pveReport.failClosed).toBe(0);
    expect(pveReport.scorePercent).toBe(100);
    expect(pveReport.results.filter((r) => r.status === 'NOT_APPLICABLE').length).toBe(4);

    const pbsCisInput = await collectLiveCisInput(pbsClient, PBS_TARGET, nowMs);
    const pbsReport = evaluateCisAudit(pbsCisInput);
    // PBS applies 5 PBS-BAK-* directives; 25 PVE-* are NOT_APPLICABLE -> 100% score!
    expect(pbsReport.failed).toBe(0);
    expect(pbsReport.failClosed).toBe(0);
    expect(pbsReport.scorePercent).toBe(100);
    expect(pbsReport.results.filter((r) => r.status === 'NOT_APPLICABLE').length).toBe(25);
  });

  it('REQ-071: reads real PVE guest configs, real cert notafter, SMART OK/UNKNOWN/N/A, shared storage dedup & PBS real gc/verify/prune/crypt-mode', async () => {
    const nowMs = 1_766_000_000_000;
    const pveClient = new ProxmoxRestClient(PVE_TARGET, 'tok', {
      fetchFn: createPveReplayFetch(nowMs),
    });
    const pveSnap = await collectLiveFleetSnapshot(pveClient, PVE_TARGET, nowMs);

    // Real certNotAfterEpochMs from /nodes/{n}/certificates/info (120 days ahead, NOT hardcoded 90 days!)
    const expectedCertMs = (Math.floor(nowMs / 1000) + 120 * 86_400) * 1000;
    expect(pveSnap.nodes[0]?.certNotAfterEpochMs).toBe(expectedCertMs);

    // Shared storage 'ceph-vm' across 3 nodes deduplicated to 1 pool
    expect(pveSnap.storagePools).toHaveLength(1);
    expect(pveSnap.storagePools[0]?.name).toBe('ceph-vm');

    // SMART PASSED, OK, UNKNOWN all do NOT false-positive as smartPassed=false; 'N/A' wearout omitted; unused disk has used===''
    expect(pveSnap.disks.every((d) => d.smartPassed)).toBe(true);
    expect(pveSnap.disks.find((d) => d.device === '/dev/sda')?.wearoutPercent).toBeUndefined();
    expect(pveSnap.disks.find((d) => d.device === '/dev/sdb')?.orphan).toBe(true);

    // Per-guest /config populated unprivileged & guestAgentEnabled
    const lxc = pveSnap.workloads.find((w) => w.vmid === 201);
    const vm = pveSnap.workloads.find((w) => w.vmid === 101);
    expect(lxc?.unprivileged).toBe(true);
    expect(vm?.guestAgentEnabled).toBe(true);

    // Real PBS gc-status dedupFactor (1120GB / 350GB = 3.2), verify age 6h, gc age 2d, newest backup wins (4h verified=true over 48h failed)
    const pbsClient = new ProxmoxRestClient(PBS_TARGET, 'tok', {
      fetchFn: createPbsReplayFetch(nowMs),
    });
    const pbsSnap = await collectLiveFleetSnapshot(pbsClient, PBS_TARGET, nowMs);
    expect(pbsSnap.pbsDatastores[0]?.dedupFactor).toBeCloseTo(3.2, 1);
    expect(pbsSnap.pbsDatastores[0]?.lastVerifyAgeHours).toBe(6);
    expect(pbsSnap.pbsDatastores[0]?.gcLastAgeDays).toBe(2);
    expect(pbsSnap.pbsDatastores[0]?.pruneConfigured).toBe(true);
    expect(pbsSnap.backups).toEqual([{ vmid: 101, lastBackupAgeHours: 4, verified: true }]);
  });

  it('REQ-071: detects real PVE/PBS misconfigurations (policy_in=ACCEPT, privileged LXC, nesting, unencrypted PBS, ranges/lists/macros/::/0 firewall)', async () => {
    const nowMs = 1_766_000_000_000;
    const degradedPveFetch = createPveReplayFetch(nowMs, {
      '/api2/json/cluster/firewall/options': {
        status: 200,
        body: { data: { enable: 1, policy_in: 'ACCEPT' } },
      },
      '/api2/json/cluster/firewall/rules': {
        status: 200,
        body: {
          data: [
            { enable: 1, type: 'in', action: 'ACCEPT', source: '::/0', dport: '8000:8010' },
            { enable: 1, type: 'in', action: 'ACCEPT', source: '', macro: 'SSH' },
          ],
        },
      },
      '/api2/json/nodes/pve-node-1/lxc/201/config': {
        status: 200,
        body: { data: { unprivileged: 0, features: 'nesting=1', lock: 'backup' } },
      },
      '/api2/json/nodes/pve-node-1/qemu/101/config': {
        status: 200,
        body: { data: { agent: '0', lock: 'migrate' } },
      },
      '/api2/json/nodes/pve-node-1/qemu/101/firewall/options': {
        status: 200,
        body: { data: { enable: 0 } },
      },
      '/api2/json/cluster/backup-info/not-backed-up': {
        status: 200,
        body: { data: [{ vmid: 101, type: 'qemu', name: 'app-01' }] },
      },
      '/api2/json/cluster/config/nodes': {
        status: 200,
        body: { data: [{ name: 'pve-node-1', ring0_addr: '10.200.0.11' }] },
      },
    });
    const pveClient = new ProxmoxRestClient(PVE_TARGET, 'tok', { fetchFn: degradedPveFetch });
    const cis = evaluateCisAudit(await collectLiveCisInput(pveClient, PVE_TARGET, nowMs));
    const statusOf = (id: string) => cis.results.find((r) => r.id === id)?.status;
    expect(statusOf('PVE-SEC-04')).toBe('FAIL'); // policy_in=ACCEPT
    expect(statusOf('PVE-SEC-05')).toBe('FAIL'); // 8000:8010 covers 8006 from ::/0
    expect(statusOf('PVE-SEC-06')).toBe('FAIL'); // macro SSH covers 22
    expect(statusOf('PVE-SEC-08')).toBe('FAIL'); // unprivileged=0
    expect(statusOf('PVE-SEC-09')).toBe('FAIL'); // nesting=1
    expect(statusOf('PVE-SEC-13')).toBe('FAIL'); // guest firewall disabled
    expect(statusOf('PVE-HA-04')).toBe('FAIL'); // missing ring1_addr
    expect(statusOf('PBS-BAK-01')).toBe('FAIL'); // vmid 101 not backed up

    const snap = await collectLiveFleetSnapshot(pveClient, PVE_TARGET, nowMs);
    const wl = analyzeWorkloads(snap.workloads);
    expect(wl.privilegedLxcs).toEqual([201]);
    expect(wl.missingGuestAgent).toEqual([101]);
    expect(wl.lockedVmids).toEqual([101, 201]);

    const fw = analyzeNetworkAndFirewall(true, [
      {
        scope: 'datacenter',
        enabled: true,
        direction: 'in',
        action: 'ACCEPT',
        source: '::/0',
        dport: '80,8006',
      },
      {
        scope: 'datacenter',
        enabled: true,
        direction: 'out',
        action: 'ACCEPT',
        source: '0.0.0.0/0',
        dport: '22',
      },
      {
        scope: 'datacenter',
        enabled: true,
        direction: 'in',
        action: 'ACCEPT',
        source: '0.0.0.0/0',
        dport: '',
        macro: 'SSH',
      },
    ]);
    expect(fw.exposedAdminRuleCount).toBe(2);

    // Unencrypted PBS snapshots fail PBS-BAK-04
    const degradedPbsFetch = createPbsReplayFetch(nowMs, {
      '/api2/json/admin/datastore/pbs-main/snapshots': {
        status: 200,
        body: {
          data: [
            {
              'backup-type': 'vm',
              'backup-id': '101',
              'backup-time': Math.floor(nowMs / 1000) - 3600,
              files: [{ filename: 'drive-scsi0.img.fidx', 'crypt-mode': 'none' }],
            },
          ],
        },
      },
    });
    const pbsClient = new ProxmoxRestClient(PBS_TARGET, 'tok', { fetchFn: degradedPbsFetch });
    const pbsCis = evaluateCisAudit(await collectLiveCisInput(pbsClient, PBS_TARGET, nowMs));
    expect(pbsCis.results.find((r) => r.id === 'PBS-BAK-04')?.status).toBe('FAIL');
  });

  it('REQ-072: separates qemu-server from pve-qemu-kvm, parses Debian epochs, removes non-PBS CVE-2024-50602, strips IPv6 brackets in ansible_host', async () => {
    expect(OFFLINE_CVE_CATALOG.some((c) => c.cveId === 'CVE-2024-50602')).toBe(false);
    // Debian epoch comparison: 1:8.2.0 > 9.0.1 (epoch 1 > epoch 0); 1:9.0.0 < 1:9.0.1; equal = false
    expect(isVersionLessThan('1:8.2.0-1', '9.0.1')).toBe(false);
    expect(isVersionLessThan('1:9.0.0-1', '1:9.0.1-1')).toBe(true);
    expect(isVersionLessThan('9.0.0-1', '1:8.0.0')).toBe(true);
    expect(isVersionLessThan('1:9.0.0-1', '1:9.0.0-1')).toBe(false);
    expect(isVersionLessThan('2:1.0.0', '1:9.9.9')).toBe(false);
    expect(isVersionLessThan('bad:1.0.0', '0:1.0.1')).toBe(true);

    const pveClient = new ProxmoxRestClient(PVE_TARGET, 'tok', {
      fetchFn: createPveReplayFetch(1_766_000_000_000),
    });
    const components = await collectLiveComponents(pveClient, PVE_TARGET);
    // qemu-server (8.2.1) MUST NOT overwrite or match pve-qemu-kvm (9.0.0-1)
    expect(components.find((c) => c.component === 'qemu')?.version).toBe('9.0.0-1');
    const cveReport = await checkFleetCves(components, { offlineMode: true });
    expect(
      cveReport.matches.some((m) => m.cveId === 'CVE-2024-4467' && m.detectedVersion === '9.0.0-1')
    ).toBe(true);

    // IPv6 host in remediation bundle strips square brackets for Ansible
    const ipv6Target: FleetTarget = {
      ...PVE_TARGET,
      id: 'pve-v6',
      host: 'https://[fd00::10]:8006',
    };
    const bundle = generateRemediationBundle([ipv6Target], ['PVE-SEC-04']);
    expect(bundle.ansibleInventoryYaml).toContain('ansible_host: fd00::10');
    expect(bundle.ansibleInventoryYaml).not.toContain('[fd00::10]');
  });

  it('REQ-071: emits truncation warnings (>50 workloads, >5 PBS stores), preserves distinct PBS namespaces, parses numeric agent & string wearout', async () => {
    const nowMs = 1_766_000_000_000;
    const manyWorkloads = Array.from({ length: 52 }, (_, i) => ({
      type: 'qemu',
      vmid: 100 + i,
      name: `vm-${100 + i}`,
      node: 'pve-node-1',
      status: 'running',
    }));
    const truncPveFetch = createPveReplayFetch(nowMs, {
      '/api2/json/cluster/resources': { status: 200, body: { data: manyWorkloads } },
      '/api2/json/nodes/pve-node-1/qemu/100/config': { status: 200, body: { data: { agent: 1 } } },
      '/api2/json/nodes/pve-node-1/disks/list': {
        status: 200,
        body: { data: [{ devpath: '/dev/nvme1n1', health: 'PASSED', wearout: '18', used: 'ZFS' }] },
      },
    });
    const pveSnap = await collectLiveFleetSnapshot(
      new ProxmoxRestClient(PVE_TARGET, 'tok', { fetchFn: truncPveFetch }),
      PVE_TARGET,
      nowMs
    );
    expect(pveSnap.warnings?.some((w) => w.includes('Guest config inspection truncated'))).toBe(
      true
    );
    expect(pveSnap.warnings?.some((w) => w.includes('Snapshot inspection truncated'))).toBe(true);
    expect(pveSnap.workloads[0]?.guestAgentEnabled).toBe(true);
    expect(pveSnap.disks[0]?.wearoutPercent).toBe(18);

    const sixStores = Array.from({ length: 6 }, (_, i) => ({
      store: `store-${i + 1}`,
      used: 100,
      total: 1000,
    }));
    const nowSec = Math.floor(nowMs / 1000);
    const nsPbsFetch = createPbsReplayFetch(nowMs, {
      '/api2/json/status/datastore-usage': { status: 200, body: { data: sixStores } },
      '/api2/json/admin/datastore/store-1/snapshots': {
        status: 200,
        body: {
          data: [
            {
              'backup-id': '101',
              'backup-time': nowSec - 7200,
              namespace: 'prod',
              verification: { state: 'ok' },
            },
            {
              'backup-id': '101',
              'backup-time': nowSec - 3600,
              namespace: 'dev',
              verification: { state: 'ok' },
            },
          ],
        },
      },
    });
    const pbsSnap = await collectLiveFleetSnapshot(
      new ProxmoxRestClient(PBS_TARGET, 'tok', { fetchFn: nsPbsFetch }),
      PBS_TARGET,
      nowMs
    );
    expect(
      pbsSnap.warnings?.some((w) => w.includes('PBS datastore snapshot inspection truncated'))
    ).toBe(true);
    expect(
      pbsSnap.backups.map((b) => b.namespace ?? '').sort((a, b) => a.localeCompare(b))
    ).toEqual(['dev', 'prod']);
  });
});
