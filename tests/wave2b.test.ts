// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { describe, expect, it } from 'vitest';
import { createLiveRoHandlers } from '../src/mcp/liveRoHandlers.js';
import { TargetClientPool } from '../src/proxmox/liveCollector.js';
import {
  MAX_PAGINATION_LIMIT,
  assertReadonlyApiQuery,
  normalizePagination,
  paginateList,
} from '../src/proxmox/readonlyGuard.js';
import { EXIT_GUARDRAIL, ProxmoxSecurityError } from '../src/security/errors.js';
import { createProxmoxMcpServer } from '../src/server.js';
import { evaluateChangeBlastRadius } from '../src/services/blastRadius.js';
import { CIS_30_DIRECTIVES, evaluateCisAudit } from '../src/services/cisAudit.js';
import {
  OFFLINE_CVE_CATALOG,
  checkFleetCves,
  isVersionLessThan,
} from '../src/services/cveMatcher.js';
import { run360Diagnostics, type FleetDiagnosticInput } from '../src/services/diagnostics.js';
import { auditVmwareMigration } from '../src/services/vmwareMigration.js';

const NOW_MS = 1_766_000_000_000;
const DAY_MS = 86_400_000;

const DEGRADED_FLEET: FleetDiagnosticInput = {
  quorate: false,
  failedTaskCount: 4,
  cephHealth: 'HEALTH_WARN',
  nowMs: NOW_MS,
  nodes: [
    {
      node: 'pve-01',
      online: true,
      cpuRatio: 0.9,
      memRatio: 0.72,
      ramTotalGb: 128,
      ramUsedGb: 92,
      certNotAfterEpochMs: NOW_MS + 10 * DAY_MS,
    },
    {
      node: 'pve-02',
      online: false,
      cpuRatio: 0.2,
      memRatio: 0.91,
      ramTotalGb: 128,
      ramUsedGb: 116,
      certNotAfterEpochMs: NOW_MS + 120 * DAY_MS,
    },
  ],
  storagePools: [
    { name: 'local-zfs', type: 'zfspool', usedRatio: 0.91, health: 'ONLINE' },
    { name: 'ceph-vm', type: 'rbd', usedRatio: 0.55, health: 'HEALTH_OK' },
  ],
  disks: [
    { device: '/dev/nvme0n1', smartPassed: false, wearoutPercent: 95 },
    { device: 'vm-999-disk-0', smartPassed: true, orphan: true },
  ],
  workloads: [
    {
      vmid: 101,
      name: 'db-prod',
      node: 'pve-01',
      kind: 'qemu',
      status: 'running',
      guestAgentEnabled: false,
      locked: true,
      tags: ['prod', 'managed-by:opentofu'],
    },
    {
      vmid: 102,
      name: 'priv-lxc',
      node: 'pve-01',
      kind: 'lxc',
      status: 'running',
      unprivileged: false,
      tags: ['legacy'],
    },
    {
      vmid: 103,
      name: 'web-ok',
      node: 'pve-01',
      kind: 'qemu',
      status: 'running',
      guestAgentEnabled: true,
      tags: ['web'],
    },
  ],
  datacenterFirewallEnabled: false,
  firewallRules: [
    { scope: 'datacenter', enabled: true, action: 'ACCEPT', source: '0.0.0.0/0', dport: '8006' },
    { scope: 'node', enabled: true, action: 'ACCEPT', source: '10.0.0.0/8', dport: '22' },
    { scope: 'guest', enabled: false, action: 'ACCEPT', source: '::/0', dport: '22' },
  ],
  pbsDatastores: [
    {
      name: 'pbs-main',
      usedRatio: 0.88,
      dedupFactor: 4.2,
      lastVerifyAgeHours: 200,
      pruneConfigured: false,
      gcLastAgeDays: 10,
    },
  ],
  backups: [
    { vmid: 101, lastBackupAgeHours: 48, verified: true },
    { vmid: 103, lastBackupAgeHours: 4, verified: true },
  ],
  snapshots: [
    { vmid: 101, name: 'pre-upgrade', ageDays: 14 },
    { vmid: 103, name: 'fresh', ageDays: 2 },
  ],
};

describe('REQ-011..REQ-016: Wave 2B diagnostics, readonlyGuard, CIS, CVEs, blast-radius & migration', () => {
  it('REQ-012: enforces 5-barrier readonlyGuard and pagination bounds <= 100', () => {
    const ok = assertReadonlyApiQuery('get', '/api2/json/cluster/status', 250, -5);
    expect(ok).toEqual({
      method: 'GET',
      apiPath: '/api2/json/cluster/status',
      limit: MAX_PAGINATION_LIMIT,
      offset: 0,
    });
    expect(normalizePagination(undefined, undefined)).toEqual({ limit: 50, offset: 0 });
    expect(normalizePagination(Number.NaN, Number.POSITIVE_INFINITY)).toEqual({
      limit: 50,
      offset: 0,
    });
    expect(normalizePagination(Number.NEGATIVE_INFINITY, Number.NaN)).toEqual({
      limit: 50,
      offset: 0,
    });
    expect(paginateList([1, 2, 3], 2, 0)).toEqual({
      items: [1, 2],
      total: 3,
      limit: 2,
      offset: 0,
      hasMore: true,
    });

    for (const [verb, apiPath] of [
      ['POST', '/api2/json/cluster/status'],
      ['GET', '/etc/passwd'],
      ['GET', '/api2/json/nodes/../access/ticket'],
      ['GET', '/api2/json/access/ticket'],
      ['GET', '/api2/json/nodes/pve1/qemu/100/vncproxy'],
      ['GET', '/api2/json/nodes/pve1/qemu/100/agent/exec'],
      ['GET', '/api2/json/nodes/pve1/qemu/100/destroy'],
      ['GET', '/api2/json/cluster/status\r\n'],
    ] as const) {
      try {
        assertReadonlyApiQuery(verb, apiPath);
        expect.fail(`Expected block for ${verb} ${apiPath}`);
      } catch (err) {
        const sec = err as ProxmoxSecurityError;
        expect(sec.exitCode).toBe(EXIT_GUARDRAIL);
      }
    }
  });

  it('REQ-011: correlates 360 fleet diagnostics with bounded pagination and all risk flags', () => {
    const report = run360Diagnostics(DEGRADED_FLEET, 2, 0);
    const cluster = report.cluster as Record<string, unknown>;
    expect(cluster.quorate).toBe(false);
    expect(cluster.alerts).toContain('QUORUM_LOST');
    expect(cluster.offlineNodes).toEqual(['pve-02']);
    expect(cluster.pressuredNodes).toEqual(['pve-01', 'pve-02']);

    const storage = report.storage as Record<string, unknown>;
    expect(storage.cephDegraded).toBe(true);
    expect(storage.highUsagePools).toEqual(['local-zfs']);
    expect(storage.smartFailures).toEqual(['/dev/nvme0n1']);
    expect(storage.orphanDisks).toEqual(['vm-999-disk-0']);

    const workloads = report.workloads as Record<string, unknown>;
    expect((workloads.page as Record<string, unknown>).hasMore).toBe(true);
    expect(workloads.privilegedLxcs).toEqual([102]);
    expect(workloads.missingGuestAgent).toEqual([101]);
    expect(workloads.iacManagedVmids).toEqual([101]);
    expect(workloads.lockedVmids).toEqual([101]);

    const network = report.network as Record<string, unknown>;
    expect(network.datacenterFirewallEnabled).toBe(false);
    expect(network.exposedAdminRuleCount).toBe(1);

    const backups = report.backups as Record<string, unknown>;
    expect(backups.degradedDatastores).toEqual(['pbs-main']);
    expect(backups.unprotectedVmids).toEqual([102]);
    expect(backups.staleOrUnverifiedVmids).toEqual([101]);

    const snaps = report.snapshots as Record<string, unknown>;
    expect(snaps.staleCount).toBe(1);

    // Healthy nominal defaults
    const healthy = run360Diagnostics({
      ...DEGRADED_FLEET,
      quorate: true,
      cephHealth: undefined as unknown as 'HEALTH_OK',
      nowMs: undefined as unknown as number,
      nodes: [
        {
          node: 'pve-ok',
          online: true,
          cpuRatio: 0.2,
          memRatio: 0.3,
          ramTotalGb: 64,
          ramUsedGb: 20,
          certNotAfterEpochMs: Date.now() + 90 * DAY_MS,
        },
      ],
    });
    expect((healthy.cluster as Record<string, unknown>).alerts).toEqual([]);
    expect((healthy.storage as Record<string, unknown>).cephHealth).toBe('NOT_CONFIGURED');
  });

  it('REQ-013: evaluates all 30 PVE+PBS CIS directives and marks HTTP 403 endpoints FAIL_CLOSED', () => {
    expect(CIS_30_DIRECTIVES).toHaveLength(30);
    const checks: Record<string, boolean> = {};
    for (const dir of CIS_30_DIRECTIVES) {
      checks[dir.id] = true;
    }
    checks['PVE-SEC-08'] = false;
    delete checks['PBS-BAK-05'];

    const report = evaluateCisAudit({
      checks,
      forbiddenEndpoints: ['access_tokens'],
    });
    expect(report.totalDirectives).toBe(30);
    const tokenRules = report.results.filter((r) =>
      ['PVE-SEC-01', 'PVE-SEC-02', 'PVE-SEC-11'].includes(r.id)
    );
    expect(tokenRules.every((r) => r.status === 'FAIL_CLOSED')).toBe(true);
    expect(report.results.find((r) => r.id === 'PVE-SEC-08')?.status).toBe('FAIL');
    expect(report.results.find((r) => r.id === 'PBS-BAK-05')?.status).toBe('FAIL_CLOSED');
    expect(report.passed).toBe(25);
    expect(report.failed).toBe(1);
    expect(report.failClosed).toBe(4);

    const noForbidden = evaluateCisAudit({ checks: {} });
    expect(noForbidden.failClosed).toBe(30);
  });

  it('REQ-014: matches offline CVE catalog, respects PROXMOX_OFFLINE, and merges opt-in NVD v2.0', async () => {
    expect(OFFLINE_CVE_CATALOG.length).toBeGreaterThanOrEqual(3);
    expect(isVersionLessThan('8.2.3-1', '8.2.4')).toBe(true);
    expect(isVersionLessThan('8.2.4', '8.2.4')).toBe(false);
    expect(isVersionLessThan('7.4.1', '8.0.0')).toBe(true);
    expect(isVersionLessThan('8.1.9', '8.2.0')).toBe(true);
    expect(isVersionLessThan('8', '8.1.0')).toBe(true);
    expect(isVersionLessThan('not-semver', '1.0.0')).toBe(true);

    const defaultOptReport = await checkFleetCves([{ component: 'pve-manager', version: '8.0.0' }]);
    expect(defaultOptReport.offlineMode).toBe(false);
    expect(defaultOptReport.matches.length).toBeGreaterThanOrEqual(1);

    let nvdCalled = false;
    const offlineReport = await checkFleetCves(
      [
        { component: 'pve-manager', version: '8.2.1' },
        { component: 'qemu', version: '9.1.0' },
      ],
      {
        offlineMode: true,
        fetchNvdFn: async () => {
          nvdCalled = true;
          return [];
        },
      }
    );
    expect(nvdCalled).toBe(false);
    expect(offlineReport.offlineMode).toBe(true);
    expect(offlineReport.matches.map((m) => m.cveId)).toEqual(['CVE-2024-21545']);

    const onlineReport = await checkFleetCves([{ component: 'pve-manager', version: '8.2.1' }], {
      offlineMode: false,
      fetchNvdFn: async () => [
        {
          cveId: 'CVE-2024-21545',
          component: 'pve-manager',
          fixedVersion: '8.2.4',
          severity: 'HIGH',
          summary: 'duplicate from NVD',
          source: 'nvd_v2',
        },
        {
          cveId: 'CVE-2025-99999',
          component: 'pve-manager',
          fixedVersion: '8.3.0',
          severity: 'CRITICAL',
          summary: 'live NVD advisory',
          source: 'nvd_v2',
        },
      ],
    });
    expect(onlineReport.matches.map((m) => m.cveId)).toEqual(['CVE-2024-21545', 'CVE-2025-99999']);
  });

  it('REQ-016: deterministically classifies blast radius and VMware migration readiness', () => {
    const destructive = evaluateChangeBlastRadius({
      action: 'evacuate_node',
      totalVotingNodes: 3,
      onlineVotingNodes: 2,
      nodesRemovedByAction: 1,
      clusterRamTotalGb: 256,
      clusterRamUsedGb: 180,
      targetNodeRamTotalGb: 128,
      cephDegraded: true,
      workloadTags: ['prod', 'managed-by:opentofu'],
    });
    expect(destructive.riskLevel).toBe('DESTRUCTIVE');
    expect(destructive.quorumSurvives).toBe(false);
    expect(destructive.iacDriftWarning).toBe(true);
    expect(destructive.protectedTagHit).toBe(true);
    expect(destructive.blockers).toContain('QUORUM_LOSS_PROJECTED');
    expect(destructive.blockers).toContain('CEPH_DEGRADED_PRE_CHANGE');
    expect(destructive.blockers).toContain('N_PLUS_ONE_RAM_EXCEEDED');

    const highRam = evaluateChangeBlastRadius({
      action: 'upgrade_node',
      totalVotingNodes: 1,
      onlineVotingNodes: 1,
      nodesRemovedByAction: 0,
      clusterRamTotalGb: 64,
      clusterRamUsedGb: 60,
      targetNodeRamTotalGb: 64,
    });
    expect(highRam.riskLevel).toBe('HIGH');

    const mediumProtected = evaluateChangeBlastRadius({
      action: 'live_migrate',
      totalVotingNodes: 3,
      onlineVotingNodes: 3,
      nodesRemovedByAction: 1,
      clusterRamTotalGb: 384,
      clusterRamUsedGb: 120,
      targetNodeRamTotalGb: 128,
      workloadTags: ['protected'],
    });
    expect(mediumProtected.riskLevel).toBe('MEDIUM');

    const lowSafe = evaluateChangeBlastRadius({
      action: 'live_migrate',
      totalVotingNodes: 3,
      onlineVotingNodes: 3,
      nodesRemovedByAction: 1,
      clusterRamTotalGb: 384,
      clusterRamUsedGb: 120,
      targetNodeRamTotalGb: 128,
    });
    expect(lowSafe.riskLevel).toBe('LOW');

    const preBlocked = auditVmwareMigration({
      phase: 'pre_migration',
      vmName: 'erp-vm',
      diskSizeGb: 500,
      targetStorageFreeGb: 510,
      virtioDriversReady: false,
      scsiController: 'lsi',
      nicModel: 'e1000',
      efiDiskConfigured: false,
      vlanMapped: false,
      guestAgentRunning: false,
      initialPbsBackupVerified: false,
    });
    expect(preBlocked.ready).toBe(false);
    expect(preBlocked.riskLevel).toBe('HIGH');
    expect(preBlocked.blockers).toHaveLength(3);
    expect(preBlocked.warnings).toHaveLength(3);

    const postInput = {
      phase: 'post_migration' as const,
      vmName: 'erp-vm',
      diskSizeGb: 100,
      targetStorageFreeGb: 400,
      virtioDriversReady: true,
      scsiController: 'virtio-scsi-single',
      nicModel: 'virtio',
      efiDiskConfigured: true,
      vlanMapped: true,
      guestAgentRunning: true,
      initialPbsBackupVerified: false,
    };
    const postOneBlocker = auditVmwareMigration(postInput);
    expect(postOneBlocker.ready).toBe(false);
    expect(postOneBlocker.riskLevel).toBe('MEDIUM');

    const postNoAgent = auditVmwareMigration({
      ...postInput,
      guestAgentRunning: false,
      initialPbsBackupVerified: false,
    });
    expect(postNoAgent.blockers).toContain('QEMU_GUEST_AGENT_NOT_RUNNING');

    const postReady = auditVmwareMigration({
      ...postInput,
      initialPbsBackupVerified: true,
    });
    expect(postReady.ready).toBe(true);
    expect(postReady.riskLevel).toBe('LOW');
    expect(postReady.warnings).toEqual([]);
  });

  it('REQ-011..REQ-016: wires unified live RO handlers end-to-end through MCP SDK InMemoryTransport', async () => {
    const clientPool = new TargetClientPool({
      env: { PVE_TOK_W2B: 'fake_w2b_token_only' },
      clientOptions: {
        fetchFn: async (url) => ({
          status: 200,
          ok: true,
          text: async () => JSON.stringify({ data: { path: new URL(url).pathname, ok: true } }),
        }),
        dnsLookupFn: async () => [{ address: '10.10.0.10', family: 4 }],
      },
    });
    const handlers = createLiveRoHandlers({
      clientPool,
      cveOptions: { offlineMode: true },
    });
    const server = createProxmoxMcpServer({
      handlers,
      inventory: {
        targets: [
          {
            id: 'pve-w2b',
            name: 'PVE W2B',
            kind: 'pve',
            host: 'https://pve-w2b.internal',
            port: 8006,
            tokenId: 'auditor@pve!ro',
            tokenSecretEnv: 'PVE_TOK_W2B',
            allowWrites: false,
            tlsFingerprintSha256: 'AA:'.repeat(31) + 'AA',
            tags: ['lab'],
          },
        ],
      },
    });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'wave2b-test', version: '2.0.0' });
    await server.connect(serverTransport);
    await client.connect(clientTransport);
    try {
      const qRes = await client.callTool({
        name: 'proxmox_query_readonly',
        arguments: { params: { method: 'GET', path: '/api2/json/version' } },
      });
      expect((qRes.structuredContent as Record<string, unknown>).ok).toBe(true);

      const dRes = await client.callTool({
        name: 'proxmox_run_360_diagnostics',
        arguments: { params: { snapshot: DEGRADED_FLEET } },
      });
      expect((dRes.structuredContent as Record<string, unknown>).ok).toBe(true);

      const cisRes = await client.callTool({
        name: 'proxmox_run_cis_audit',
        arguments: { params: { checks: {}, forbiddenEndpoints: ['access_tokens'] } },
      });
      expect((cisRes.structuredContent as Record<string, unknown>).ok).toBe(true);

      const cveRes = await client.callTool({
        name: 'proxmox_check_fleet_cves',
        arguments: { params: { components: [{ component: 'pve-manager', version: '8.2.0' }] } },
      });
      expect((cveRes.structuredContent as Record<string, unknown>).ok).toBe(true);

      const emptyCve = await handlers.proxmox_check_fleet_cves!(
        { params: { components: [] } },
        { inventory: { targets: [] }, toolsetProfile: 'full', allowWrites: false }
      );
      expect(emptyCve.ok).toBe(true);

      const brRes = await client.callTool({
        name: 'proxmox_evaluate_change_blast_radius',
        arguments: {
          params: {
            action: 'live_migrate',
            totalVotingNodes: 3,
            onlineVotingNodes: 3,
            nodesRemovedByAction: 1,
            clusterRamTotalGb: 384,
            clusterRamUsedGb: 100,
            targetNodeRamTotalGb: 128,
          },
        },
      });
      expect((brRes.structuredContent as Record<string, unknown>).ok).toBe(true);

      const migRes = await client.callTool({
        name: 'proxmox_audit_vmware_migration',
        arguments: {
          params: {
            phase: 'post_migration',
            vmName: 'vm-1',
            diskSizeGb: 50,
            targetStorageFreeGb: 200,
            virtioDriversReady: true,
            scsiController: 'virtio-scsi-single',
            nicModel: 'virtio',
            efiDiskConfigured: true,
            vlanMapped: true,
            guestAgentRunning: true,
            initialPbsBackupVerified: true,
          },
        },
      });
      expect((migRes.structuredContent as Record<string, unknown>).ok).toBe(true);
    } finally {
      await client.close();
      await server.close();
    }
  });
});
