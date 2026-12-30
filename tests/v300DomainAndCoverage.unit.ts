// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Comprehensive unit coverage for Wave 3B & 3C (REQ-114..REQ-120) with zero /* v8 ignore */ shortcuts.

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as http from 'node:http';
import type { AddressInfo } from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { ElicitRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { afterEach, describe, expect, it } from 'vitest';
import {
  attachIdempotentShutdown,
  buildDefaultMainOptions,
  isDirectEntrypoint,
  maybeRunDirectMain,
  runDirectMain,
  type CliRuntimeIo,
} from '../src/cli.js';
import { dispatchDirectCli, resolveDirectServeArgs } from '../src/cli/runner.js';
import { parseFleetInventoryContent, type FleetTarget } from '../src/config/inventory.js';
import { createStreamableHttpServer } from '../src/mcp/httpTransport.js';
import { createLiveRoHandlers } from '../src/mcp/liveRoHandlers.js';
import { createProvisionGuestHandler } from '../src/mcp/provisionHandler.js';
import { createWave3Handlers } from '../src/mcp/wave3Handlers.js';
import {
  extractDeletedMutationKeys,
  extractValidRuleDigest,
  isFallbackEligibleAction,
} from '../src/proxmox/firewallRuleRollback.js';
import {
  collectLiveCisInput,
  collectLiveComponents,
  collectLiveFleetSnapshot,
  TargetClientPool,
} from '../src/proxmox/liveCollector.js';
import { createLiveSafeModeCallbacks } from '../src/proxmox/liveSafeMode.js';
import { PlanStore } from '../src/proxmox/planStore.js';
import {
  buildQemuCloudInitConfigPayload,
  validateProvisionSpec,
} from '../src/proxmox/provisionValidator.js';
import { ProxmoxRestClient, type RestFetchFn } from '../src/proxmox/restClient.js';
import { createSignedRemediationPlan, executeSafeModePlan } from '../src/proxmox/safeMode.js';
import { createProxmoxMcpServer } from '../src/server.js';
import {
  EXIT_CONFIG,
  EXIT_GUARDRAIL,
  EXIT_SUCCESS,
  ProxmoxSecurityError,
} from '../src/security/errors.js';
import { assertAllowedNvdUrl, safeExternalFetch } from '../src/security/externalFetch.js';
import { readSecureFileUtf8Sync } from '../src/security/fileGuard.js';
import {
  createNdjsonAuditSink,
  HttpSlidingWindowRateLimiter,
  SingleUseNonceStore,
} from '../src/security/httpSecurity.js';
import { OidcJwksVerifier } from '../src/security/oidcJwks.js';
import { SemaphoreRestClient } from '../src/semaphore/client.js';
import { evaluateChangeBlastRadius } from '../src/services/blastRadius.js';
import { evaluateCisAudit } from '../src/services/cisAudit.js';
import {
  assertConfinedExportDir,
  resolveDefaultExportDir,
  writeFileAtomic0600NoFollow,
} from '../src/services/complianceExport.js';
import {
  checkFleetCves,
  compareDpkgVersions,
  createSafeNvdFetchFn,
  parseNvdV2Payload,
} from '../src/services/cveMatcher.js';
import { extractReadableDocText, parseProxmoxApiDocJs } from '../src/services/docsSchemaParser.js';
import { auditVmwareMigration } from '../src/services/vmwareMigration.js';

const tempDirs: string[] = [];

function makeTempDir(prefix = 'mcp-v300-dom-'): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

const SIGNING_SECRET = 'FAKE_TEST_ONLY_V300_SIGNING_SECRET_0123456789ABCDEF';
const SSH_KEY =
  'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@lab';

const ADMIN_PRINCIPAL = {
  principalId: 'v300-admin',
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

const PVE_TARGET: FleetTarget = {
  id: 'pve-v3',
  name: 'PVE v3',
  kind: 'pve',
  host: 'https://10.10.0.10:8006',
  port: 8006,
  tokenId: 'ops@pve!rw',
  tokenSecretEnv: 'PVE_V3_SECRET',
  allowWrites: true,
  tags: [],
};

const PDM_TARGET: FleetTarget = {
  id: 'pdm-v3',
  name: 'PDM v3',
  kind: 'pdm',
  host: 'https://10.10.0.30:8443',
  port: 8443,
  tokenId: 'auditor@pdm!ro',
  tokenSecretEnv: 'PDM_V3_SECRET',
  allowWrites: false,
  tags: [],
};

function okJson(body: unknown, status = 200) {
  return {
    status,
    ok: status >= 200 && status < 300,
    text: async () => JSON.stringify(body),
  };
}

describe('REQ-114: Full Debian dpkg comparator & NVD v2.0 real range/CVSS/429 parser', () => {
  it('REQ-114: accurately compares Debian epochs, tildes (~), letters vs symbols, numeric runs & revisions', () => {
    expect(compareDpkgVersions('8.3.0~rc1-1', '8.3.0-1')).toBe(-1);
    expect(compareDpkgVersions('1:9.0.0-1', '9.9.9-1')).toBe(1);
    expect(compareDpkgVersions('8.3.10-2', '8.3.2-2')).toBe(1);
    expect(compareDpkgVersions('8.3.2-1+deb12u1', '8.3.2-1+deb12u2')).toBe(-1);
    expect(compareDpkgVersions('8.3.2-a', '8.3.2-+')).toBe(-1);
    expect(compareDpkgVersions('8.3.2-1', '8.3.2-1')).toBe(0);
    expect(compareDpkgVersions('beta', '0.1')).toBe(-1);
  });

  it('REQ-114: parses NVD v2.0 CVSS v40/v31/v30, versionEndIncluding/Excluding, filters 429 & queries filtered NVD URL', async () => {
    const payload = JSON.stringify({
      vulnerabilities: [
        {
          cve: {
            id: 'CVE-2026-4001',
            metrics: { cvssMetricV40: [{ cvssData: { baseSeverity: 'CRITICAL' } }] },
            configurations: [
              {
                nodes: [
                  {
                    cpeMatch: [
                      { vulnerable: false, criteria: 'cpe:2.3:a:proxmox:proxmox_ve:*' },
                      {
                        vulnerable: true,
                        criteria: 'cpe:2.3:a:proxmox:proxmox_datacenter_manager:*',
                        versionEndIncluding: '0.9.0',
                      },
                    ],
                  },
                ],
              },
            ],
            descriptions: [{ lang: 'en', value: 'Proxmox Datacenter Manager bug' }],
          },
        },
        {
          cve: {
            id: 'CVE-2026-4002',
            metrics: { cvssMetricV31: [{ cvssData: { baseSeverity: 'HIGH' } }] },
            configurations: [
              {
                nodes: [
                  {
                    cpeMatch: [
                      {
                        vulnerable: true,
                        criteria: 'cpe:2.3:a:proxmox:qemu_server:*',
                        versionEndExcluding: '8.3.5',
                      },
                    ],
                  },
                ],
              },
            ],
            descriptions: [{ lang: 'en', value: 'qemu-server flaw' }],
          },
        },
        {
          cve: {
            id: 'CVE-2026-4003',
            configurations: [
              { nodes: [{ cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:a:x:y:*' }] }] },
            ],
            descriptions: [{ lang: 'en', value: 'No version end boundary' }],
          },
        },
      ],
    });

    const parsed = parseNvdV2Payload(payload);
    expect(parsed).toHaveLength(2);
    expect(parsed[0]).toMatchObject({
      cveId: 'CVE-2026-4001',
      component: 'proxmox-datacenter-manager',
      severity: 'CRITICAL',
      fixedInclusive: true,
      fixedVersion: '0.9.0',
    });
    expect(parsed[1]).toMatchObject({
      cveId: 'CVE-2026-4002',
      component: 'qemu-server',
      severity: 'HIGH',
      fixedVersion: '8.3.5',
    });

    const seenUrls: string[] = [];
    const seenHeaders: Array<Record<string, string>> = [];
    const liveFetch = createSafeNvdFetchFn({
      nvdApiKey: 'FAKE_NVD_KEY_123',
      dnsLookupFn: async () => [{ address: '93.184.216.34' }],
      fetchFn: async (u, init) => {
        if (typeof u === 'string') {
          seenUrls.push(u);
        } else {
          seenUrls.push(u instanceof URL ? u.href : u.url);
        }
        seenHeaders.push((init?.headers ?? {}) as Record<string, string>);
        return new Response(payload, { status: 200 });
      },
    });
    const report = await checkFleetCves(
      [
        { component: 'proxmox-datacenter-manager', version: '0.9.0' },
        { component: 'qemu-server', version: '8.3.4' },
      ],
      { offlineMode: false, fetchNvdFn: liveFetch }
    );
    expect(seenUrls[0]).toContain('resultsPerPage=50');
    expect(seenUrls[0]).toContain('keywordSearch=qemu');
    expect(seenHeaders[0]?.apiKey).toBe('FAKE_NVD_KEY_123');
    expect(report.matches.some((m) => m.cveId === 'CVE-2026-4001')).toBe(true);
    expect(report.matches.some((m) => m.cveId === 'CVE-2026-4002')).toBe(true);

    // 429 rate-limited returns [] gracefully without crashing
    const rateLimited = createSafeNvdFetchFn({
      dnsLookupFn: async () => [{ address: '93.184.216.34' }],
      fetchFn: async () => new Response('rate limit', { status: 429 }),
    });
    expect(
      await rateLimited(
        'https://services.nvd.nist.gov/rest/json/cves/2.0',
        AbortSignal.timeout(5000)
      )
    ).toEqual([]);

    // Non-/rest/json/cves/2.0 NVD path rejected (REQ-114)
    expect(() => assertAllowedNvdUrl('https://services.nvd.nist.gov/other/path')).toThrow(
      ProxmoxSecurityError
    );
  });
});

describe('REQ-115, REQ-116, REQ-117: Clean PDM RO, fail-loud collector, live blast-radius & validation', () => {
  it('REQ-115 & REQ-116: PDM returns clean RO snapshot (no fake +90d cert), 30/30 NOT_APPLICABLE CIS, and PVE fails loud when all probes fail', async () => {
    const pdmClient = new ProxmoxRestClient(PDM_TARGET, 'pdm-tok', {
      fetchFn: async (url) => {
        if (url.endsWith('/remotes')) {
          return okJson({ data: [{ id: 'dc-1', nodes: [{ hostname: 'pve-a' }] }] });
        }
        if (url.endsWith('/resources/status')) {
          return okJson({ data: { failed_tasks: 1 } });
        }
        if (url.endsWith('/nodes/localhost/tasks')) {
          return okJson({
            data: [{ status: 'ERROR: sync failed', starttime: 1_765_999_900 }],
          });
        }
        if (url.endsWith('/version')) {
          return okJson({ data: { version: '0.9.1' } });
        }
        return okJson({ data: [] });
      },
    });
    const pdmSnap = await collectLiveFleetSnapshot(pdmClient, PDM_TARGET, 1_766_000_000_000);
    expect(pdmSnap.nodes[0]?.certNotAfterEpochMs).toBeUndefined();
    expect(pdmSnap.failedTaskCount).toBe(1);
    expect(await collectLiveComponents(pdmClient, PDM_TARGET)).toEqual([
      { component: 'proxmox-datacenter-manager', version: '0.9.1' },
    ]);

    const pdmCis = evaluateCisAudit(await collectLiveCisInput(pdmClient, PDM_TARGET));
    expect(pdmCis.notApplicable).toBe(30);
    expect(pdmCis.scorePercent).toBe(100);
    expect(pdmCis.failed).toBe(0);

    // PVE fail-loud when every core probe fails (zero silent fake healthy snapshot)
    const brokenClient = new ProxmoxRestClient(PVE_TARGET, 'tok', {
      fetchFn: async () => ({ status: 500, ok: false, text: async () => 'down' }),
    });
    await expect(
      collectLiveFleetSnapshot(brokenClient, PVE_TARGET, 1_766_000_000_000, 'cluster')
    ).rejects.toThrow(ProxmoxSecurityError);
    await brokenClient.close();
  });

  it('REQ-117: validates BlastRadius & VMwareMigration numbers, wires live cluster blast defaults & wave3 target filters', async () => {
    expect(() =>
      evaluateChangeBlastRadius({
        totalVotingNodes: Number.NaN,
        onlineVotingNodes: 3,
        nodesRemovedByAction: 1,
        clusterRamTotalGb: 128,
        clusterRamUsedGb: 32,
        targetNodeRamTotalGb: 32,
      })
    ).toThrow(ProxmoxSecurityError);

    expect(() =>
      auditVmwareMigration({
        phase: 'pre_migration',
        vmName: '',
        diskSizeGb: 50,
        targetStorageFreeGb: 200,
        virtioDriversReady: true,
        scsiController: 'virtio-scsi-single',
        nicModel: 'virtio',
        efiDiskConfigured: true,
        vlanMapped: true,
        guestAgentRunning: true,
        initialPbsBackupVerified: true,
      })
    ).toThrow(ProxmoxSecurityError);

    const pool = new TargetClientPool({
      env: { PVE_V3_SECRET: 'tok' },
      clientOptions: {
        fetchFn: async (url) => {
          if (url.endsWith('/cluster/status')) {
            return okJson({ data: [{ type: 'cluster', quorate: 1 }] });
          }
          if (url.endsWith('/nodes')) {
            return okJson({
              data: [
                {
                  node: 'pve1',
                  status: 'online',
                  maxmem: 64 * 1024 ** 3,
                  mem: 16 * 1024 ** 3,
                },
                {
                  node: 'pve2',
                  status: 'online',
                  maxmem: 64 * 1024 ** 3,
                  mem: 16 * 1024 ** 3,
                },
              ],
            });
          }
          return okJson({ data: [] });
        },
      },
    });
    const ro = createLiveRoHandlers({ clientPool: pool });
    const blastRes = await ro.proxmox_evaluate_change_blast_radius!(
      {
        target_id: 'pve-v3',
        params: { target_node: 'pve1', nodesRemovedByAction: 1 },
      },
      { inventory: { targets: [PVE_TARGET] }, allowWrites: false, toolsetProfile: 'full' }
    );
    expect(blastRes.ok).toBe(true);
    expect(blastRes.data.riskLevel).toBe('DESTRUCTIVE');

    // wave3 unknown target_id rejected on export_compliance_sarif & export_remediation_bundle
    const exportDir = makeTempDir('mcp-v300-exp-');
    const w3 = createWave3Handlers({
      planSigningSecret: SIGNING_SECRET,
      clientPool: pool,
      exportDir,
    });
    await expect(
      w3.proxmox_export_compliance_sarif!(
        { target_id: 'no-such-target', params: { output_dir: exportDir } },
        { inventory: { targets: [PVE_TARGET] }, allowWrites: false, toolsetProfile: 'full' }
      )
    ).rejects.toThrow(/Unknown target/);

    expect(() =>
      w3.proxmox_export_remediation_bundle!(
        { target_id: 'no-such-target' },
        { inventory: { targets: [PVE_TARGET] }, allowWrites: false, toolsetProfile: 'full' }
      )
    ).toThrow(/Unknown target/);

    const filteredBundle = await w3.proxmox_export_remediation_bundle!(
      { target_id: 'pve-v3' },
      {
        inventory: { targets: [PVE_TARGET, PDM_TARGET] },
        allowWrites: false,
        toolsetProfile: 'full',
      }
    );
    expect(String(filteredBundle.data.ansibleInventoryYaml)).toContain('pve-v3');
    expect(String(filteredBundle.data.ansibleInventoryYaml)).not.toContain('pdm-v3');
    await pool.close();
  });
});

describe('REQ-118 & REQ-119: 3-level firewall rollback, concurrent digest abort, QEMU net0, docsSchemaParser & fileGuard', () => {
  it('REQ-118: supports cluster/node firewall POST/PUT rollback, {delete:...} capture, concurrent digest abort & QEMU net0', async () => {
    expect(
      isFallbackEligibleAction({
        method: 'POST',
        endpoint: '/api2/json/cluster/firewall/rules',
        body: { type: 'in', action: 'ACCEPT' },
      })
    ).toBe(true);
    expect(
      isFallbackEligibleAction({
        method: 'PUT',
        endpoint: '/api2/json/nodes/pve1/firewall/rules/0',
        body: { comment: 'updated' },
      })
    ).toBe(true);
    expect(extractDeletedMutationKeys({ delete: 'comment, dest, pos' })).toEqual([
      'comment',
      'dest',
    ]);
    expect(extractDeletedMutationKeys({ delete: 123 })).toEqual([]);
    expect(extractValidRuleDigest({ digest: 'a'.repeat(40) })).toBe('a'.repeat(40));
    expect(extractValidRuleDigest({ digest: 'short' })).toBeUndefined();

    // Cluster POST firewall rule rollback + concurrent digest abort on PUT
    const d1 = '1'.repeat(40);
    const d2 = '2'.repeat(40);
    const d3 = '3'.repeat(40);
    let ruleGetCount = 0;
    const putPayloads: unknown[] = [];
    const fetchConcurrent: RestFetchFn = async (url, init) => {
      const p = new URL(url).pathname;
      if (p === '/api2/json/nodes/pve1/firewall/rules/0' && init.method === 'GET') {
        ruleGetCount += 1;
        // 1: pre-snap, 2: post-apply digest, 3: verify (fail), 4: rollback sees concurrent edit d3 != d2!
        const digests = [d1, d2, d3];
        const digest = digests[Math.min(ruleGetCount - 1, 2)]!;
        return okJson({ data: { pos: 0, dport: '80', comment: 'old', digest } });
      }
      if (p === '/api2/json/nodes/pve1/firewall/rules/0' && init.method === 'PUT') {
        putPayloads.push(JSON.parse(init.body ?? '{}'));
        return okJson({ data: null });
      }
      return okJson({ data: null });
    };
    const pool = new TargetClientPool({
      env: { PVE_V3_SECRET: 'tok' },
      clientOptions: { fetchFn: fetchConcurrent },
    });
    const plan = createSignedRemediationPlan(
      {
        targetId: PVE_TARGET.id,
        action: 'edit-node-fw-rule',
        resourceId: 'pve1/fw/0',
        findingIds: [],
        tags: [],
        method: 'PUT',
        endpoint: '/api2/json/nodes/pve1/firewall/rules/0',
        body: { dport: '443', delete: 'comment' },
      },
      SIGNING_SECRET,
      100_000
    );
    const receipt = await executeSafeModePlan(
      plan,
      SIGNING_SECRET,
      { approvalMode: 'auto', nowMs: 100_000 },
      createLiveSafeModeCallbacks({
        target: PVE_TARGET,
        clientPool: pool,
        plan,
        params: { verify_field: 'dport', verify_expected: '9999' },
        plannedBody: { dport: '443', delete: 'comment' },
      })
    );
    expect(receipt.applied).toBe(false);
    expect(receipt.rolledBack).toBe(false);
    expect(putPayloads).toHaveLength(1); // rollback PUT aborted cleanly!
    expect(receipt.warnings.some((w) => w.includes('changed concurrently'))).toBe(true);

    // Cluster POST /cluster/firewall/rules rollback
    const clusterRules: Record<string, unknown>[] = [
      { pos: 0, type: 'in', action: 'ACCEPT', proto: 'tcp', dport: '22', digest: d1 },
    ];
    let deletedClusterEp = '';
    const clusterPool = new TargetClientPool({
      env: { PVE_V3_SECRET: 'tok' },
      clientOptions: {
        fetchFn: async (url, init) => {
          const u = new URL(url);
          if (u.pathname === '/api2/json/cluster/firewall/rules' && init.method === 'GET') {
            return okJson({ data: [...clusterRules] });
          }
          if (u.pathname === '/api2/json/cluster/firewall/rules' && init.method === 'POST') {
            clusterRules.unshift({
              pos: 0,
              type: 'in',
              action: 'ACCEPT',
              proto: 'tcp',
              dport: '443',
              digest: d2,
            });
            clusterRules[1] = { ...clusterRules[1], pos: 1 };
            return okJson({ data: null });
          }
          if (u.pathname === '/api2/json/cluster/firewall/rules/0' && init.method === 'DELETE') {
            deletedClusterEp = `${u.pathname}${u.search}`;
            clusterRules.shift();
            clusterRules[0] = { ...clusterRules[0], pos: 0 };
            return okJson({ data: null });
          }
          return okJson({ data: null });
        },
      },
    });
    const postPlan = createSignedRemediationPlan(
      {
        targetId: PVE_TARGET.id,
        action: 'add-cluster-fw-rule',
        resourceId: 'cluster/fw',
        findingIds: [],
        tags: [],
        method: 'POST',
        endpoint: '/api2/json/cluster/firewall/rules',
        body: { type: 'in', action: 'ACCEPT', proto: 'tcp', dport: '443' },
      },
      SIGNING_SECRET,
      100_000
    );
    const postReceipt = await executeSafeModePlan(
      postPlan,
      SIGNING_SECRET,
      { approvalMode: 'auto', nowMs: 100_000 },
      createLiveSafeModeCallbacks({
        target: PVE_TARGET,
        clientPool: clusterPool,
        plan: postPlan,
        params: { verify_field: 'comment', verify_expected: 'never' },
        plannedBody: { type: 'in', action: 'ACCEPT', proto: 'tcp', dport: '443' },
      })
    );
    expect(postReceipt.rolledBack).toBe(true);
    expect(deletedClusterEp).toBe(`/api2/json/cluster/firewall/rules/0?digest=${d2}`);

    // QEMU net0 with bridge/vlan/firewall wired into Cloud-Init config payload
    const qSpec = validateProvisionSpec({
      kind: 'qemu',
      node: 'pve1',
      hostname: 'vm-net0',
      storage: 'local-lvm',
      template_vmid: 9000,
      network: {
        bridge: 'vmbr0',
        ip: '10.10.0.50/24',
        gw: '10.10.0.1',
        vlan_tag: 20,
        firewall: true,
      },
      ssh_public_keys: SSH_KEY,
    });
    const qPayload = buildQemuCloudInitConfigPayload(qSpec);
    expect(qPayload.net0).toBe('virtio,bridge=vmbr0,tag=20,firewall=1');

    // ProvisionHandler applied=false partial failure envelope
    const partialPool = new TargetClientPool({
      env: { PVE_V3_SECRET: 'tok' },
      clientOptions: {
        fetchFn: async (url, init) => {
          const p = new URL(url).pathname;
          if (p.endsWith('/status') && p.includes('/nodes/pve1/status')) {
            return okJson({
              data: {
                cpuinfo: { cpus: 8 },
                memory: { total: 32 * 1024 ** 3, free: 24 * 1024 ** 3 },
              },
            });
          }
          if (p.endsWith('/storage')) {
            return okJson({
              data: [
                {
                  storage: 'local-lvm',
                  active: 1,
                  avail: 200 * 1024 ** 3,
                  content: 'images,rootdir',
                },
              ],
            });
          }
          if (p.endsWith('/network')) {
            return okJson({
              data: [{ iface: 'vmbr0', type: 'bridge', active: 1, bridge_vlan_aware: 1 }],
            });
          }
          if (p.endsWith('/cluster/nextid')) return okJson({ data: '250' });
          if (p.endsWith('/cluster/resources'))
            return okJson({ data: [{ vmid: 9000, node: 'pve1', type: 'qemu' }] });
          if (p.endsWith('/qemu/9000/config'))
            return okJson({ data: { template: 1, scsi0: 'local-lvm:base-9000,size=10G' } });
          if (p.endsWith('/qemu/9000/clone') && init.method === 'POST')
            return okJson({ data: 'UPID:pve1:1:1:1:qmclone:9000:ops:' });
          if (p.includes('/tasks/') && p.endsWith('/status'))
            return okJson({ data: { status: 'stopped', exitstatus: 'OK' } });
          if (p.includes('/tasks/') && p.endsWith('/log')) return okJson({ data: [] });
          if (p.endsWith('/qemu/250/config') && init.method === 'PUT') {
            return { status: 500, ok: false, text: async () => 'post-clone config failed' };
          }
          return okJson({ data: [] });
        },
      },
    });
    const pStore = new PlanStore();
    let pCode = '';
    const provHandler = createProvisionGuestHandler({
      clientPool: partialPool,
      planSigningSecret: SIGNING_SECRET,
      planStore: pStore,
      approvalCodeNotifier: (i) => {
        pCode = i.approvalCode;
      },
      pollOptions: { maxPolls: 2, pollIntervalMs: 0, sleepFn: async () => undefined },
    });
    const provParams = {
      kind: 'qemu',
      node: 'pve1',
      hostname: 'vm-partial',
      storage: 'local-lvm',
      template_vmid: 9000,
      network: { bridge: 'vmbr0', ip: 'dhcp' },
      ssh_public_keys: SSH_KEY,
    };
    const pCtx = {
      inventory: { targets: [PVE_TARGET] },
      allowWrites: true,
      toolsetProfile: 'full' as const,
      principal: ADMIN_PRINCIPAL,
    };
    const pPrev = await provHandler({ target_id: 'pve-v3', params: provParams }, pCtx);
    const pLive = await provHandler(
      {
        target_id: 'pve-v3',
        dry_run: false,
        params: { ...provParams, plan_id: pPrev.data.plan_id, approval_code: pCode },
      },
      pCtx
    );
    expect(pLive.ok).toBe(false);
    expect(pLive.status).toBe('ERROR');
    expect(pLive.data.applied).toBe(false);
    expect(pLive.data.created).toBe(true);
    expect(pLive.summary).toContain('partial step failure');
  });

  it('REQ-119: fixes docsSchemaParser <header>/&amp;/depth cap, inventory :443/tls_ca_file, fileGuard UID/TOCTOU/maxBytes & complianceExport', () => {
    const html =
      '<html><head><title>HiddenHead</title></head><body><header>KeepHeader</header><main>Keep &amp;lt;tag&amp;gt;</main></body></html>';
    const extracted = extractReadableDocText(html);
    expect(extracted).not.toContain('HiddenHead');
    expect(extracted).toContain('KeepHeader');
    expect(extracted).toContain('Keep &lt;tag&gt;');

    // Deeply nested apidoc capped cleanly at MAX_SCHEMA_DEPTH without stack overflow
    let deep: Record<string, unknown> = {
      path: '/leaf',
      leaf: 1,
      info: { GET: { description: 'leaf' } },
    };
    for (let i = 0; i < 40; i += 1) {
      deep = { path: `/lvl-${i}`, children: [deep] };
    }
    const parsedDocs = parseProxmoxApiDocJs(`const apiSchema = ${JSON.stringify([deep])};`, 'pve');
    expect(parsedDocs.length).toBeLessThanOrEqual(35);

    // Inventory preserves explicit :443 and tls_ca_file
    const inv = parseFleetInventoryContent(
      JSON.stringify({
        targets: [
          {
            id: 'pve-443',
            kind: 'pve',
            host: 'https://pve.corp.local:443',
            token_id: 'a@pve!t',
            token_secret_env: 'TOK',
            tls_ca_file: '/config/ca.pem',
          },
        ],
      })
    );
    expect(inv.targets[0]?.port).toBe(443);
    expect(inv.targets[0]?.tlsCaFile).toBe('/config/ca.pem');

    // fileGuard maxBytes, expectedUid mismatch & TOCTOU dev/ino mismatch
    const dir = makeTempDir('mcp-v300-fg2-');
    const secFile = path.join(dir, 'secret.txt');
    fs.writeFileSync(secFile, '0123456789abcdef', { mode: 0o600 });
    fs.chmodSync(secFile, 0o600);
    expect(() => readSecureFileUtf8Sync(secFile, { maxBytes: 4 })).toThrow(/exceeds maximum/);
    expect(() => readSecureFileUtf8Sync(secFile, { expectedUid: 65_534 })).toThrow(/not owned by/);
    expect(() =>
      readSecureFileUtf8Sync(secFile, { statSyncFn: () => ({ dev: 999_999, ino: 999_999 }) })
    ).toThrow(/TOCTOU/);
    expect(readSecureFileUtf8Sync(secFile, { platform: 'win32' })).toBe('0123456789abcdef');

    // complianceExport XDG_STATE_HOME, symlink segment rejection & atomic write cleanup
    const xdgDir = makeTempDir('mcp-v300-xdg-');
    expect(resolveDefaultExportDir({ XDG_STATE_HOME: xdgDir })).toBe(
      path.join(xdgDir, 'mcp-proxmox-rest', 'exports')
    );
    const linkParent = path.join(dir, 'link-sub');
    fs.symlinkSync(xdgDir, linkParent);
    expect(() => assertConfinedExportDir(path.join(linkParent, 'nested'), dir)).toThrow(
      ProxmoxSecurityError
    );
    const outFile = path.join(dir, 'atomic.sarif');
    writeFileAtomic0600NoFollow(outFile, '{"ok":true}');
    expect(fs.readFileSync(outFile, 'utf8')).toBe('{"ok":true}');
  });
});

describe('REQ-120: Direct CLI entrypoint, SDK elicitInput adapter, httpSecurity & externalFetch branches', () => {
  it('REQ-120: covers src/cli.ts runDirectMain/attachIdempotentShutdown, SDK elicitInput accept/decline, httpSecurity & externalFetch abort', async () => {
    expect(isDirectEntrypoint(undefined, import.meta.url)).toBe(false);
    expect(isDirectEntrypoint('/nonexistent/entry.js', import.meta.url)).toBe(false);

    // runDirectMain success + error + idempotent shutdown
    const exits: number[] = [];
    const outs: string[] = [];
    const errs: string[] = [];
    const io: CliRuntimeIo = {
      isTTY: true,
      stdout: (c) => outs.push(c),
      stderr: (c) => errs.push(c),
    };
    await runDirectMain({ args: ['--version'], io, exitFn: (c) => exits.push(c) });
    expect(exits).toEqual([EXIT_SUCCESS]);
    await runDirectMain({
      args: ['serve', '--token-secret', 'leak'],
      io,
      exitFn: (c) => exits.push(c),
    });
    expect(exits[1]).toBe(EXIT_GUARDRAIL);

    // dispatchDirectCli serve --check & --http runtime + idempotent shutdown double-signal
    const checkOut = await dispatchDirectCli(
      ['serve', '--http', '--host', '127.0.0.1', '--port', '0', '--check'],
      io,
      { PROXMOX_HTTP_TOKEN: 'FAKE_TEST_ONLY_HTTP_TOKEN_0123456789ABCDEF' }
    );
    expect(checkOut.exitCode).toBe(EXIT_SUCCESS);
    expect(resolveDirectServeArgs([], false)).toEqual(['--stdio']);

    let closeCalls = 0;
    const sigHandlers = new Map<string, () => void>();
    const shutExits: number[] = [];
    let resolveShutExit!: () => void;
    const shutExitDone = new Promise<void>((r) => {
      resolveShutExit = r;
    });
    const shutdown = attachIdempotentShutdown(
      {
        mode: 'stdio',
        close: async () => {
          closeCalls += 1;
        },
      },
      (c) => {
        shutExits.push(c);
        resolveShutExit();
      },
      (sig, h) => sigHandlers.set(sig, h)
    );
    shutdown();
    shutdown(); // second call must be a no-op (idempotent!)
    await shutExitDone;
    expect(closeCalls).toBe(1);
    expect(shutExits).toEqual([EXIT_SUCCESS]);
    expect(sigHandlers.has('SIGTERM')).toBe(true);

    // Real MCP SDK elicitInput adapter (accept=true and decline=false)
    let elicitResult: { action: 'accept' | 'decline'; content?: { confirm: boolean } } = {
      action: 'accept',
      content: { confirm: true },
    };
    let observedElicit: boolean | undefined;
    const server = createProxmoxMcpServer({
      inventory: { targets: [PVE_TARGET] },
      allowWrites: false,
      toolsetProfile: 'full',
      handlers: {
        proxmox_get_cluster_health: async (_args, ctx) => {
          observedElicit = await ctx.elicitApproval?.('Confirm mutation?');
          return {
            ok: true,
            tool: 'proxmox_get_cluster_health',
            status: 'OK',
            summary: 'ok',
            data: {},
            warnings: [],
          };
        },
      },
    });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    const client = new Client(
      { name: 'elicit-test', version: '3.0.0' },
      { capabilities: { elicitation: {} } }
    );
    client.setRequestHandler(ElicitRequestSchema, async () => elicitResult);
    await server.connect(st);
    await client.connect(ct);
    try {
      await client.callTool({ name: 'proxmox_get_cluster_health', arguments: {} });
      expect(observedElicit).toBe(true);
      elicitResult = { action: 'decline' };
      await client.callTool({ name: 'proxmox_get_cluster_health', arguments: {} });
      expect(observedElicit).toBe(false);
    } finally {
      await client.close();
      await server.close();
    }

    // httpSecurity: SingleUseNonceStore eviction, LRU attacker stays blocked, NDJSON registerErrorHook + close drain
    const nonces = new SingleUseNonceStore(2);
    nonces.consumeOnce({ planId: 'p1', nonce: 'n1', expiresAtMs: 5000, nowMs: 1000 });
    nonces.consumeOnce({ planId: 'p2', nonce: 'n2', expiresAtMs: 6000, nowMs: 1000 });
    nonces.consumeOnce({ planId: 'p3', nonce: 'n3', expiresAtMs: 7000, nowMs: 1000 });
    expect(nonces.size()).toBe(2);

    let rlNow = 1000;
    const rl = new HttpSlidingWindowRateLimiter({
      maxRequests: 1,
      windowMs: 60_000,
      maxBuckets: 2,
      nowMs: () => rlNow,
    });
    expect(rl.allow('10.0.0.1')).toBe(true);
    rlNow = 1001;
    expect(rl.allow('10.0.0.2')).toBe(true);
    rlNow = 1002;
    expect(rl.allow('10.0.0.1')).toBe(false); // refreshes attacker to MRU ahead of 10.0.0.2
    rlNow = 1003;
    expect(rl.allow('10.0.0.3')).toBe(true); // evicts 10.0.0.2, NOT attacker 10.0.0.1!
    rlNow = 1004;
    expect(rl.allow('10.0.0.1')).toBe(false);

    const logDir = makeTempDir('mcp-v300-ndjson-');
    const logPath = path.join(logDir, 'audit.ndjson');
    const hookErrs: unknown[] = [];
    const sink = createNdjsonAuditSink(logPath);
    sink.registerErrorHook?.((e) => hookErrs.push(e));
    sink({
      ts: '2026-01-01T00:00:00Z',
      method: 'GET',
      path: '/healthz',
      status: 200,
      clientIp: '127.0.0.1',
      principalId: 'ops-test',
      durationMs: 1,
    });
    const closePromise = sink.close?.();
    sink({
      ts: '2026-01-01T00:00:00Z',
      method: 'GET',
      path: '/after-close',
      status: 200,
      clientIp: '127.0.0.1',
      principalId: 'ops-test',
      durationMs: 1,
    });
    await closePromise;
    expect(fs.readFileSync(logPath, 'utf8')).toContain('/healthz');
    expect(fs.readFileSync(logPath, 'utf8')).not.toContain('/after-close');
    expect(hookErrs).toHaveLength(0);

    // httpTransport: invalid Origin URL & non-http Origin scheme rejected with 403
    const srv = createStreamableHttpServer({
      auth: { bearerToken: 'FAKE_TEST_ONLY_HTTP_TOKEN_0123456789ABCDEF' },
    });
    await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve));
    const { port } = srv.address() as AddressInfo;
    try {
      const badOriginUrl = await new Promise<number>((resolve, reject) => {
        const req = http.request(
          {
            hostname: '127.0.0.1',
            port,
            path: '/healthz',
            method: 'GET',
            headers: { Origin: 'not a valid url' },
          },
          (res) => {
            res.resume();
            resolve(res.statusCode ?? 0);
          }
        );
        req.on('error', reject);
        req.end();
      });
      expect(badOriginUrl).toBe(403);

      const ftpOrigin = await new Promise<number>((resolve, reject) => {
        const req = http.request(
          {
            hostname: '127.0.0.1',
            port,
            path: '/healthz',
            method: 'GET',
            headers: { Origin: 'ftp://127.0.0.1' },
          },
          (res) => {
            res.resume();
            resolve(res.statusCode ?? 0);
          }
        );
        req.on('error', reject);
        req.end();
      });
      expect(ftpOrigin).toBe(403);
    } finally {
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    }

    // externalFetch pre-aborted & live-aborted signal
    const preAborted = new AbortController();
    preAborted.abort();
    await expect(
      safeExternalFetch(new URL('https://services.nvd.nist.gov/rest/json/cves/2.0'), {
        signal: preAborted.signal,
        dnsLookupFn: async () => [{ address: '93.184.216.34' }],
        fetchFn: async (_u, init) => {
          if (init?.signal?.aborted) {
            throw new Error('aborted');
          }
          return new Response('{}', { status: 200 });
        },
      })
    ).rejects.toThrow(/aborted/i);

    expect(EXIT_CONFIG).toBe(2);
  });

  it('REQ-120: exercises remaining edge branches across cli, runner, httpTransport, liveRoHandlers, liveCollector, oidcJwks, semaphore & cveMatcher', async () => {
    // 1. src/cli.ts: real entrypoint match, maybeRunDirectMain true/false, buildDefaultMainOptions defaults, stdout+stderr & failing runtime.close()
    expect(isDirectEntrypoint('', import.meta.url)).toBe(false);
    const realSelf = path.resolve('package.json');
    const realSelfUrl = pathToFileURL(fs.realpathSync(realSelf)).href;
    expect(isDirectEntrypoint(realSelf, realSelfUrl)).toBe(true);
    let directRan = false;
    expect(
      maybeRunDirectMain(realSelf, realSelfUrl, async () => {
        directRan = true;
      })
    ).toBe(true);
    expect(directRan).toBe(true);
    expect(maybeRunDirectMain('', realSelfUrl, async () => undefined)).toBe(false);

    const defaults = buildDefaultMainOptions();
    expect(typeof defaults.exitFn).toBe('function');
    const defaultExits: number[] = [];
    await runDirectMain({ args: ['--version'], exitFn: (c) => defaultExits.push(c) });
    await runDirectMain({ args: ['--unknown-subcmd-v300'], exitFn: (c) => defaultExits.push(c) });
    expect(defaultExits).toEqual([EXIT_SUCCESS, EXIT_CONFIG]);

    // Exercise default registerSignal path and remove listeners immediately
    const procExits: number[] = [];
    let resolveProcExit!: () => void;
    const procExitDone = new Promise<void>((r) => {
      resolveProcExit = r;
    });
    const procShutdown = attachIdempotentShutdown(
      { mode: 'stdio', close: async () => undefined },
      (c) => {
        procExits.push(c);
        resolveProcExit();
      },
      defaults.registerSignal
    );
    process.removeListener('SIGINT', procShutdown);
    process.removeListener('SIGTERM', procShutdown);
    procShutdown();
    await procExitDone;
    expect(procExits).toEqual([EXIT_SUCCESS]);

    const liveSignals = new Map<string, () => void>();
    const liveExits: number[] = [];
    let resolveLiveExit!: () => void;
    const liveExitDone = new Promise<void>((r) => {
      resolveLiveExit = r;
    });
    const quietIo: CliRuntimeIo = { isTTY: true, stdout: () => undefined, stderr: () => undefined };
    await runDirectMain({
      args: ['serve', '--http', '--host', '127.0.0.1', '--port', '0'],
      io: quietIo,
      env: { PROXMOX_HTTP_TOKEN: 'FAKE_TEST_ONLY_HTTP_TOKEN_0123456789ABCDEF' },
      exitFn: (c) => {
        liveExits.push(c);
        resolveLiveExit();
      },
      registerSignal: (sig, h) => liveSignals.set(sig, h),
    });
    expect(liveSignals.has('SIGTERM')).toBe(true);
    liveSignals.get('SIGTERM')?.();
    await liveExitDone;
    expect(liveExits).toEqual([EXIT_SUCCESS]);

    const rejectExits: number[] = [];
    let resolveRejExit!: () => void;
    const rejExitDone = new Promise<void>((r) => {
      resolveRejExit = r;
    });
    const rejShutdown = attachIdempotentShutdown(
      { mode: 'stdio', close: async () => Promise.reject(new Error('close-err')) },
      (c) => {
        rejectExits.push(c);
        resolveRejExit();
      },
      () => undefined
    );
    rejShutdown();
    await rejExitDone;
    expect(rejectExits).toEqual([EXIT_SUCCESS]);

    // 2. src/cli/runner.ts: async doctor --live & export-compliance dispatch paths
    const docLive = await dispatchDirectCli(['doctor', '--live'], quietIo, {
      PROXMOX_INVENTORY_FILE: '/nonexistent-v300-doc.yaml',
    });
    expect(docLive.exitCode).toBeGreaterThan(0);
    const expComp = await dispatchDirectCli(
      ['export-compliance', '--inventory', '/nonexistent-v300-exp.yaml'],
      quietIo,
      { PROXMOX_INVENTORY_FILE: '/nonexistent-v300-exp.yaml' }
    );
    expect(expComp.exitCode).toBeGreaterThan(0);

    // 3. src/mcp/httpTransport.ts: invalid publicOrigin, IPv6 Origin allowlist & localhost healthz
    const httpSrv = createStreamableHttpServer({
      auth: { bearerToken: 'FAKE_TEST_ONLY_HTTP_TOKEN_0123456789ABCDEF' },
      publicOrigin: ':::not-a-url:::',
      allowedHosts: ['[::1]', 'localhost'],
    });
    await new Promise<void>((resolve) => httpSrv.listen(0, '127.0.0.1', resolve));
    const httpPort = (httpSrv.address() as AddressInfo).port;
    try {
      const reqStatus = (headers: Record<string, string>) =>
        new Promise<number>((resolve, reject) => {
          const req = http.request(
            { hostname: '127.0.0.1', port: httpPort, path: '/healthz', method: 'GET', headers },
            (res) => {
              res.resume();
              resolve(res.statusCode ?? 0);
            }
          );
          req.on('error', reject);
          req.end();
        });
      expect(await reqStatus({ Host: 'localhost', Origin: 'http://[::1]:8787' })).toBe(200);
      expect(await reqStatus({ Host: 'localhost', Origin: 'https://blocked.example' })).toBe(403);
      expect(await reqStatus({ Host: '   ' })).toBe(403);
    } finally {
      await new Promise<void>((resolve) => httpSrv.close(() => resolve()));
    }

    // 4. src/mcp/liveRoHandlers.ts: diagnostic overrides, pagination, live blast defaults & configDiff options
    const baseDir = makeTempDir('mcp-v300-ro-');
    const baseFile = path.join(baseDir, 'golden.json');
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const pubPemPath = path.join(baseDir, 'pub.pem');
    const sigPath = path.join(baseDir, 'golden.sig');
    const canonicalBody = '{"a":1}';
    fs.writeFileSync(baseFile, canonicalBody, { mode: 0o600 });
    fs.writeFileSync(pubPemPath, publicKey.export({ type: 'spki', format: 'pem' }), {
      mode: 0o600,
    });
    fs.writeFileSync(
      sigPath,
      crypto.sign(null, Buffer.from(canonicalBody), privateKey).toString('base64'),
      {
        mode: 0o600,
      }
    );
    const expectedHash = crypto.createHash('sha256').update(canonicalBody).digest('hex');

    const roPool = new TargetClientPool({
      env: { PVE_V3_SECRET: 'tok' },
      clientOptions: {
        fetchFn: async (url) => {
          const p = new URL(url).pathname;
          if (p.endsWith('/cluster/status')) {
            return okJson({
              data: [
                { type: 'cluster', quorate: 1 },
                { type: 'node', name: 'pve1', online: 1 },
              ],
            });
          }
          if (p.endsWith('/nodes')) {
            return okJson({
              data: [{ node: 'pve1', status: 'online', cpu: 0.2, mem: 4e9, maxmem: 16e9 }],
            });
          }
          if (p.endsWith('/nodes/pve1/ceph/status')) {
            return okJson({ data: { health: { status: 'HEALTH_WARN' } } });
          }
          return okJson({ data: [] });
        },
      },
    });
    const roHandlers = createLiveRoHandlers({
      clientPool: roPool,
      diffOptions: { fileOptions: { allowedBaseDir: baseDir } },
    });
    const roCtx = {
      inventory: { targets: [PVE_TARGET] },
      allowWrites: false,
      toolsetProfile: 'full' as const,
      principal: ADMIN_PRINCIPAL,
    };
    const bkpRes = await roHandlers.proxmox_audit_backup_coverage!(
      {
        params: {
          rpo_hours: 12,
          snapshot_max_age_days: 5,
          snapshot: {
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
          },
        },
      },
      roCtx
    );
    expect(bkpRes.ok).toBe(true);
    const wlPage = await roHandlers.proxmox_inspect_workloads!(
      {
        limit: 1,
        offset: 0,
        params: {
          snapshot: {
            quorate: true,
            nodes: [],
            failedTaskCount: 0,
            storagePools: [],
            disks: [],
            workloads: [
              {
                vmid: 100,
                node: 'pve1',
                name: 'w1',
                kind: 'qemu',
                status: 'running',
                cpuPct: 10,
                ramPct: 20,
                tags: [],
              },
              {
                vmid: 101,
                node: 'pve1',
                name: 'w2',
                kind: 'lxc',
                status: 'running',
                cpuPct: 10,
                ramPct: 20,
                tags: [],
              },
            ],
            datacenterFirewallEnabled: true,
            firewallRules: [],
            pbsDatastores: [],
            backups: [],
            snapshots: [],
          },
        },
      },
      roCtx
    );
    expect((wlPage.data.page as { items: unknown[] }).items).toHaveLength(1);
    const liveBlast = await roHandlers.proxmox_evaluate_change_blast_radius!(
      { target_id: 'pve-v3', params: { target_node: 'pve1', action_summary: 'reboot pve1' } },
      roCtx
    );
    expect(liveBlast.ok).toBe(true);
    const explicitBlast = await roHandlers.proxmox_evaluate_change_blast_radius!(
      {
        target_id: 'pve-v3',
        params: {
          totalVotingNodes: 3,
          onlineVotingNodes: 3,
          nodesRemovedByAction: 1,
          clusterRamTotalGb: 64,
          clusterRamUsedGb: 20,
          targetNodeRamTotalGb: 16,
          cephDegraded: false,
        },
      },
      roCtx
    );
    expect(explicitBlast.ok).toBe(true);
    const diffRes = await roHandlers.proxmox_diff_config!(
      {
        params: {
          baseline_path: baseFile,
          live_config: { a: 1 },
          expected_sha256: expectedHash,
          signature_file_path: sigPath,
          ed25519_public_key_path: pubPemPath,
        },
      },
      roCtx
    );
    expect(diffRes.ok).toBe(true);
    const clampedQuery = await roHandlers.proxmox_query_readonly!(
      { target_id: 'pve-v3', params: { path: '/api2/json/nodes', query: { limit: 0 } } },
      roCtx
    );
    expect(clampedQuery.ok).toBe(true);
    const rpoOnly = await roHandlers.proxmox_audit_backup_coverage!(
      {
        params: {
          rpo_hours: 6,
          snapshot: {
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
          },
        },
      },
      roCtx
    );
    expect(rpoOnly.ok).toBe(true);

    // 5. src/proxmox/liveCollector.ts: workloads warnings, PBS prune fallback & component dedup
    const wlWarnClient = new ProxmoxRestClient(PVE_TARGET, 'tok', {
      fetchFn: async (url) => {
        const p = new URL(url).pathname;
        if (p.endsWith('/cluster/resources')) {
          const many = Array.from({ length: 52 }, (_, i) => ({
            type: 'qemu',
            vmid: 100 + i,
            node: 'pve1',
            name: `vm-${i}`,
            status: 'running',
          }));
          return okJson({ data: many });
        }
        if (p.endsWith('/qemu/100/config')) {
          return { status: 500, ok: false, text: async () => 'err' };
        }
        if (p.endsWith('/nodes')) return okJson({ data: [{ node: 'pve1', status: 'online' }] });
        if (p.endsWith('/apt/versions')) {
          return okJson({
            data: [
              { Package: 'pve-manager', Version: '8.2.2' },
              { Package: 'pve-manager', Version: '8.2.2' },
            ],
          });
        }
        return okJson({ data: [] });
      },
    });
    const wlSnap = await collectLiveFleetSnapshot(wlWarnClient, PVE_TARGET, 1000, 'workloads');
    expect((wlSnap.warnings ?? []).length).toBeGreaterThan(0);
    const dedupComps = await collectLiveComponents(wlWarnClient, PVE_TARGET);
    expect(dedupComps.filter((c) => c.component === 'pve-manager')).toHaveLength(1);

    const pbsTarget: FleetTarget = {
      id: 'pbs-v3',
      name: 'PBS v3',
      kind: 'pbs',
      host: 'https://pbs.corp.local',
      port: 8007,
      tokenId: 'a@pbs!t',
      tokenSecretEnv: 'PBS_TOK',
      allowWrites: false,
      tags: [],
    };
    const pbsClient = new ProxmoxRestClient(pbsTarget, 'tok', {
      fetchFn: async (url) => {
        const p = new URL(url).pathname;
        if (p.endsWith('/status/datastore-usage')) {
          return okJson({
            data: [{ store: 'main', used: 100, total: 1000, 'prune-configured': true }],
          });
        }
        if (p.endsWith('/config/prune') || p.endsWith('/admin/prune')) {
          return { status: 403, ok: false, text: async () => 'denied' };
        }
        return okJson({ data: [] });
      },
    });
    const pbsSnap = await collectLiveFleetSnapshot(pbsClient, pbsTarget, 1000, 'full');
    expect(pbsSnap.pbsDatastores[0]?.pruneConfigured).toBe(true);

    // 6. src/security/oidcJwks.ts: default fetch/dns pinned path, explicit allowedHosts, bad alg/malformed JWK & >64 kid eviction
    const { publicKey: ecPub, privateKey: ecPriv } = crypto.generateKeyPairSync('ec', {
      namedCurve: 'P-256',
    });
    const makeEcJwt = (kid: string): string => {
      const h = Buffer.from(JSON.stringify({ alg: 'ES256', typ: 'JWT', kid })).toString(
        'base64url'
      );
      const p = Buffer.from(
        JSON.stringify({
          iss: 'https://idp.example',
          aud: 'mcp',
          sub: 'u1',
          exp: Math.floor(Date.now() / 1000) + 300,
          iat: Math.floor(Date.now() / 1000) - 5,
          mcp_role: 'viewer',
          scope: 'proxmox:read',
        })
      ).toString('base64url');
      const sig = crypto.sign('sha256', Buffer.from(`${h}.${p}`), {
        key: ecPriv,
        dsaEncoding: 'ieee-p1363',
      });
      return `${h}.${p}.${sig.toString('base64url')}`;
    };
    const defaultNetVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://localhost:59999/jwks.json',
      issuer: 'https://idp.example',
      audience: 'mcp',
      expectedAlg: 'ES256',
      timeoutMs: 250,
      urlPolicy: { allowedHosts: ['localhost'], allowedCidrs: ['127.0.0.1/32', '::1/128'] },
    });
    await expect(defaultNetVerifier.verifyToken(makeEcJwt('k1'))).rejects.toThrow();

    const validJwk = {
      ...(ecPub.export({ format: 'jwk' }) as Record<string, unknown>),
      kid: 'good',
      use: 'sig',
      alg: 'ES256',
    };
    const allowHostVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example/jwks.json',
      issuer: 'https://idp.example',
      audience: 'mcp',
      expectedAlg: 'ES256',
      urlPolicy: { allowedHosts: ['idp.example'] },
      fetchFn: async () => ({
        ok: true,
        status: 200,
        text: async () =>
          JSON.stringify({
            keys: [
              { kty: 'EC', crv: 'P-256', kid: 'wrong-alg', alg: 'RS256', x: 'a', y: 'b' },
              { kty: 'EC', crv: 'P-256', kid: 'malformed', alg: 'ES256', x: '!!!', y: '!!!' },
              validJwk,
            ],
          }),
      }),
    });
    expect(await allowHostVerifier.verifyToken(makeEcJwt('good'))).not.toBeNull();
    expect(await allowHostVerifier.verifyToken(makeEcJwt('malformed'))).toBeNull();
    // 66 distinct unknown kids trigger MAX_UNKNOWN_KID_ENTRIES (64) FIFO eviction
    for (let i = 0; i < 66; i += 1) {
      expect(await allowHostVerifier.verifyToken(makeEcJwt(`unk-${i}`))).toBeNull();
    }

    // 7. src/semaphore/client.ts: urlPolicy with allowedHosts+CIDRs, non-Error throw, expired dry-run & 1024 cap
    let semClock = 1_000_000;
    const semErrClient = new SemaphoreRestClient({
      baseUrl: 'https://sem.corp.local/sub',
      apiToken: 'FAKE_SEM_TOKEN',
      projectId: 1,
      allowedTemplateIds: [10],
      urlPolicy: { allowedHosts: ['sem.corp.local'], allowedCidrs: ['10.0.0.0/8'] },
      dnsLookupFn: async () => [{ address: '10.0.0.5' }],
      fetchFn: async () => {
        const rawErr: unknown = 'raw-string-error';
        return Promise.reject(rawErr as Error);
      },
    });
    await expect(semErrClient.listAllowlistedTemplates()).rejects.toThrow(/raw-string-error/);

    let taskSeq = 1;
    const semCapClient = new SemaphoreRestClient({
      baseUrl: 'https://sem.corp.local',
      apiToken: 'FAKE_SEM_TOKEN',
      projectId: 1,
      allowedTemplateIds: [10],
      nowMs: () => semClock,
      urlPolicy: { offlineMode: false },
      fetchFn: async (url, init) => {
        if (init.method === 'GET' && url.includes('/tasks/')) {
          return {
            ok: true,
            status: 200,
            text: async () =>
              JSON.stringify({
                id: taskSeq,
                template_id: 10,
                status: 'success',
                dry_run: true,
                created: new Date(semClock - 1000).toISOString(),
              }),
          };
        }
        return {
          ok: true,
          status: 201,
          text: async () =>
            JSON.stringify({ id: 5000 + taskSeq, template_id: 10, status: 'waiting' }),
        };
      },
    });
    // First apply expires after 20m -> pruned on next call, then fill > 1024 to hit eviction cap
    await semCapClient.dispatchTemplate({ templateId: 10, mode: 'apply', dryRunTaskId: 1 });
    semClock += 20 * 60_000;
    for (let i = 2; i <= 1027; i += 1) {
      taskSeq = i;
      await semCapClient.dispatchTemplate({ templateId: 10, mode: 'apply', dryRunTaskId: i });
    }
    await semCapClient.close();

    // 8. src/services/cveMatcher.ts: tilde/undefined dpkg ordering & malformed/inclusive NVD entries
    expect(compareDpkgVersions('8.2.1~beta1-1', '8.2.1-1')).toBeLessThan(0);
    expect(compareDpkgVersions('8.2.1', '8.2.1a')).toBeLessThan(0);
    const parsedNvd = parseNvdV2Payload(
      JSON.stringify({
        vulnerabilities: [
          null,
          { cve: null },
          {
            cve: {
              id: 'CVE-2026-8001',
              descriptions: [{ lang: 'es', value: 'ignorado' }],
              configurations: [
                {
                  nodes: [
                    {},
                    {
                      cpeMatch: [
                        { vulnerable: false, versionEndExcluding: '9.0.0' },
                        {
                          vulnerable: true,
                          criteria: 'cpe:2.3:a:proxmox:proxmox_ve:*:*:*:*:*:*:*:*',
                          versionEndIncluding: '8.2.2',
                        },
                      ],
                    },
                  ],
                },
                {},
              ],
            },
          },
          {
            cve: {
              id: 'CVE-2026-8002',
              descriptions: [{ lang: 'en', value: 'unrelated package' }],
              configurations: [
                {
                  nodes: [
                    {
                      cpeMatch: [
                        {
                          vulnerable: true,
                          criteria: 'cpe:2.3:a:other:app',
                          versionEndExcluding: '1.0',
                        },
                      ],
                    },
                  ],
                },
              ],
            },
          },
        ],
      })
    );
    expect(parsedNvd).toHaveLength(1);
    expect(parsedNvd[0]?.fixedInclusive).toBe(true);
  });
});
