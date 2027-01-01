// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { FleetInventory, FleetTarget } from '../src/config/inventory.js';
import { createExportGuestBlueprintHandler } from '../src/mcp/blueprintHandler.js';
import { createLiveRoHandlers } from '../src/mcp/liveRoHandlers.js';
import { createProvisionGuestHandler } from '../src/mcp/provisionHandler.js';
import {
  ALL_TOOL_DESCRIPTORS,
  MAX_MCP_TOOLS,
  MUTATION_TOOL_NAMES,
  getToolInputSchema,
  selectAuthorizedTools,
} from '../src/mcp/toolCatalog.js';
import {
  collectLiveGuestBlueprintData,
  collectLiveGuestDriftBaseline,
} from '../src/proxmox/guestBlueprintCollector.js';
import { TargetClientPool } from '../src/proxmox/liveCollector.js';
import { PlanStore } from '../src/proxmox/planStore.js';
import type { RestFetchFn, RestFetchResponse } from '../src/proxmox/restClient.js';
import { createFullRuntimeHandlers, loadRuntimeConfigFromEnv } from '../src/runtime/bootstrap.js';
import { ROLE_DEFAULT_SCOPES, type ScopedPrincipal } from '../src/security/rbac.js';
import type { ProxmoxServerContext } from '../src/server.js';
import {
  diffConfigAgainstBaseline,
  readVerifiedBaselineDocument,
  resolveBaselineFileLocation,
  saveGoldenSnapshot0600,
} from '../src/services/configDiff.js';
import {
  boundManifestForInlineResponse,
  buildCompactManifestSummary,
  buildDefaultManifestFilename,
  buildGuestDriftBaseline,
  buildManifestFromLiveCapture,
  buildManifestFromProvision,
  evaluateDecommissionGate,
  isGuestManifestObject,
  resolveDefaultManifestDir,
  validateManifestFilename,
  validateManifestWriteTarget,
  writeFileExclusive0600NoFollow,
  writeGuestManifest0600,
  type LiveGuestCaptureBundle,
} from '../src/services/guestBlueprint.js';
import {
  boundArray,
  computeSshKeyFingerprint,
  createNetworkSanitizerState,
  decodeProxmoxSshKeys,
  extractSshKeyFingerprints,
  sanitizeNetworkString,
  sanitizeNetworkValue,
} from '../src/services/guestBlueprintSanitizer.js';

const TMP_DIRS: string[] = [];
const FIXED_NOW_MS = Date.parse('2027-01-01T15:00:00.000Z');
const SAMPLE_ED25519_KEY =
  'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@example';
const SIGNING_SECRET = 'fake-v310-plan-signing-secret-0123456789abcdef';

function makeTmpDir(prefix = 'v310-bp-'): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  fs.chmodSync(dir, 0o700);
  TMP_DIRS.push(dir);
  return dir;
}

afterEach(() => {
  while (TMP_DIRS.length > 0) {
    const dir = TMP_DIRS.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

const PVE_TARGET: FleetTarget = {
  id: 'pve-prod',
  name: 'PVE Prod',
  kind: 'pve',
  host: 'https://10.10.0.10:8006',
  port: 8006,
  tokenId: 'ops@pve!mcp',
  tokenSecretEnv: 'PVE_PROD_SECRET',
  allowWrites: true,
  tags: ['prod'],
};

const PBS_TARGET: FleetTarget = {
  id: 'pbs-main',
  name: 'PBS Main',
  kind: 'pbs',
  host: 'https://10.10.0.20:8007',
  port: 8007,
  tokenId: 'ops@pbs!mcp',
  tokenSecretEnv: 'PBS_MAIN_SECRET',
  allowWrites: false,
  tags: [],
};

const PDM_TARGET: FleetTarget = {
  id: 'pdm-ro',
  name: 'PDM RO',
  kind: 'pdm',
  host: 'https://10.10.0.30:8443',
  port: 8443,
  tokenId: 'ops@pdm!mcp',
  tokenSecretEnv: 'PDM_RO_SECRET',
  allowWrites: false,
  tags: [],
};

const INVENTORY_WITH_PBS: FleetInventory = { targets: [PVE_TARGET, PBS_TARGET, PDM_TARGET] };
const INVENTORY_PVE_ONLY: FleetInventory = { targets: [PVE_TARGET] };

function makePrincipal(role: 'viewer' | 'secops' | 'operator' | 'admin'): ScopedPrincipal {
  return {
    principalId: `principal-${role}`,
    authMethod: 'jwt_pem',
    role,
    scopes: new Set(ROLE_DEFAULT_SCOPES[role]),
    toolsetProfile: 'full',
  };
}

function makeCtx(
  principal: ScopedPrincipal | undefined,
  inventory: FleetInventory = INVENTORY_WITH_PBS,
  allowWrites = false
): ProxmoxServerContext {
  return {
    inventory,
    toolsetProfile: 'full',
    allowWrites,
    ...(principal !== undefined ? { principal } : {}),
  };
}

function jsonResponse(data: unknown, status = 200): RestFetchResponse {
  return {
    status,
    ok: status >= 200 && status < 300,
    text: async () => JSON.stringify(data),
  };
}

function createBlueprintMockFetch(opts?: {
  readonly denyPaths?: readonly string[];
  readonly pveConfig?: Record<string, unknown>;
  readonly pbsVerified?: boolean;
  readonly pbsAgeHours?: number;
  readonly vzdumpAgeHours?: number;
  readonly includeVzdump?: boolean;
  readonly pbsSnapshotsEmpty?: boolean;
}): RestFetchFn {
  const deny = new Set(opts?.denyPaths ?? []);
  const nowSec = Math.floor(FIXED_NOW_MS / 1000);
  const pbsSec = nowSec - (opts?.pbsAgeHours ?? 2) * 3600;
  const vzSec = nowSec - (opts?.vzdumpAgeHours ?? 4) * 3600;

  return async (url) => {
    const parsed = new URL(url);
    const full = `${parsed.pathname}${parsed.search}`;
    for (const denied of deny) {
      if (full.includes(denied)) {
        return jsonResponse({ data: null, errors: { perm: '403 Forbidden' } }, 403);
      }
    }
    if (parsed.port === '8007') {
      if (parsed.pathname === '/api2/json/admin/datastore') {
        return jsonResponse({ data: [{ store: 'backups' }, { store: '' }] });
      }
      if (parsed.pathname === '/api2/json/admin/datastore/backups/snapshots') {
        if (opts?.pbsSnapshotsEmpty) return jsonResponse({ data: [] });
        return jsonResponse({
          data: [
            {
              'backup-type': 'ct',
              'backup-id': '210',
              'backup-time': pbsSec,
              ns: 'prod',
              verification: { state: opts?.pbsVerified === false ? 'failed' : 'ok' },
            },
            {
              'backup-type': 'vm',
              'backup-id': '999',
              'backup-time': pbsSec,
              verification: { state: 'ok' },
            },
            { 'backup-type': '', 'backup-id': '210', 'backup-time': 0 },
          ],
        });
      }
      return jsonResponse({ data: [] });
    }

    if (parsed.pathname === '/api2/json/nodes/pve01/lxc/210/config') {
      return jsonResponse({
        data: opts?.pveConfig ?? {
          hostname: 'api-staging',
          cores: 2,
          memory: 2048,
          swap: 512,
          onboot: 1,
          unprivileged: 1,
          ostype: 'ubuntu',
          arch: 'amd64',
          nameserver: '10.10.0.53',
          description: 'API container PVEAPIToken=user@pve!tok=fake-secret-value-123456',
          tags: 'staging;web',
          features: 'nesting=1,keyctl=1',
          rootfs: 'local-lvm:vm-210-disk-0,size=20G',
          mp0: '/mnt/shared,mp=/data,size=500M',
          net0: 'name=eth0,bridge=vmbr0,hwaddr=BC:24:11:AA:BB:CC,ip=10.10.20.50/24,gw=10.10.20.1,ip6=fd00::50/64,gw6=fd00::1,tag=20,firewall=1',
          net1: 'name=eth1,bridge=vmbr1,ip=10.10.30.50/24',
          digest: 'abcdef1234567890',
          cipassword: 'fake-cleartext-password-should-redact',
        },
      });
    }
    if (parsed.pathname === '/api2/json/nodes/pve01/lxc/210/pending') {
      return jsonResponse({ data: [{ key: 'memory', value: 2048, pending: 4096 }] });
    }
    if (parsed.pathname === '/api2/json/nodes/pve01/lxc/210/status/current') {
      return jsonResponse({ data: { status: 'running', uptime: 12345, vmid: 210 } });
    }
    if (parsed.pathname === '/api2/json/nodes/pve01/lxc/210/firewall/options') {
      return jsonResponse({ data: { enable: 1, policy_in: 'DROP', digest: 'fwopt1' } });
    }
    if (parsed.pathname === '/api2/json/nodes/pve01/lxc/210/firewall/rules') {
      return jsonResponse({
        data: [
          {
            pos: 0,
            type: 'in',
            action: 'ACCEPT',
            proto: 'tcp',
            dport: '443',
            source: '10.10.20.0/24',
            digest: 'r1',
          },
        ],
      });
    }
    if (parsed.pathname === '/api2/json/nodes/pve01/lxc/210/firewall/aliases') {
      return jsonResponse({ data: [{ name: 'mgmt', cidr: '10.10.99.0/24' }] });
    }
    if (parsed.pathname === '/api2/json/nodes/pve01/lxc/210/firewall/ipset') {
      return jsonResponse({ data: [{ name: 'trusted' }, { name: '' }] });
    }
    if (parsed.pathname === '/api2/json/nodes/pve01/lxc/210/firewall/ipset/trusted') {
      return jsonResponse({ data: [{ cidr: '10.10.88.5/32' }] });
    }
    if (parsed.pathname === '/api2/json/nodes/pve01/lxc/210/snapshot') {
      return jsonResponse({ data: [{ name: 'pre-upgrade' }, { name: 'current' }] });
    }
    if (parsed.pathname === '/api2/json/cluster/ha/resources') {
      return jsonResponse({
        data: [{ sid: 'ct:210', group: 'ha-core', state: 'started', digest: 'ha1' }],
      });
    }
    if (parsed.pathname === '/api2/json/cluster/replication') {
      return jsonResponse({ data: [{ id: '210-0', guest: 210, target: 'pve02' }] });
    }
    if (parsed.pathname === '/api2/json/cluster/backup') {
      return jsonResponse({
        data: [
          { id: 'job-all', enabled: 1, all: 1, storage: 'pbs-main' },
          { id: 'job-disabled', enabled: 0, all: 1, storage: 'local' },
          { id: 'job-other-node', enabled: 1, node: 'pve09', all: 1, storage: 'local' },
          { id: 'job-excluded', enabled: 1, all: 1, exclude: '210', storage: 'local' },
          { id: 'job-explicit', enabled: 1, vmid: '210,211', storage: 'local' },
        ],
      });
    }
    if (parsed.pathname === '/api2/json/pools') {
      return jsonResponse({
        data: [
          { poolid: 'apps', members: [{ vmid: 210 }] },
          { poolid: 'other', members: [{ vmid: 999 }] },
        ],
      });
    }
    if (parsed.pathname === '/api2/json/access/acl') {
      return jsonResponse({
        data: [
          { path: '/vms/210', ugid: 'ops@pve', roleid: 'PVEVMUser' },
          { path: '/vms/999', ugid: 'other@pve', roleid: 'PVEVMUser' },
        ],
      });
    }
    if (parsed.pathname === '/api2/json/nodes/pve01/storage') {
      return jsonResponse({
        data: [
          { storage: 'local', active: 1, content: 'vztmpl,backup' },
          { storage: 'nfs-inactive', active: 0, content: 'backup' },
          { storage: 'local-lvm', active: 1, content: 'rootdir,images' },
          { storage: '', active: 1, content: 'backup' },
        ],
      });
    }
    if (parsed.pathname === '/api2/json/nodes/pve01/storage/local/content') {
      if (opts?.includeVzdump === false) return jsonResponse({ data: [] });
      return jsonResponse({
        data: [
          {
            volid: 'local:backup/vzdump-lxc-210-2027_01_01.tar.zst',
            ctime: vzSec,
            size: 50_000_000,
            protected: 1,
          },
          { volid: '', ctime: 0 },
        ],
      });
    }
    return jsonResponse({ data: null }, 404);
  };
}

describe('REQ-127..REQ-135: v3.2.0 Guest Blueprints, Provisioning Manifests & Pre-Delete Tombstones', () => {
  it('REQ-127: registers proxmox_export_guest_blueprint in 30-tool catalog, enforces PVE-only and dual RBAC write_file gate', async () => {
    expect(MAX_MCP_TOOLS).toBe(30);
    expect(ALL_TOOL_DESCRIPTORS).toHaveLength(30);
    expect(MUTATION_TOOL_NAMES.size).toBe(6);

    const desc = ALL_TOOL_DESCRIPTORS.find((t) => t.name === 'proxmox_export_guest_blueprint')!;
    expect(desc.isMutation).toBe(false);
    expect(desc.requiredScope).toBe('proxmox:read');
    expect(desc.profiles).toEqual(['full', 'sre-ro', 'secops-audit', 'vmware-migration']);
    expect(
      selectAuthorizedTools({ serverProfile: 'pbs-backup' }).some(
        (t) => t.name === 'proxmox_export_guest_blueprint'
      )
    ).toBe(false);
    expect(
      selectAuthorizedTools({ serverProfile: 'sre-ro', principal: makePrincipal('viewer') }).some(
        (t) => t.name === 'proxmox_export_guest_blueprint'
      )
    ).toBe(true);

    // Zod schema rejects invalid unknown keys
    const schema = getToolInputSchema('proxmox_export_guest_blueprint');
    expect(
      schema.safeParse({
        target_id: 'pve-prod',
        params: { node: 'pve01', kind: 'lxc', vmid: 210, purpose: 'pre_delete' },
      }).success
    ).toBe(true);
    expect(
      schema.safeParse({
        params: { node: 'pve01', kind: 'lxc', vmid: 210, unexpected: true },
      }).success
    ).toBe(false);

    const manifestDir = makeTmpDir();
    const pool = new TargetClientPool({
      env: {
        PVE_PROD_SECRET: 'fake-pve-sec',
        PBS_MAIN_SECRET: 'fake-pbs-sec',
        PDM_RO_SECRET: 'fake-pdm-sec',
      },
      clientOptions: { fetchFn: createBlueprintMockFetch() },
    });
    const handler = createExportGuestBlueprintHandler({
      clientPool: pool,
      manifestDir,
      nowMs: () => FIXED_NOW_MS,
    });

    // Fail-closed on PBS and PDM targets
    await expect(
      handler(
        { target_id: 'pbs-main', params: { node: 'pve01', kind: 'lxc', vmid: 210 } },
        makeCtx(makePrincipal('admin'))
      )
    ).rejects.toThrow(/pve.*only/i);
    await expect(
      handler(
        { target_id: 'pdm-ro', params: { node: 'pve01', kind: 'lxc', vmid: 210 } },
        makeCtx(makePrincipal('admin'))
      )
    ).rejects.toThrow(/pve.*only/i);

    // Viewer can read in-memory JSON (write_file=false), but is blocked on write_file=true
    const viewerOk = await handler(
      { target_id: 'pve-prod', params: { node: 'pve01', kind: 'lxc', vmid: 210 } },
      makeCtx(makePrincipal('viewer'))
    );
    expect(viewerOk.ok).toBe(true);
    expect(viewerOk.data.written).toBe(false);

    await expect(
      handler(
        {
          target_id: 'pve-prod',
          params: { node: 'pve01', kind: 'lxc', vmid: 210, write_file: true },
        },
        makeCtx(makePrincipal('viewer'))
      )
    ).rejects.toThrow(/proxmox:audit.*proxmox:mutate/i);

    await expect(
      handler(
        {
          target_id: 'pve-prod',
          params: { node: 'pve01', kind: 'lxc', vmid: 210, write_file: true },
        },
        makeCtx(undefined)
      )
    ).rejects.toThrow(/proxmox:audit.*proxmox:mutate/i);

    // Operator (proxmox:mutate) and secops (proxmox:audit) CAN write files
    const opRes = await handler(
      {
        target_id: 'pve-prod',
        params: {
          node: 'pve01',
          kind: 'lxc',
          vmid: 210,
          write_file: true,
          filename: 'op-capture.manifest.json',
        },
      },
      makeCtx(makePrincipal('operator'))
    );
    expect(opRes.ok).toBe(true);
    expect(opRes.data.written).toBe(true);

    const secRes = await handler(
      {
        target_id: 'pve-prod',
        params: {
          node: 'pve01',
          kind: 'lxc',
          vmid: 210,
          write_file: true,
          inline_manifest: true,
          manifest_subdir: 'secops',
          filename: 'secops-capture.manifest.json',
        },
      },
      makeCtx(makePrincipal('secops'))
    );
    expect(secRes.ok).toBe(true);
    expect(secRes.data.manifest).toBeDefined();

    // Validation errors on handler inputs
    await expect(
      handler(
        {
          target_id: 'pve-prod',
          params: { node: 'pve01', kind: 'lxc', vmid: 210, filename: 'a.json' },
        },
        makeCtx(makePrincipal('admin'))
      )
    ).rejects.toThrow(/write_file=true/);
    await expect(
      handler(
        { target_id: 'pve-prod', params: { node: '', kind: 'lxc', vmid: 210 } },
        makeCtx(makePrincipal('admin'))
      )
    ).rejects.toThrow(/node/);
    await expect(
      handler(
        { target_id: 'pve-prod', params: { node: 'pve01', kind: 'bad', vmid: 210 } },
        makeCtx(makePrincipal('admin'))
      )
    ).rejects.toThrow(/kind/);
    await expect(
      handler(
        { target_id: 'pve-prod', params: { node: 'pve01', kind: 'lxc', vmid: 50 } },
        makeCtx(makePrincipal('admin'))
      )
    ).rejects.toThrow(/vmid/);
    await expect(
      handler(
        {
          target_id: 'pve-prod',
          params: { node: 'pve01', kind: 'lxc', vmid: 210, purpose: 'bad' },
        },
        makeCtx(makePrincipal('admin'))
      )
    ).rejects.toThrow(/purpose/);
    await expect(
      handler(
        { target_id: 'pve-prod', params: { node: 'pve01', kind: 'lxc', vmid: 210, rpo_hours: -1 } },
        makeCtx(makePrincipal('admin'))
      )
    ).rejects.toThrow(/rpo_hours/);
  });

  it('REQ-128 & REQ-129: collects full PVE+vzdump+PBS graph, degrades gracefully on 403 sub-APIs, maps QEMU/LXC/templates & extended_config', async () => {
    const pool = new TargetClientPool({
      env: { PVE_PROD_SECRET: 'fake-pve-sec', PBS_MAIN_SECRET: 'fake-pbs-sec' },
      clientOptions: {
        fetchFn: createBlueprintMockFetch({
          denyPaths: ['/firewall/aliases', '/access/acl'],
        }),
      },
    });
    const bundle = await collectLiveGuestBlueprintData({
      target: PVE_TARGET,
      inventory: INVENTORY_WITH_PBS,
      clientPool: pool,
      node: 'pve01',
      kind: 'lxc',
      vmid: 210,
      nowMs: FIXED_NOW_MS,
    });
    expect(bundle.collectionStatus.captured_sections).toContain('config');
    expect(bundle.collectionStatus.captured_sections).toContain('firewall_ipset:trusted');
    expect(bundle.collectionStatus.skipped_sections.map((s) => s.section)).toEqual(
      expect.arrayContaining(['firewall_aliases', 'acls'])
    );
    expect(bundle.dependencies.ha).toMatchObject({ sid: 'ct:210' });
    expect(bundle.dependencies.replication).toHaveLength(1);
    expect(bundle.dependencies.pools).toEqual(['apps']);
    expect(bundle.matchingBackupJobs).toEqual(['job-all', 'job-explicit']);
    expect(bundle.pbsSnapshots).toHaveLength(1);
    expect(bundle.pveVzdumpBackups).toHaveLength(1);

    const manifest = buildManifestFromLiveCapture(bundle, {
      purpose: 'audit',
      workloadMetadata: {
        role: 'api',
        stack: 'node',
        hostgrid_profile: 'ubuntu-2604',
        notes: 'ok',
      },
      nowMs: FIXED_NOW_MS,
    });
    expect(isGuestManifestObject(manifest)).toBe(true);
    expect(manifest.blueprint.provision_guest_params).toMatchObject({
      kind: 'lxc',
      node: 'pve01',
      hostname: 'api-staging',
      cores: 2,
      memory_mb: 2048,
      disk_gb: 20,
      storage: 'local-lvm',
      unprivileged: true,
      require_docker_features: true,
      swap_mb: 512,
      nameserver: '10.10.0.53',
      onboot: true,
    });
    expect(manifest.blueprint.required_inputs_for_replay).toEqual(['ostemplate or template_vmid']);
    expect(manifest.blueprint.inferred_hints).toEqual({
      ostype: 'ubuntu',
      arch: 'amd64',
      detected_docker_features: true,
    });
    expect(manifest.blueprint.extended_config).toHaveProperty('mp0');
    expect(manifest.blueprint.extended_config).toHaveProperty('net1');
    expect(manifest.recreation_assessment.fully_automatable_via_provision_guest).toBe(false);
    expect(manifest.recreation_assessment.recreation_gaps).toEqual(
      expect.arrayContaining([
        'extended_config:mp0',
        'extended_config:net1',
        'guest_firewall_rules:1',
        'ha_resource',
        'zfs_replication:1',
        'resource_pools:1',
        'pending_changes:1',
      ])
    );
    // Portable blueprint strips hwaddr & secrets
    const net0 = manifest.blueprint.provision_guest_params.network as Record<string, unknown>;
    expect(net0.hwaddr).toBeUndefined();
    expect(JSON.stringify(manifest)).not.toContain('fake-secret-value-123456');
    expect(JSON.stringify(manifest)).not.toContain('fake-cleartext-password-should-redact');

    // QEMU template + Cloud-Init SSH keys + T/M/K disk sizes + sockets > 1
    const qemuBundle: LiveGuestCaptureBundle = {
      ...bundle,
      kind: 'qemu',
      vmid: 9000,
      rawConfig: {
        name: 'ubuntu-2604-tpl',
        template: 1,
        cores: 4,
        sockets: 2,
        memory: 4096,
        ciuser: 'ubuntu',
        sshkeys: encodeURIComponent(SAMPLE_ED25519_KEY),
        scsi0: 'ceph-pool:base-9000-disk-0,size=1T',
        virtio1: 'ceph-pool:vm-9000-disk-1,size=512K',
        ide2: 'local:cloudinit,media=cdrom',
        net0: 'virtio=BC:24:11:11:22:33,bridge=vmbr0,tag=10',
        ipconfig0: 'ip=10.10.50.10/24,gw=10.10.50.1',
        bios: 'ovmf',
        efidisk0: 'ceph-pool:vm-9000-efidisk,size=4M',
        smbios1: 'uuid=11111111-2222-3333-4444-555555555555',
      },
      dependencies: {
        firewall: { options: null, rules: [], aliases: [], ipset: [] },
        ha: null,
        replication: [],
        backup_jobs: [],
        pools: [],
        acls: [],
        local_snapshots: [],
        pending_changes: [],
      },
    };
    const qemuManifest = buildManifestFromLiveCapture(qemuBundle, {
      purpose: 'pre_delete',
      includeSshPublicKeys: false,
      nowMs: FIXED_NOW_MS,
    });
    expect(qemuManifest.identity.is_template).toBe(true);
    expect(qemuManifest.blueprint.provision_guest_params.resize_disk).toBe('scsi0');
    expect(qemuManifest.blueprint.provision_guest_params.disk_gb).toBe(1024);
    expect(qemuManifest.blueprint.provision_guest_params.ssh_public_keys).toBeUndefined();
    expect(qemuManifest.blueprint.ssh_key_fingerprints).toHaveLength(1);
    expect(qemuManifest.blueprint.ssh_key_fingerprints[0]).toMatch(/^SHA256:/);
    expect(qemuManifest.blueprint.extended_config).toHaveProperty('bios', 'ovmf');
    expect(qemuManifest.blueprint.extended_config).toHaveProperty('sockets', 2);
    expect(qemuManifest.blueprint.extended_config).not.toHaveProperty('smbios1');
    expect(qemuManifest.decommission_gate?.blockers).toContain('TEMPLATE_GUEST');
    expect(qemuManifest.drift_baseline.is_template).toBe(true);
    expect(qemuManifest.drift_baseline.config).not.toHaveProperty('status');

    // Include SSH keys when includeSshPublicKeys=true
    const qemuWithKeys = buildManifestFromLiveCapture(qemuBundle, {
      purpose: 'replica',
      includeSshPublicKeys: true,
      nowMs: FIXED_NOW_MS,
    });
    expect(qemuWithKeys.blueprint.provision_guest_params.ssh_public_keys).toEqual([
      SAMPLE_ED25519_KEY,
    ]);
  });

  it('REQ-130: evaluates agnostic multi-source decommission_gate without mandatory PBS (PBS verified/unverified, PVE vzdump, RPO, stateless, protection, tags)', () => {
    const baseCfg = {
      cores: 2,
      memory: 2048,
      rootfs: 'local-lvm:vm-210-disk-0,size=20G',
      net0: 'name=eth0,bridge=vmbr0,ip=10.10.20.50/24,ip6=fd00::50/64',
      tags: 'staging',
    };

    // 1. No PBS configured, fresh native PVE vzdump -> rehydration_ready=true + warning only
    const pveOnlyGate = evaluateDecommissionGate({
      rawConfig: baseCfg,
      backupRecovery: {
        pbs_configured: false,
        covered: true,
        data_backup_status: 'pve_vzdump',
        matching_jobs: ['local-nightly'],
        latest_pbs_snapshot: null,
        latest_pve_vzdump: {
          storage: 'local',
          volid: 'local:backup/vzdump-lxc-210.tar.zst',
          backup_time: '2027-01-01T11:00:00.000Z',
          age_hours: 4,
          size_bytes: 1000,
          protected: false,
        },
      },
      rpoHours: 24,
    });
    expect(pveOnlyGate.rehydration_ready).toBe(true);
    expect(pveOnlyGate.config_rehydratable).toBe(true);
    expect(pveOnlyGate.data_backup_status).toBe('pve_vzdump');
    expect(pveOnlyGate.blockers).toEqual([]);
    expect(pveOnlyGate.warnings.some((w) => w.includes('NO_PBS_TARGET_CONFIGURED'))).toBe(true);
    expect(pveOnlyGate.freed_capacity).toEqual({
      cores: 2,
      memory_mb: 2048,
      disk_gb_total: 20,
      ips: ['10.10.20.50/24', 'fd00::50/64'],
    });

    // 2. PBS unverified alone -> warning + NO_FRESH_VERIFIED_BACKUP blocker
    const unverifiedGate = evaluateDecommissionGate({
      rawConfig: baseCfg,
      backupRecovery: {
        pbs_configured: true,
        covered: true,
        data_backup_status: 'pbs_unverified',
        matching_jobs: [],
        latest_pbs_snapshot: {
          pbs_target: 'pbs-main',
          datastore: 'backups',
          backup_id: 'ct/210',
          backup_time: '2027-01-01T13:00:00.000Z',
          age_hours: 2,
          verified: false,
        },
        latest_pve_vzdump: null,
      },
    });
    expect(unverifiedGate.rehydration_ready).toBe(false);
    expect(unverifiedGate.blockers).toEqual(['NO_FRESH_VERIFIED_BACKUP']);
    expect(unverifiedGate.warnings.some((w) => w.includes('PBS_SNAPSHOT_UNVERIFIED'))).toBe(true);

    // 3. Stale backup -> BACKUP_EXCEEDS_RPO
    const staleGate = evaluateDecommissionGate({
      rawConfig: baseCfg,
      backupRecovery: {
        pbs_configured: false,
        covered: true,
        data_backup_status: 'pve_vzdump',
        matching_jobs: [],
        latest_pbs_snapshot: null,
        latest_pve_vzdump: {
          storage: 'local',
          volid: 'local:backup/old.tar.zst',
          backup_time: '2026-12-20T00:00:00.000Z',
          age_hours: 200,
          size_bytes: 1000,
          protected: false,
        },
      },
      rpoHours: 24,
    });
    expect(staleGate.rehydration_ready).toBe(false);
    expect(staleGate.blockers).toEqual(['BACKUP_EXCEEDS_RPO']);

    // 4. No backup + allow_stateless=true -> ready, unless protection=1 or protected tag
    const statelessGate = evaluateDecommissionGate({
      rawConfig: baseCfg,
      backupRecovery: {
        pbs_configured: false,
        covered: false,
        data_backup_status: 'none',
        matching_jobs: [],
        latest_pbs_snapshot: null,
        latest_pve_vzdump: null,
      },
      allowStateless: true,
    });
    expect(statelessGate.rehydration_ready).toBe(true);

    const lockedGate = evaluateDecommissionGate({
      rawConfig: { ...baseCfg, protection: 1, tags: 'prod;critical', template: 1 },
      backupRecovery: {
        pbs_configured: false,
        covered: false,
        data_backup_status: 'none',
        matching_jobs: [],
        latest_pbs_snapshot: null,
        latest_pve_vzdump: null,
      },
      allowStateless: false,
    });
    expect(lockedGate.rehydration_ready).toBe(false);
    expect(lockedGate.blockers).toEqual([
      'PROTECTION_FLAG_ENABLED',
      'PROTECTED_TAG_HIT',
      'TEMPLATE_GUEST',
      'NO_BACKUP_FOUND',
    ]);
  });

  it('REQ-131: sanitizes IPv4/IPv6/MACs with valid RFC 5737/3849 placeholders and enforces SEC-06 redaction', async () => {
    const state = createNetworkSanitizerState();
    const s1 = sanitizeNetworkString(
      'net0=BC:24:11:AA:BB:CC,ip=10.20.30.40/24,gw=10.20.30.1,ip6=fd12:3456::10/64,bad=999.1.1.1',
      state
    );
    expect(s1).toContain('02:00:00:00:00:01');
    expect(s1).toContain('192.0.2.10/24');
    expect(s1).toContain('192.0.2.11');
    expect(s1).toContain('2001:db8::10/64');
    expect(s1).toContain('999.1.1.1');
    // Stable repeat mapping
    expect(
      sanitizeNetworkString('10.20.30.40 and fd12:3456::10 and bc:24:11:aa:bb:cc', state)
    ).toBe('192.0.2.10 and 2001:db8::10 and 02:00:00:00:00:01');
    expect(
      sanitizeNetworkValue([42, null, { captured_at: '2027-01-01T15:00:00.000Z' }], state)
    ).toEqual([42, null, { captured_at: '2027-01-01T15:00:00.000Z' }]);

    expect(computeSshKeyFingerprint('invalid')).toBeNull();
    expect(computeSshKeyFingerprint('ssh-ed25519 !!!invalid!!!')).toBeNull();
    expect(extractSshKeyFingerprints([SAMPLE_ED25519_KEY, 'broken'])).toHaveLength(1);
    expect(decodeProxmoxSshKeys('')).toEqual([]);
    expect(decodeProxmoxSshKeys('%ZZmalformed')).toEqual(['%ZZmalformed']);

    const pool = new TargetClientPool({
      env: { PVE_PROD_SECRET: 'fake-pve-sec' },
      clientOptions: { fetchFn: createBlueprintMockFetch() },
    });
    const handler = createExportGuestBlueprintHandler({
      clientPool: pool,
      manifestDir: makeTmpDir(),
      nowMs: () => FIXED_NOW_MS,
    });
    const res = await handler(
      {
        target_id: 'pve-prod',
        params: {
          node: 'pve01',
          kind: 'lxc',
          vmid: 210,
          purpose: 'pre_delete',
          sanitize_network: true,
        },
      },
      makeCtx(makePrincipal('admin'), INVENTORY_PVE_ONLY)
    );
    const manifest = res.data.manifest as Record<string, unknown>;
    expect(manifest.sanitized_network).toBe(true);
    const serialized = JSON.stringify(manifest);
    expect(serialized).not.toContain('10.10.20.50');
    expect(serialized).not.toContain('BC:24:11:AA:BB:CC');
    expect(serialized).toContain('192.0.2.');
    expect(serialized).toContain('2001:db8::');
  });

  it('REQ-132: enforces PROXMOX_MANIFEST_DIR confinement, 0600+.sha256 O_EXCL immutability, filename validation & list bounding', () => {
    const manifestDir = makeTmpDir();
    expect(resolveDefaultManifestDir({ PROXMOX_MANIFEST_DIR: manifestDir })).toBe(manifestDir);
    expect(resolveDefaultManifestDir({}, '/tmp/custom-exp')).toBe('/tmp/custom-exp/manifests');
    expect(resolveDefaultManifestDir({ XDG_STATE_HOME: '/tmp/xdg' })).toBe(
      '/tmp/xdg/mcp-proxmox-rest/exports/manifests'
    );

    expect(validateManifestFilename('my-vm_100.manifest.json')).toBe('my-vm_100.manifest.json');
    expect(() => validateManifestFilename('../evil.json')).toThrow(/Invalid manifest filename/);
    expect(() => validateManifestFilename('.hidden.json')).toThrow(/Invalid manifest filename/);
    expect(() => validateManifestFilename('noext')).toThrow(/Invalid manifest filename/);
    expect(() => validateManifestFilename('bad\x00.json')).toThrow(/Invalid manifest filename/);

    const defName = buildDefaultManifestFilename({
      targetId: 'pve/prod',
      node: 'node 1',
      kind: 'lxc',
      vmid: 210,
      purpose: 'pre_delete',
      nowMs: FIXED_NOW_MS,
    });
    expect(defName).toBe('pve_prod__node_1__lxc-210__pre_delete__20270101T150000Z.manifest.json');

    const manifest = buildManifestFromProvision({
      targetId: 'pve-prod',
      node: 'pve01',
      kind: 'lxc',
      vmid: 210,
      hostname: 'web-01',
      lifecycleStage: 'provisioned',
      provisionParams: { kind: 'lxc', node: 'pve01', hostname: 'web-01' },
      sshPublicKeys: [SAMPLE_ED25519_KEY],
      receipt: {
        plan_id: 'plan_1',
        principal_id: 'admin',
        applied: true,
        created: true,
        upids: ['UPID:1'],
      },
      nowMs: FIXED_NOW_MS,
    });
    const written = writeGuestManifest0600(manifest, {
      baseDir: manifestDir,
      manifestSubdir: 'clients/acme',
      filename: 'web-01.manifest.json',
      nowMs: FIXED_NOW_MS,
    });
    expect(fs.statSync(written.manifestPath).mode & 0o777).toBe(0o600);
    expect(fs.statSync(written.sha256Path).mode & 0o777).toBe(0o600);
    expect(fs.readFileSync(written.sha256Path, 'utf8').trim()).toBe(written.sha256);

    // O_EXCL forbids silent overwrite
    expect(() =>
      writeGuestManifest0600(manifest, {
        baseDir: manifestDir,
        manifestSubdir: 'clients/acme',
        filename: 'web-01.manifest.json',
      })
    ).toThrow(/already exists/i);
    expect(() => writeFileExclusive0600NoFollow(written.manifestPath, '{}')).toThrow(/O_EXCL/i);

    // Symlink traversal blocked
    const outsideDir = makeTmpDir('outside-');
    fs.symlinkSync(outsideDir, path.join(manifestDir, 'escape-link'));
    expect(() =>
      validateManifestWriteTarget({
        baseDir: manifestDir,
        manifestSubdir: 'escape-link',
        defaultFilename: 'x.json',
      })
    ).toThrow(/symlink/i);

    // Bounding > 100 items sets truncated markers
    expect(boundArray([1, 2, 3], 2)).toEqual({ items: [1, 2], truncated: true, total: 3 });
    const many = Array.from({ length: 105 }, (_, i) => ({ pos: i }));
    const bounded = boundManifestForInlineResponse(
      {
        ...manifest,
        dependencies: {
          ...manifest.dependencies,
          firewall: { options: null, rules: many, aliases: many, ipset: many },
          local_snapshots: many,
          acls: many,
          pending_changes: many,
        },
      },
      10
    );
    expect(bounded.dependencies.firewall.rules).toHaveLength(10);
    expect(bounded.dependencies.truncated).toEqual({
      firewall_rules: true,
      firewall_aliases: true,
      firewall_ipset: true,
      local_snapshots: true,
      acls: true,
      pending_changes: true,
    });
    expect(buildCompactManifestSummary(manifest, written).manifest_path).toBe(written.manifestPath);
  });

  it('REQ-133: proxmox_provision_guest supports export_manifest in dry_run and live, validates preflight O_EXCL, and degrades post-create I/O failures', async () => {
    const manifestDir = makeTmpDir();
    let pveCreateCalled = false;
    const fetchFn: RestFetchFn = async (url, init) => {
      const parsed = new URL(url);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (parsed.pathname === '/api2/json/cluster/nextid') return jsonResponse({ data: '220' });
      if (parsed.pathname === '/api2/json/cluster/resources') return jsonResponse({ data: [] });
      if (parsed.pathname === '/api2/json/nodes/pve01/status') {
        return jsonResponse({
          data: {
            cpuinfo: { cpus: 8 },
            memory: { total: 16_000_000_000, available: 12_000_000_000, free: 10_000_000_000 },
          },
        });
      }
      if (parsed.pathname === '/api2/json/nodes/pve01/storage') {
        return jsonResponse({
          data: [
            { storage: 'local', active: 1, avail: 50_000_000_000, content: 'vztmpl' },
            { storage: 'local-lvm', active: 1, avail: 100_000_000_000, content: 'rootdir,images' },
          ],
        });
      }
      if (parsed.pathname === '/api2/json/nodes/pve01/network') {
        return jsonResponse({ data: [{ iface: 'vmbr0', type: 'bridge', active: 1 }] });
      }
      if (parsed.pathname === '/api2/json/nodes/pve01/storage/local/content') {
        return jsonResponse({
          data: [{ volid: 'local:vztmpl/ubuntu-26.04-standard_26.04-1_amd64.tar.zst' }],
        });
      }
      if (method === 'POST' && parsed.pathname === '/api2/json/nodes/pve01/lxc') {
        pveCreateCalled = true;
        return jsonResponse({ data: 'UPID:pve01:00001:00001:694AF700:vzcreate:220:ops@pve!mcp:' });
      }
      if (method === 'POST' && parsed.pathname === '/api2/json/nodes/pve01/lxc/220/status/start') {
        return jsonResponse({ data: 'UPID:pve01:00001:00002:694AF701:vzstart:220:ops@pve!mcp:' });
      }
      if (parsed.pathname.includes('/tasks/') && parsed.pathname.endsWith('/status')) {
        return jsonResponse({ data: { status: 'stopped', exitstatus: 'OK' } });
      }
      if (parsed.pathname.includes('/tasks/') && parsed.pathname.endsWith('/log')) {
        return jsonResponse({ data: [{ n: 1, t: 'OK' }] });
      }
      if (parsed.pathname === '/api2/json/nodes/pve01/lxc/220/status/current') {
        return jsonResponse({ data: { status: 'running', vmid: 220 } });
      }
      if (parsed.pathname === '/api2/json/nodes/pve01/lxc/220/config') {
        return jsonResponse({ data: { hostname: 'prov-ct', cores: 2, memory: 1024 } });
      }
      if (parsed.pathname === '/api2/json/cluster/backup') {
        return jsonResponse({ data: [{ id: 'nightly', enabled: 1, all: 1, storage: 'pbs-main' }] });
      }
      return jsonResponse({ data: null }, 404);
    };

    const planStore = new PlanStore();
    let lastCode = '';
    const pool = new TargetClientPool({
      env: { PVE_PROD_SECRET: 'fake-pve-sec' },
      clientOptions: { fetchFn },
    });
    const handler = createProvisionGuestHandler({
      clientPool: pool,
      planSigningSecret: SIGNING_SECRET,
      approvalMode: 'code-only',
      planStore,
      manifestDir,
      approvalCodeNotifier: (info) => {
        lastCode = info.approvalCode;
      },
      pollOptions: { maxPolls: 3, pollIntervalMs: 0, sleepFn: async () => undefined },
      nowMs: () => FIXED_NOW_MS,
    });

    const baseParams = {
      kind: 'lxc',
      node: 'pve01',
      hostname: 'prov-ct',
      storage: 'local-lvm',
      ostemplate: 'local:vztmpl/ubuntu-26.04-standard_26.04-1_amd64.tar.zst',
      network: { bridge: 'vmbr0', ip: '10.10.20.80/24', gw: '10.10.20.1' },
      ssh_public_keys: SAMPLE_ED25519_KEY,
    };

    // 1. Dry-run + export_manifest=true succeeds even when allowWrites=false
    const dryRes = await handler(
      {
        target_id: 'pve-prod',
        dry_run: true,
        params: {
          ...baseParams,
          export_manifest: true,
          filename: 'dry-prov.manifest.json',
          workload_metadata: { role: 'worker', stack: 'docker' },
        },
      },
      makeCtx(makePrincipal('admin'), INVENTORY_PVE_ONLY, false)
    );
    expect(dryRes.ok).toBe(true);
    const dryManifestMeta = dryRes.data.manifest as Record<string, unknown>;
    expect(dryManifestMeta.written).toBe(true);
    expect(dryManifestMeta.lifecycle_stage).toBe('planned_dry_run');
    expect(fs.existsSync(String(dryManifestMeta.manifest_path))).toBe(true);

    // 2. Preflight blocks O_EXCL collision BEFORE calling PVE create
    const planId = String(dryRes.data.plan_id);
    await expect(
      handler(
        {
          target_id: 'pve-prod',
          dry_run: false,
          params: {
            ...baseParams,
            plan_id: planId,
            approval_code: lastCode,
            export_manifest: true,
            filename: 'dry-prov.manifest.json',
          },
        },
        makeCtx(makePrincipal('admin'), INVENTORY_PVE_ONLY, true)
      )
    ).rejects.toThrow(/already exists/i);
    expect(pveCreateCalled).toBe(false);

    // 3. Live apply with fresh filename writes provisioned manifest (plan not consumed by preflight failure!)
    const liveRes = await handler(
      {
        target_id: 'pve-prod',
        dry_run: false,
        params: {
          ...baseParams,
          plan_id: planId,
          approval_code: lastCode,
          export_manifest: true,
          filename: 'live-prov.manifest.json',
        },
      },
      makeCtx(makePrincipal('admin'), INVENTORY_PVE_ONLY, true)
    );
    expect(liveRes.ok).toBe(true);
    expect(pveCreateCalled).toBe(true);
    const liveManifestMeta = liveRes.data.manifest as Record<string, unknown>;
    expect(liveManifestMeta.written).toBe(true);
    expect(liveManifestMeta.lifecycle_stage).toBe('provisioned');

    // 4. Late post-creation I/O error degrades gracefully without hiding created=true
    const dry2 = await handler(
      { target_id: 'pve-prod', dry_run: true, params: baseParams },
      makeCtx(makePrincipal('admin'), INVENTORY_PVE_ONLY, true)
    );
    const readonlySubdir = path.join(manifestDir, 'ro-post');
    fs.mkdirSync(readonlySubdir, { mode: 0o700 });
    // Trigger late failure by creating colliding file right during executeGuestProvision
    const collisionFile = path.join(readonlySubdir, 'late-collision.manifest.json');
    const poolLate = new TargetClientPool({
      env: { PVE_PROD_SECRET: 'fake-pve-sec' },
      clientOptions: {
        fetchFn: async (url, init) => {
          const parsed = new URL(url);
          if (
            (init?.method ?? 'GET') === 'POST' &&
            parsed.pathname === '/api2/json/nodes/pve01/lxc'
          ) {
            fs.writeFileSync(collisionFile, '{}', { mode: 0o600 });
          }
          return fetchFn(url, init);
        },
      },
    });
    const handlerLate = createProvisionGuestHandler({
      clientPool: poolLate,
      planSigningSecret: SIGNING_SECRET,
      approvalMode: 'code-only',
      planStore,
      manifestDir,
      pollOptions: { maxPolls: 3, pollIntervalMs: 0, sleepFn: async () => undefined },
      nowMs: () => FIXED_NOW_MS,
    });
    const lateRes = await handlerLate(
      {
        target_id: 'pve-prod',
        dry_run: false,
        params: {
          ...baseParams,
          plan_id: String(dry2.data.plan_id),
          approval_code: lastCode,
          export_manifest: true,
          manifest_subdir: 'ro-post',
          filename: 'late-collision.manifest.json',
        },
      },
      makeCtx(makePrincipal('admin'), INVENTORY_PVE_ONLY, true)
    );
    expect(lateRes.ok).toBe(true);
    expect(lateRes.data.applied).toBe(true);
    expect((lateRes.data.manifest as Record<string, unknown>).written).toBe(false);
    expect((lateRes.data.manifest as Record<string, unknown>).inline_manifest).toBeDefined();
    expect(lateRes.warnings.some((w) => w.startsWith('MANIFEST_WRITE_FAILED:'))).toBe(true);
  });

  it('REQ-134: integrates manifests with proxmox_diff_config (drift_baseline, multi-dir confinement, ambiguity, sanitized fail-closed)', async () => {
    const baseDir = makeTmpDir('base-');
    const manifestDir = makeTmpDir('mani-');

    const pool = new TargetClientPool({
      env: { PVE_PROD_SECRET: 'fake-pve-sec', PBS_MAIN_SECRET: 'fake-pbs-sec' },
      clientOptions: { fetchFn: createBlueprintMockFetch() },
    });
    const bpHandler = createExportGuestBlueprintHandler({
      clientPool: pool,
      manifestDir,
      nowMs: () => FIXED_NOW_MS,
    });
    const exported = await bpHandler(
      {
        target_id: 'pve-prod',
        params: {
          node: 'pve01',
          kind: 'lxc',
          vmid: 210,
          write_file: true,
          filename: 'guest-210.manifest.json',
        },
      },
      makeCtx(makePrincipal('admin'))
    );
    const manifestPath = String(exported.data.manifest_path);

    // 1. Live diff against identical guest -> no drift (even though captured_at/digest exist in file!)
    const roHandlers = createLiveRoHandlers({
      clientPool: pool,
      diffOptions: {
        fileOptions: { allowedBaseDir: baseDir },
        allowedManifestDir: manifestDir,
      },
    });
    const noDrift = await roHandlers.proxmox_diff_config!(
      {
        target_id: 'pve-prod',
        params: { baseline_path: 'guest-210.manifest.json', baseline_source: 'manifest' },
      },
      makeCtx(makePrincipal('admin'))
    );
    expect(noDrift.ok).toBe(true);
    expect(noDrift.data.drifted).toBe(false);

    // 2. Live guest changes memory -> drift detected on config
    const driftedPool = new TargetClientPool({
      env: { PVE_PROD_SECRET: 'fake-pve-sec' },
      clientOptions: {
        fetchFn: createBlueprintMockFetch({
          pveConfig: {
            hostname: 'api-staging',
            cores: 2,
            memory: 4096,
            swap: 512,
            onboot: 1,
            unprivileged: 1,
            ostype: 'ubuntu',
            arch: 'amd64',
            nameserver: '10.10.0.53',
            description: 'API container PVEAPIToken=user@pve!tok=fake-secret-value-123456',
            tags: 'staging;web',
            features: 'nesting=1,keyctl=1',
            rootfs: 'local-lvm:vm-210-disk-0,size=20G',
            mp0: '/mnt/shared,mp=/data,size=500M',
            net0: 'name=eth0,bridge=vmbr0,hwaddr=BC:24:11:AA:BB:CC,ip=10.10.20.50/24,gw=10.10.20.1,ip6=fd00::50/64,gw6=fd00::1,tag=20,firewall=1',
            net1: 'name=eth1,bridge=vmbr1,ip=10.10.30.50/24',
            digest: 'newdigest999',
            cipassword: 'fake-cleartext-password-should-redact',
          },
        }),
      },
    });
    const roDrifted = createLiveRoHandlers({
      clientPool: driftedPool,
      diffOptions: { allowedManifestDir: manifestDir },
    });
    const drifted = await roDrifted.proxmox_diff_config!(
      {
        target_id: 'pve-prod',
        params: {
          baseline_path: manifestPath,
          guest: { node: 'pve01', kind: 'lxc', vmid: 210 },
        },
      },
      makeCtx(makePrincipal('admin'))
    );
    expect(drifted.data.drifted).toBe(true);
    expect((drifted.data.changes as Array<{ path: string }>).map((c) => c.path)).toContain(
      'config'
    );

    // 3. Ambiguous relative file in BOTH PROXMOX_BASELINE_DIR and PROXMOX_MANIFEST_DIR fails closed
    saveGoldenSnapshot0600(path.join(baseDir, 'guest-210.manifest.json'), { a: 1 });
    expect(() =>
      resolveBaselineFileLocation('guest-210.manifest.json', { baselineDir: baseDir, manifestDir })
    ).toThrow(/Ambiguous relative baseline_path/i);
    expect(
      resolveBaselineFileLocation('guest-210.manifest.json', {
        baselineDir: baseDir,
        manifestDir,
        baselineSource: 'baseline',
      }).allowedBaseDir
    ).toBe(baseDir);
    expect(() =>
      resolveBaselineFileLocation('x.json', { baselineDir: baseDir, baselineSource: 'manifest' })
    ).toThrow(/PROXMOX_MANIFEST_DIR/);
    expect(() => resolveBaselineFileLocation('x.json', {})).toThrow(/PROXMOX_BASELINE_DIR/);

    // 4. Network-sanitized manifest fails closed in proxmox_diff_config
    const sanitizedExport = await bpHandler(
      {
        target_id: 'pve-prod',
        params: {
          node: 'pve01',
          kind: 'lxc',
          vmid: 210,
          sanitize_network: true,
          write_file: true,
          filename: 'sanitized-210.manifest.json',
        },
      },
      makeCtx(makePrincipal('admin'))
    );
    const sanPath = String(sanitizedExport.data.manifest_path);
    expect(() =>
      readVerifiedBaselineDocument(sanPath, { fileOptions: { allowedBaseDir: manifestDir } })
    ).toThrow(/sanitized_network=true/i);
    expect(() =>
      diffConfigAgainstBaseline({}, sanPath, { fileOptions: { allowedBaseDir: manifestDir } })
    ).toThrow(/sanitized_network=true/i);

    // 5. Direct drift baseline collector + bootstrap PROXMOX_MANIFEST_DIR wiring
    const driftLive = await collectLiveGuestDriftBaseline(pool.getClient(PVE_TARGET), {
      node: 'pve01',
      kind: 'lxc',
      vmid: 210,
    });
    expect(driftLive.kind).toBe('lxc');
    expect(driftLive.tags).toEqual(['staging', 'web']);

    const bootCfg = loadRuntimeConfigFromEnv({
      PROXMOX_MANIFEST_DIR: manifestDir,
      PROXMOX_BASELINE_DIR: baseDir,
    });
    expect(bootCfg.manifestDir).toBe(manifestDir);
    const fullHandlers = createFullRuntimeHandlers(bootCfg);
    expect(Object.keys(fullHandlers)).toHaveLength(30);
    expect(fullHandlers.proxmox_export_guest_blueprint).toBeDefined();

    // Explicit buildGuestDriftBaseline check
    const rawBaseline = buildGuestDriftBaseline({
      kind: 'qemu',
      rawConfig: { name: 'vm1', digest: 'abc', status: 'running', tags: 'b;a' },
      firewallOptions: { enable: 1, digest: 'd1' },
      firewallRules: [{ pos: 0, action: 'ACCEPT', digest: 'r1' }],
      ha: { sid: 'vm:100', digest: 'h1' },
    });
    expect(rawBaseline.config).not.toHaveProperty('digest');
    expect(rawBaseline.config).not.toHaveProperty('status');
    expect(rawBaseline.tags).toEqual(['a', 'b']);
  });

  it('REQ-127..REQ-135: exercises branch edges & kills mutants across blueprintHandler, collector, guestBlueprint, provisionHandler & configDiff', async () => {
    const baseDir = makeTmpDir('edge-base-');
    const manifestDir = makeTmpDir('edge-mani-');

    // 1. blueprintHandler: workload_metadata, default nowMs/manifestDir, purpose=audit, rpo_hours explicit, non-string optional
    const pool = new TargetClientPool({
      env: { PVE_PROD_SECRET: 'fake-pve-sec', PBS_MAIN_SECRET: 'fake-pbs-sec' },
      clientOptions: {
        fetchFn: createBlueprintMockFetch({
          denyPaths: ['/firewall/options', '/status/current'],
          pbsVerified: false,
          includeVzdump: false,
        }),
      },
    });
    const bpDefault = createExportGuestBlueprintHandler({ clientPool: pool });
    const auditRes = await bpDefault(
      {
        target_id: 'pve-prod',
        params: {
          node: 'pve01',
          kind: 'lxc',
          vmid: 210,
          purpose: 'audit',
          rpo_hours: 12,
          workload_metadata: {
            role: 'db',
            stack: 'pg17',
            hostgrid_profile: 'db-strict',
            notes: 'primary',
          },
        },
      },
      makeCtx(makePrincipal('admin'))
    );
    expect(auditRes.ok).toBe(true);
    const auditManifest = auditRes.data.manifest as Record<string, unknown>;
    expect(auditManifest.workload_metadata).toEqual({
      role: 'db',
      stack: 'pg17',
      hostgrid_profile: 'db-strict',
      notes: 'primary',
    });
    expect(auditRes.warnings.some((w) => w.includes('SKIPPED_FIREWALL_OPTIONS'))).toBe(true);
    expect(auditRes.warnings.some((w) => w.includes('SKIPPED_STATUS_CURRENT'))).toBe(true);

    // Non-object / empty workload_metadata + default timestamp filename write
    const bpWithDir = createExportGuestBlueprintHandler({ clientPool: pool, manifestDir });
    const tsWrite = await bpWithDir(
      {
        target_id: 'pve-prod',
        params: {
          node: 'pve01',
          kind: 'lxc',
          vmid: 210,
          purpose: 'pre_delete',
          write_file: true,
          workload_metadata: { role: '   ' },
        },
      },
      makeCtx(makePrincipal('admin'))
    );
    expect(tsWrite.ok).toBe(true);
    expect(String(tsWrite.data.manifest_path)).toMatch(
      /__lxc-210__pre_delete__\d{8}T\d{6}Z\.manifest\.json$/
    );
    expect((tsWrite.data.decommission_gate as Record<string, unknown>).data_backup_status).toBe(
      'pbs_unverified'
    );

    // 2. Collector edge shapes: non-array payload, boolean/object scalars, non-Error throws, PBS without ns, backup job labels
    const edgePool = new TargetClientPool({
      env: { PVE_PROD_SECRET: 'fake-pve-sec', PBS_MAIN_SECRET: 'fake-pbs-sec' },
      clientOptions: {
        fetchFn: async (url) => {
          const parsed = new URL(url);
          if (parsed.port === '8007') {
            if (parsed.pathname === '/api2/json/admin/datastore') {
              return jsonResponse({ data: [{ store: 'ds1' }] });
            }
            if (parsed.pathname === '/api2/json/admin/datastore/ds1/snapshots') {
              return jsonResponse({
                data: [
                  {
                    'backup-type': 'vm',
                    'backup-id': 300,
                    'backup-time': Math.floor(FIXED_NOW_MS / 1000) - 3600 * 48,
                    verification: { state: 'ok' },
                  },
                ],
              });
            }
            return jsonResponse({ data: [] });
          }
          if (parsed.pathname === '/api2/json/nodes/pve01/qemu/300/config') {
            return jsonResponse({
              data: {
                sockets: 1,
                cores: 0,
                memory: 'invalid',
                ide0: 'local:iso/ubuntu.iso,media=cdrom',
                net0: 'bridge=vmbr0,ip=dhcp,ip6=auto',
                ipconfig0: 'ip=dhcp,ip6=auto',
              },
            });
          }
          if (parsed.pathname === '/api2/json/nodes/pve01/qemu/300/pending') {
            return Reflect.apply(Promise.reject, Promise, ['string-failure-no-error']);
          }
          if (parsed.pathname === '/api2/json/nodes/pve01/qemu/300/firewall/options') {
            return jsonResponse({ data: 'not-an-object' });
          }
          if (parsed.pathname === '/api2/json/nodes/pve01/qemu/300/firewall/rules') {
            return jsonResponse({ data: 'not-an-array' });
          }
          if (parsed.pathname === '/api2/json/cluster/backup') {
            return jsonResponse({
              data: [
                { enabled: true, all: true, storage: 'nas-bak' },
                { enabled: true, all: true, id: { bad: 1 } },
              ],
            });
          }
          if (parsed.pathname === '/api2/json/nodes/pve01/storage') {
            return jsonResponse({
              data: [{ storage: 'nas', content: 'backup' }],
            });
          }
          if (parsed.pathname === '/api2/json/nodes/pve01/storage/nas/content') {
            return jsonResponse({
              data: [
                {
                  volid: 'nas:backup/vzdump-qemu-300.vma.zst',
                  ctime: Math.floor(FIXED_NOW_MS / 1000) - 3600 * 50,
                  size: 'not-a-num',
                  protected: false,
                },
              ],
            });
          }
          if (parsed.pathname === '/api2/json/pools') {
            return jsonResponse({ data: [{ poolid: 42, members: 'not-array' }] });
          }
          return jsonResponse({ data: [] });
        },
      },
    });
    const edgeBundle = await collectLiveGuestBlueprintData({
      target: PVE_TARGET,
      inventory: INVENTORY_WITH_PBS,
      clientPool: edgePool,
      node: 'pve01',
      kind: 'qemu',
      vmid: 300,
    });
    expect(edgeBundle.matchingBackupJobs).toEqual(['nas-bak', 'job']);
    expect(edgeBundle.pbsSnapshots[0]?.namespace).toBeUndefined();
    expect(edgeBundle.pveVzdumpBackups[0]?.size_bytes).toBe(0);
    expect(edgeBundle.pveVzdumpBackups[0]?.protected).toBe(false);
    expect(edgeBundle.collectionStatus.skipped_sections.some((s) => s.section === 'pending')).toBe(
      true
    );

    const edgeManifest = buildManifestFromLiveCapture(edgeBundle, {
      purpose: 'replica',
      allowStateless: true,
      nowMs: FIXED_NOW_MS,
    });
    expect(edgeManifest.identity.hostname).toBe('qemu-300');
    expect(edgeManifest.blueprint.provision_guest_params.storage).toBeUndefined();
    expect(edgeManifest.blueprint.extended_config).not.toHaveProperty('sockets');
    expect(edgeManifest.backup_recovery.data_backup_status).toBe('pbs_verified');

    // Stale vzdump only & stateless/manual_os_state_unknown recovery modes
    const vzdumpOnlyManifest = buildManifestFromLiveCapture(
      { ...edgeBundle, pbsConfigured: false, pbsSnapshots: [] },
      { purpose: 'audit', allowStateless: false, nowMs: FIXED_NOW_MS }
    );
    expect(vzdumpOnlyManifest.recreation_assessment.data_recovery_mode).toBe('pve_vzdump');

    const noBakStateless = buildManifestFromLiveCapture(
      {
        ...edgeBundle,
        pbsConfigured: false,
        pbsSnapshots: [],
        pveVzdumpBackups: [],
        matchingBackupJobs: [],
      },
      { purpose: 'audit', allowStateless: true, nowMs: FIXED_NOW_MS }
    );
    expect(noBakStateless.recreation_assessment.data_recovery_mode).toBe('stateless_reprovision');

    const noBakUnknown = buildManifestFromLiveCapture(
      {
        ...edgeBundle,
        pbsConfigured: false,
        pbsSnapshots: [],
        pveVzdumpBackups: [],
        matchingBackupJobs: [],
      },
      { purpose: 'audit', allowStateless: false, nowMs: FIXED_NOW_MS }
    );
    expect(noBakUnknown.recreation_assessment.data_recovery_mode).toBe('manual_os_state_unknown');

    // GuestBlueprint file/object/provision edge branches
    expect(isGuestManifestObject(null)).toBe(false);
    expect(isGuestManifestObject({ kind: 'proxmox_guest_manifest', schema_version: '2.0' })).toBe(
      false
    );
    expect(
      buildDefaultManifestFilename({
        targetId: '',
        node: '',
        kind: 'lxc',
        vmid: 100,
        purpose: 'audit',
      })
    ).toMatch(/^target__node__lxc-100__audit__/);

    // LXC with empty/invalid rootfs, swap, nameserver, cores/memory, duplicate tags & omitted nowMs
    const sparseLxc = buildManifestFromLiveCapture(
      {
        ...edgeBundle,
        kind: 'lxc',
        vmid: 299,
        rawConfig: {
          hostname: 'sparse-ct',
          rootfs: 'nocolonpath',
          swap: 'not-a-number',
          net0: '   ',
          tags: 'dup;dup;alpha',
        },
        pbsConfigured: false,
        pbsSnapshots: [],
        pveVzdumpBackups: [],
        matchingBackupJobs: [],
      },
      { purpose: 'pre_delete', allowStateless: true }
    );
    expect(sparseLxc.decommission_gate?.freed_capacity.cores).toBe(0);
    expect(sparseLxc.decommission_gate?.freed_capacity.memory_mb).toBe(0);
    expect(sparseLxc.blueprint.provision_guest_params.storage).toBeUndefined();
    expect(sparseLxc.blueprint.provision_guest_params.swap_mb).toBeUndefined();
    expect(sparseLxc.blueprint.provision_guest_params.nameserver).toBeUndefined();
    expect(sparseLxc.drift_baseline.tags).toEqual(['alpha', 'dup', 'dup']);
    const nonStringRootfs = buildManifestFromLiveCapture(
      {
        ...edgeBundle,
        kind: 'lxc',
        vmid: 298,
        rawConfig: { rootfs: 123, swap: '256' },
      },
      { purpose: 'replica', nowMs: FIXED_NOW_MS }
    );
    expect(nonStringRootfs.blueprint.provision_guest_params.swap_mb).toBe(256);
    expect(nonStringRootfs.blueprint.provision_guest_params.storage).toBeUndefined();
    expect(() =>
      writeFileExclusive0600NoFollow(path.join(manifestDir, 'missing-dir', 'file.json'), '{}')
    ).toThrow();

    const provWithManual = buildManifestFromProvision({
      targetId: 'pve-prod',
      node: 'pve01',
      kind: 'lxc',
      vmid: 211,
      hostname: 'docker-ct',
      lifecycleStage: 'planned_dry_run',
      provisionParams: { kind: 'lxc', hostname: 'docker-ct' },
      sshPublicKeys: [],
      guestConfig: {},
      pbsBackupCoverage: { covered: true, matching_jobs: ['job1'] },
      receipt: { upids: [], manual_next_step: { required: true } },
      workloadMetadata: { role: 'docker' },
    });
    expect(provWithManual.recreation_assessment.fully_automatable_via_provision_guest).toBe(false);
    expect(provWithManual.recreation_assessment.manual_steps).toHaveLength(1);
    expect(provWithManual.backup_recovery.covered).toBe(true);
    expect(provWithManual.workload_metadata).toEqual({ role: 'docker' });

    const provNoGuestCfg = buildManifestFromProvision({
      targetId: 'pve-prod',
      node: 'pve01',
      kind: 'qemu',
      vmid: 212,
      hostname: 'vm-212',
      lifecycleStage: 'partial_provision',
      provisionParams: { kind: 'qemu', hostname: 'vm-212' },
      sshPublicKeys: [],
      receipt: { upids: [] },
    });
    expect(provNoGuestCfg.collection_status.captured_sections).toEqual(['provision_spec']);
    expect(provNoGuestCfg.forensic_state).toEqual({});

    // 3. configDiff multi-dir edges: non-existent dir tryRealpath, absolute path outside dirs, sameRoot, explicit baselineSource missing PROXMOX_BASELINE_DIR
    expect(() =>
      resolveBaselineFileLocation('a.json', { manifestDir, baselineSource: 'baseline' })
    ).toThrow(/PROXMOX_BASELINE_DIR/);
    const missingDirPath = path.join(baseDir, 'does-not-exist-yet');
    const absOutside = resolveBaselineFileLocation('/tmp/outside.json', {
      baselineDir: missingDirPath,
      manifestDir,
    });
    expect(absOutside.allowedBaseDir).toBe(missingDirPath);
    const absInManifest = resolveBaselineFileLocation(path.join(manifestDir, 'm.json'), {
      baselineDir: baseDir,
      manifestDir,
    });
    expect(absInManifest.allowedBaseDir).toBe(manifestDir);
    const sameRootLoc = resolveBaselineFileLocation('only.json', {
      baselineDir: baseDir,
      manifestDir: baseDir,
    });
    expect(sameRootLoc.allowedBaseDir).toBe(baseDir);
    const singleManifestLoc = resolveBaselineFileLocation('only.json', { manifestDir });
    expect(singleManifestLoc.allowedBaseDir).toBe(manifestDir);
    const explicitAbsLoc = resolveBaselineFileLocation(path.join(baseDir, 'abs.json'), {
      baselineDir: baseDir,
      baselineSource: 'baseline',
    });
    expect(explicitAbsLoc.resolvedPath).toBe(path.join(baseDir, 'abs.json'));

    // 4. provisionHandler edges: filename without export_manifest=true, QEMU + LXC full optional scalars, partial_provision & unknown_timeout
    const provPlanStore = new PlanStore();
    let pCode = '';
    const provFetch: RestFetchFn = async (url, init) => {
      const parsed = new URL(url);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (parsed.pathname === '/api2/json/cluster/nextid') return jsonResponse({ data: '230' });
      if (parsed.pathname === '/api2/json/cluster/resources') return jsonResponse({ data: [] });
      if (parsed.pathname === '/api2/json/nodes/pve01/status') {
        return jsonResponse({
          data: { cpuinfo: { cpus: 8 }, memory: { total: 16e9, available: 12e9, free: 10e9 } },
        });
      }
      if (parsed.pathname === '/api2/json/nodes/pve01/storage') {
        return jsonResponse({
          data: [
            { storage: 'local', active: 1, avail: 50e9, content: 'vztmpl' },
            { storage: 'local-lvm', active: 1, avail: 100e9, content: 'rootdir,images' },
          ],
        });
      }
      if (parsed.pathname === '/api2/json/nodes/pve01/network') {
        return jsonResponse({ data: [{ iface: 'vmbr0', type: 'bridge', active: 1 }] });
      }
      if (parsed.pathname === '/api2/json/nodes/pve01/storage/local/content') {
        return jsonResponse({
          data: [{ volid: 'local:vztmpl/ubuntu-26.04-standard_26.04-1_amd64.tar.zst' }],
        });
      }
      if (parsed.pathname === '/api2/json/nodes/pve01/qemu/9000/config') {
        return jsonResponse({ data: { template: 1, scsi0: 'local-lvm:base-9000,size=10G' } });
      }
      if (method === 'POST' && parsed.pathname === '/api2/json/nodes/pve01/qemu/9000/clone') {
        return jsonResponse({ data: 'UPID:pve01:00001:00001:694AF700:qmclone:230:ops@pve!mcp:' });
      }
      if (parsed.pathname.includes('/tasks/') && parsed.pathname.endsWith('/status')) {
        return jsonResponse({ data: { status: 'running' } });
      }
      if (parsed.pathname.includes('/tasks/') && parsed.pathname.endsWith('/log')) {
        return jsonResponse({ data: [{ n: 1, t: 'running' }] });
      }
      return jsonResponse({ data: null }, 404);
    };
    const provPool = new TargetClientPool({
      env: { PVE_PROD_SECRET: 'fake-pve-sec' },
      clientOptions: { fetchFn: provFetch },
    });
    const provHandler = createProvisionGuestHandler({
      clientPool: provPool,
      planSigningSecret: SIGNING_SECRET,
      approvalMode: 'code-only',
      planStore: provPlanStore,
      manifestDir,
      approvalCodeNotifier: (info) => {
        pCode = info.approvalCode;
      },
      pollOptions: { maxPolls: 1, pollIntervalMs: 0, sleepFn: async () => undefined },
    });

    // Reject filename without export_manifest=true
    await expect(
      provHandler(
        {
          target_id: 'pve-prod',
          dry_run: true,
          params: {
            kind: 'lxc',
            node: 'pve01',
            hostname: 'bad-flag',
            storage: 'local-lvm',
            ostemplate: 'local:vztmpl/ubuntu-26.04-standard_26.04-1_amd64.tar.zst',
            network: { bridge: 'vmbr0', ip: 'dhcp' },
            ssh_public_keys: SAMPLE_ED25519_KEY,
            filename: 'nope.json',
          },
        },
        makeCtx(makePrincipal('admin'), INVENTORY_PVE_ONLY, false)
      )
    ).rejects.toThrow(/export_manifest=true/);

    // LXC dry_run with require_docker_features=true + full optional scalars (swap, nameserver, onboot, description, ip6/gw6, vlan_tag)
    const lxcRichDry = await provHandler(
      {
        target_id: 'pve-prod',
        dry_run: true,
        params: {
          kind: 'lxc',
          node: 'pve01',
          hostname: 'docker-rich',
          storage: 'local-lvm',
          ostemplate: 'local:vztmpl/ubuntu-26.04-standard_26.04-1_amd64.tar.zst',
          require_docker_features: true,
          swap_mb: 512,
          nameserver: '1.1.1.1',
          onboot: true,
          description: 'Rich LXC',
          tags: ['app'],
          network: {
            bridge: 'vmbr0',
            ip: '10.10.20.90/24',
            gw: '10.10.20.1',
            ip6: '2001:db8::90/64',
            gw6: '2001:db8::1',
            vlan_tag: 20,
          },
          ssh_public_keys: SAMPLE_ED25519_KEY,
          export_manifest: true,
        },
      },
      makeCtx(makePrincipal('admin'), INVENTORY_PVE_ONLY, false)
    );
    expect(lxcRichDry.ok).toBe(true);
    expect(lxcRichDry.data.manual_next_step).toBeDefined();

    // QEMU dry_run + live UPID timeout -> unknown_timeout manifest emitted cleanly
    const qemuParams = {
      kind: 'qemu',
      node: 'pve01',
      hostname: 'qemu-timeout',
      storage: 'local-lvm',
      disk_gb: 20,
      template_vmid: 9000,
      ciuser: 'ubuntu',
      network: { bridge: 'vmbr0', ip: '10.10.20.91/24', gw: '10.10.20.1' },
      ssh_public_keys: SAMPLE_ED25519_KEY,
      export_manifest: true,
    };
    const qDry = await provHandler(
      { target_id: 'pve-prod', dry_run: true, params: { ...qemuParams, filename: 'q-dry.json' } },
      makeCtx(makePrincipal('admin'), INVENTORY_PVE_ONLY, true)
    );
    const qTimeout = await provHandler(
      {
        target_id: 'pve-prod',
        dry_run: false,
        params: {
          ...qemuParams,
          plan_id: String(qDry.data.plan_id),
          approval_code: pCode,
          filename: 'q-timeout.json',
          workload_metadata: { role: 'vm', stack: 'k3s', hostgrid_profile: 'base', notes: 't' },
        },
      },
      makeCtx(makePrincipal('admin'), INVENTORY_PVE_ONLY, true)
    );
    expect(qTimeout.ok).toBe(false);
    expect(qTimeout.data.applied).toBe('unknown');
    expect((qTimeout.data.manifest as Record<string, unknown>).lifecycle_stage).toBe(
      'unknown_timeout'
    );

    // Partial failure (post-create config error -> applied=false, created=true -> partial_provision manifest)
    const partialPool = new TargetClientPool({
      env: { PVE_PROD_SECRET: 'fake-pve-sec' },
      clientOptions: {
        fetchFn: async (url, init) => {
          const parsed = new URL(url);
          if (parsed.pathname.includes('/tasks/') && parsed.pathname.endsWith('/status')) {
            return jsonResponse({ data: { status: 'stopped', exitstatus: 'OK' } });
          }
          if ((init?.method ?? 'GET') === 'PUT' && parsed.pathname.endsWith('/qemu/230/config')) {
            return jsonResponse({ data: null }, 500);
          }
          return provFetch(url, init);
        },
      },
    });
    const provPartial = createProvisionGuestHandler({
      clientPool: partialPool,
      planSigningSecret: SIGNING_SECRET,
      approvalMode: 'code-only',
      planStore: provPlanStore,
      manifestDir,
      approvalCodeNotifier: (info) => {
        pCode = info.approvalCode;
      },
      pollOptions: { maxPolls: 2, pollIntervalMs: 0, sleepFn: async () => undefined },
    });
    const qDry2 = await provPartial(
      { target_id: 'pve-prod', dry_run: true, params: { ...qemuParams, export_manifest: false } },
      makeCtx(makePrincipal('admin'), INVENTORY_PVE_ONLY, true)
    );
    const qPart = await provPartial(
      {
        target_id: 'pve-prod',
        dry_run: false,
        params: {
          ...qemuParams,
          plan_id: String(qDry2.data.plan_id),
          approval_code: pCode,
          filename: 'q-partial.json',
        },
      },
      makeCtx(makePrincipal('admin'), INVENTORY_PVE_ONLY, true)
    );
    expect(qPart.ok).toBe(false);
    expect(qPart.data.applied).toBe(false);
    expect((qPart.data.manifest as Record<string, unknown>).lifecycle_stage).toBe(
      'partial_provision'
    );
  });
});
