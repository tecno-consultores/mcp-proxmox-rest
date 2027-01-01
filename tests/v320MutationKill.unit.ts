// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Targeted behavioral mutation-killing assertions for v3.2.0 guestBlueprint & guestBlueprintSanitizer (REQ-127..REQ-135).

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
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
  writeGuestManifest0600,
  type LiveGuestCaptureBundle,
} from '../src/services/guestBlueprint.js';
import {
  boundArray,
  computeSshKeyFingerprint,
  createNetworkSanitizerState,
  decodeProxmoxSshKeys,
  sanitizeNetworkString,
  sanitizeNetworkValue,
} from '../src/services/guestBlueprintSanitizer.js';

const TMP_DIRS: string[] = [];
const NOW_MS = Date.parse('2027-01-01T15:00:00.123Z');
const ED25519_BLOB = 'AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl';
const ED25519_KEY = `ssh-ed25519 ${ED25519_BLOB} ops@example`;

function makeTmpDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'v310-mk-'));
  fs.chmodSync(dir, 0o700);
  TMP_DIRS.push(dir);
  return dir;
}

afterEach(() => {
  while (TMP_DIRS.length > 0) {
    fs.rmSync(TMP_DIRS.pop()!, { recursive: true, force: true });
  }
});

function baseBundle(overrides: Partial<LiveGuestCaptureBundle> = {}): LiveGuestCaptureBundle {
  return {
    targetId: 'pve-01',
    node: 'pve01',
    kind: 'lxc',
    vmid: 210,
    rawConfig: {
      hostname: 'app-01',
      cores: 2,
      memory: 2048,
      rootfs: 'local-lvm:vm-210-disk-0,size=20G',
      net0: 'name=eth0,bridge=vmbr0,ip=10.10.20.50/24,gw=10.10.20.1,firewall=1',
      tags: 'b;a;c',
    },
    statusCurrent: { status: 'running' },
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
    pbsConfigured: true,
    pbsSnapshots: [],
    pveVzdumpBackups: [],
    matchingBackupJobs: [],
    collectionStatus: { captured_sections: ['config'], skipped_sections: [] },
    warnings: [],
    ...overrides,
  };
}

describe('REQ-127..REQ-135: v3.2.0 Mutation-Killing Behavioral Suite (guestBlueprint & guestBlueprintSanitizer)', () => {
  it('REQ-131 & REQ-132: kills sanitizer IPv4/IPv6/MAC wrap, CIDR, SSH fingerprint, decode & boundArray mutants', () => {
    const state = createNetworkSanitizerState();

    // Case-insensitive IPv6 & MAC deduplication + leading slash / non-IPv6 / embedded word tokens untouched
    const s1 = sanitizeNetworkString(
      'FD00:ABCD::1/64 fd00:abcd::1 aa:bb:cc:dd:ee:ff AA:BB:CC:DD:EE:FF /24 not:ipv6::zz 10.0.0.1xyz 10.0.0.1/bad',
      state
    );
    expect(s1).toBe(
      '2001:db8::10/64 2001:db8::10 02:00:00:00:00:01 02:00:00:00:00:01 /24 not:ipv6::zz 10.0.0.1xyz 10.0.0.1/bad'
    );

    // IPv4 wrap-around modulo (250 - 10 + 1 = 241 slots) and MAC hex padding (01..FA)
    const wrapState = createNetworkSanitizerState();
    const seen = new Set<string>();
    for (let i = 0; i < 242; i += 1) {
      const a = Math.floor(i / 200);
      const b = i % 200;
      const out = sanitizeNetworkString(`10.1.${a}.${b}`, wrapState);
      if (i === 0) expect(out).toBe('192.0.2.10');
      if (i === 240) expect(out).toBe('192.0.2.250');
      if (i === 241) expect(out).toBe('192.0.2.10');
      seen.add(out);
    }
    expect(seen.size).toBe(241);

    // Verify 251st MAC wraps back to 02:00:00:00:00:01 (tests % 250 + 1 and toUpperCase)
    const macState = createNetworkSanitizerState();
    for (let i = 0; i < 251; i += 1) {
      const hi = Math.floor(i / 16)
        .toString(16)
        .padStart(2, '0');
      const lo = (i % 16).toString(16).padStart(2, '0');
      const out = sanitizeNetworkString(`de:ad:be:ef:${hi}:${lo}`, macState);
      if (i === 9) expect(out).toBe('02:00:00:00:00:0A');
      if (i === 250) expect(out).toBe('02:00:00:00:00:01');
    }

    // sanitizeNetworkValue skips SKIP_NETWORK_KEYS and recurses nested objects
    const nv = sanitizeNetworkValue(
      {
        captured_at: '10.1.1.1',
        backup_time: '10.1.1.1',
        sha256: '10.1.1.1',
        ssh_key_fingerprints: ['10.1.1.1'],
        ssh_public_keys: ['10.1.1.1'],
        upids: ['10.1.1.1'],
        plan_id: '10.1.1.1',
        schema_version: '10.1.1.1',
        nested: { ip: '10.1.1.1' },
      },
      createNetworkSanitizerState()
    ) as Record<string, unknown>;
    expect(nv.captured_at).toBe('10.1.1.1');
    expect(nv.nested).toEqual({ ip: '192.0.2.10' });

    // SSH fingerprint exact SHA-256 without trailing '=' + 2-part key + whitespace trimming + regex anchor rejections
    const fpExact = computeSshKeyFingerprint(`   ssh-ed25519   ${ED25519_BLOB}   `);
    expect(fpExact).toMatch(/^SHA256:[A-Za-z0-9+/]{43}$/);
    expect(fpExact).not.toMatch(/=$/);
    expect(computeSshKeyFingerprint(ED25519_KEY)).toBe(fpExact);
    expect(computeSshKeyFingerprint(`ssh-ed25519 !${ED25519_BLOB}`)).toBeNull();
    expect(computeSshKeyFingerprint(`ssh-ed25519 ${ED25519_BLOB}!`)).toBeNull();
    expect(computeSshKeyFingerprint('ssh-ed25519 ================')).toBeNull();
    expect(computeSshKeyFingerprint('single')).toBeNull();

    // decodeProxmoxSshKeys: CRLF, blank lines, trimming, non-string, whitespace-only
    expect(decodeProxmoxSshKeys(null)).toEqual([]);
    expect(decodeProxmoxSshKeys('   \r\n  ')).toEqual([]);
    expect(
      decodeProxmoxSshKeys(
        encodeURIComponent(`  ${ED25519_KEY}  \r\n\r\n  ssh-rsa AAAAB3NzaC1yc2E=  `)
      )
    ).toEqual([ED25519_KEY, 'ssh-rsa AAAAB3NzaC1yc2E=']);

    // boundArray exact boundary items.length === limit vs > limit
    expect(boundArray(['a', 'b'], 2)).toEqual({ items: ['a', 'b'], truncated: false, total: 2 });
    expect(boundArray(['a', 'b', 'c'], 2)).toEqual({
      items: ['a', 'b'],
      truncated: true,
      total: 3,
    });
  });

  it('REQ-129 & REQ-132: kills filename/target validation, writeGuestManifest0600, net0, disk, extended_config & docker-features mutants', () => {
    const dir = makeTmpDir();
    expect(resolveDefaultManifestDir({ PROXMOX_MANIFEST_DIR: `  ${dir}  ` })).toBe(dir);
    expect(validateManifestFilename('  clean_name-1.json  ')).toBe('clean_name-1.json');
    expect(() => validateManifestFilename('a..b.json')).toThrow(/Invalid manifest filename/);

    // UTC stamp strips milliseconds cleanly
    const fn = buildDefaultManifestFilename({
      targetId: 'pve-01',
      node: 'pve01',
      kind: 'qemu',
      vmid: 105,
      purpose: 'replica',
      nowMs: NOW_MS,
    });
    expect(fn).toBe('pve-01__pve01__qemu-105__replica__20270101T150000Z.manifest.json');

    // validateManifestWriteTarget fails if ONLY .sha256 sidecar already exists
    const sidecarOnly = path.join(dir, 'orphan.json.sha256');
    fs.writeFileSync(sidecarOnly, 'abc\n', { mode: 0o600 });
    expect(() =>
      validateManifestWriteTarget({
        baseDir: dir,
        filename: 'orphan.json',
        defaultFilename: 'def.json',
      })
    ).toThrow(/already exists/);

    // writeGuestManifest0600 honors nowMs and writes deterministic canonical JSON + .sha256
    const provM = buildManifestFromProvision({
      targetId: 'pve-01',
      node: 'pve01',
      kind: 'lxc',
      vmid: 210,
      hostname: 'app-01',
      lifecycleStage: 'provisioned',
      provisionParams: { kind: 'lxc', node: 'pve01', hostname: 'app-01', cores: 2 },
      sshPublicKeys: [ED25519_KEY],
      guestConfig: { hostname: 'app-01', cores: 2, memory: 1024 },
      receipt: {
        plan_id: 'p1',
        principal_id: 'u1',
        applied: true,
        created: true,
        upids: ['UPID:1'],
      },
      nowMs: NOW_MS,
    });
    expect(provM.schema_version).toBe('1.0');
    expect(provM.kind).toBe('proxmox_guest_manifest');
    expect(provM.purpose).toBe('provision');
    expect(provM.sanitized_network).toBe(false);
    expect(provM.identity.is_template).toBe(false);
    expect(provM.blueprint.required_inputs_for_replay).toEqual([]);
    expect(provM.blueprint.inferred_hints).toEqual({});
    expect(provM.blueprint.extended_config).toEqual({});
    expect(provM.blueprint.override_hints).toEqual(['vmid', 'hostname', 'network.ip']);
    expect(provM.recreation_assessment).toEqual({
      fully_automatable_via_provision_guest: true,
      data_recovery_mode: 'stateless_reprovision',
      recreation_gaps: [],
      manual_steps: [],
    });
    expect(provM.collection_status).toEqual({
      captured_sections: ['provision_spec', 'guest_config'],
      skipped_sections: [],
    });
    expect(provM.drift_baseline.config).toEqual({ hostname: 'app-01', cores: 2, memory: 1024 });

    const written = writeGuestManifest0600(provM, { baseDir: dir, nowMs: NOW_MS });
    expect(path.basename(written.manifestPath)).toBe(
      'pve-01__pve01__lxc-210__provision__20270101T150000Z.manifest.json'
    );
    const compact = buildCompactManifestSummary(provM, written);
    expect(compact.written).toBe(true);
    expect(compact.sha256_path).toBe(written.sha256Path);
    expect(compact.decommission_gate).toBeUndefined();

    // boundManifestForInlineResponse omits truncated when all lists are within limit
    const unbounded = boundManifestForInlineResponse(provM, 100);
    expect(unbounded.dependencies.truncated).toBeUndefined();

    // Docker features require BOTH nesting=1 AND keyctl=1
    const onlyNesting = buildManifestFromLiveCapture(
      baseBundle({
        rawConfig: {
          hostname: 'nest-only',
          features: 'nesting=1,keyctl=0',
          rootfs: 'local:vm-210-disk-0,size=10G',
          net0: 'bridge=vmbr0,ip=10.0.0.2/24',
        },
        statusCurrent: null,
      }),
      { purpose: 'replica', nowMs: NOW_MS }
    );
    expect(onlyNesting.blueprint.provision_guest_params.require_docker_features).toBe(false);
    expect(onlyNesting.blueprint.inferred_hints.detected_docker_features).toBe(false);
    expect(
      (onlyNesting.blueprint.provision_guest_params.network as Record<string, unknown>).firewall
    ).toBe(false);
    expect(onlyNesting.forensic_state).not.toHaveProperty('status_current');
    expect(onlyNesting.recreation_assessment.manual_steps).toEqual([
      'Provide required replay inputs: ostemplate or template_vmid.',
    ]);

    const onlyKeyctl = buildManifestFromLiveCapture(
      baseBundle({
        rawConfig: {
          hostname: 'keyctl-only',
          features: 'keyctl=1',
          rootfs: ':bad-leading-colon,size=10G',
          net0: ' =bad,bridge=vmbr0,name=eth0,tag=0,firewall=0',
          xmp0: 'ignored-prefix',
          mp0x: 'ignored-suffix',
          mp10: '/host,mp=/ct,size=2G',
          scsi1: 'local-lvm:vm-210-disk-1,size=5G',
          xnet0: 'ip=10.99.99.99/24',
          net10: 'name=eth10,bridge=vmbr1,ip=10.10.10.10/24',
        },
      }),
      { purpose: 'pre_delete', allowStateless: true, nowMs: NOW_MS }
    );
    expect(onlyKeyctl.blueprint.provision_guest_params.require_docker_features).toBe(false);
    expect(onlyKeyctl.blueprint.provision_guest_params.storage).toBeUndefined();
    const net0Obj = onlyKeyctl.blueprint.provision_guest_params.network as Record<string, unknown>;
    expect(net0Obj.vlan_tag).toBeUndefined();
    expect(net0Obj.firewall).toBe(false);
    expect(net0Obj.name).toBe('eth0');
    expect(
      Object.keys(onlyKeyctl.blueprint.extended_config).sort((a, b) => a.localeCompare(b))
    ).toEqual(['mp10', 'net10', 'scsi1']);
    expect(onlyKeyctl.decommission_gate?.freed_capacity.disk_gb_total).toBe(17);
    expect(onlyKeyctl.decommission_gate?.freed_capacity.ips).toEqual(['10.10.10.10/24']);
    expect(onlyKeyctl.recreation_assessment.recreation_gaps).toEqual([
      'extended_config:mp10',
      'extended_config:net10',
      'extended_config:scsi1',
    ]);
    expect(onlyKeyctl.recreation_assessment.manual_steps).toEqual([
      'Provide required replay inputs: ostemplate or template_vmid.',
      'Re-apply non-curated resources listed in recreation_gaps[] (extended_config / firewall / HA / pools).',
    ]);

    // QEMU net0 omits LXC 'name', parses ipconfig0, strips digest from firewall/ha in drift_baseline
    const qemuRes = buildManifestFromLiveCapture(
      baseBundle({
        kind: 'qemu',
        vmid: 105,
        rawConfig: {
          name: 'vm-105',
          cores: '4',
          memory: '4096',
          scsi0: 'local-lvm:vm-105-disk-0,size=32G',
          net0: 'virtio=BC:24:11:11:22:33,name=should-omit,bridge=vmbr0,tag=30,firewall=1',
          ipconfig0: 'ip=10.10.30.10/24,gw=10.10.30.1',
          tags: 'z;a;m',
        },
        dependencies: {
          firewall: {
            options: { enable: 1, digest: 'opt-d' },
            rules: [{ pos: 0, ipversion: 4, digest: 'rule-d', action: 'ACCEPT', proto: 'tcp' }],
            aliases: [],
            ipset: [],
          },
          ha: { sid: 'vm:105', group: 'g1', digest: 'ha-d' },
          replication: [],
          backup_jobs: [],
          pools: [],
          acls: [],
          local_snapshots: [],
          pending_changes: [],
        },
      }),
      { purpose: 'audit', nowMs: NOW_MS }
    );
    expect(
      (qemuRes.blueprint.provision_guest_params.network as Record<string, unknown>).name
    ).toBeUndefined();
    expect(qemuRes.blueprint.provision_guest_params.cores).toBe(4);
    expect(qemuRes.blueprint.provision_guest_params.memory_mb).toBe(4096);
    expect(qemuRes.drift_baseline.firewall_options).toEqual({ enable: 1 });
    expect(qemuRes.drift_baseline.firewall_rules).toEqual([{ action: 'ACCEPT', proto: 'tcp' }]);
    expect(qemuRes.drift_baseline.ha).toEqual({ sid: 'vm:105', group: 'g1' });
    expect(qemuRes.drift_baseline.tags).toEqual(['a', 'm', 'z']);
  });

  it('REQ-130 & REQ-134: kills backup sorting, RPO boundary equality, recovery mode, isGuestManifestObject & drift baseline mutants', () => {
    // Multiple PBS + vzdump snapshots unsorted -> picks newest (smallest age_hours)
    const multiSnap = buildManifestFromLiveCapture(
      baseBundle({
        pbsSnapshots: [
          {
            pbs_target: 'pbs',
            datastore: 'ds',
            backup_id: 'ct/210',
            backup_time: '2026-12-31T00:00:00.000Z',
            age_hours: 30,
            verified: true,
          },
          {
            pbs_target: 'pbs',
            datastore: 'ds',
            backup_id: 'ct/210',
            backup_time: '2027-01-01T14:00:00.000Z',
            age_hours: 1,
            verified: true,
          },
        ],
        pveVzdumpBackups: [
          {
            storage: 'local',
            volid: 'local:backup/old.tar.zst',
            backup_time: '2026-12-30T00:00:00.000Z',
            age_hours: 40,
            size_bytes: 100,
            protected: false,
          },
          {
            storage: 'local',
            volid: 'local:backup/new.tar.zst',
            backup_time: '2027-01-01T13:00:00.000Z',
            age_hours: 2,
            size_bytes: 200,
            protected: true,
          },
        ],
      }),
      { purpose: 'pre_delete', rpoHours: 24, nowMs: NOW_MS }
    );
    expect(multiSnap.backup_recovery.latest_pbs_snapshot?.age_hours).toBe(1);
    expect(multiSnap.backup_recovery.latest_pve_vzdump?.age_hours).toBe(2);
    expect(multiSnap.backup_recovery.data_backup_status).toBe('pbs_verified');
    expect(multiSnap.recreation_assessment.data_recovery_mode).toBe('pbs_snapshot');
    expect(
      multiSnap.recreation_assessment.manual_steps.some((s) =>
        s.includes('Restore workload disk data')
      )
    ).toBe(true);
    expect(multiSnap.decommission_gate?.rehydration_ready).toBe(true);
    expect(multiSnap.decommission_gate?.rpo_hours).toBe(24);
    expect(multiSnap.decommission_gate?.allow_stateless).toBe(false);

    // Exact RPO boundary equality (age_hours === 24 -> fresh; age_hours === 24.01 -> stale)
    const exactPbsBoundary = evaluateDecommissionGate({
      rawConfig: { cores: 1, memory: 512 },
      backupRecovery: {
        pbs_configured: true,
        covered: true,
        data_backup_status: 'pbs_verified',
        matching_jobs: [],
        latest_pbs_snapshot: {
          pbs_target: 'pbs',
          datastore: 'ds',
          backup_id: 'ct/210',
          backup_time: '2026-12-31T15:00:00.000Z',
          age_hours: 24,
          verified: true,
        },
        latest_pve_vzdump: null,
      },
    });
    expect(exactPbsBoundary.rehydration_ready).toBe(true);

    const exactVzdumpBoundary = evaluateDecommissionGate({
      rawConfig: { cores: 1, memory: 512 },
      backupRecovery: {
        pbs_configured: false,
        covered: true,
        data_backup_status: 'pve_vzdump',
        matching_jobs: [],
        latest_pbs_snapshot: null,
        latest_pve_vzdump: {
          storage: 'local',
          volid: 'local:backup/b.tar.zst',
          backup_time: '2026-12-31T15:00:00.000Z',
          age_hours: 24,
          size_bytes: 100,
          protected: false,
        },
      },
      rpoHours: 24,
    });
    expect(exactVzdumpBoundary.rehydration_ready).toBe(true);

    // Fresh vzdump wins over stale verified PBS in classifyBackupStatus
    const freshVzdumpOverStalePbs = buildManifestFromLiveCapture(
      baseBundle({
        pbsSnapshots: [
          {
            pbs_target: 'pbs',
            datastore: 'ds',
            backup_id: 'ct/210',
            backup_time: '2026-12-20T00:00:00.000Z',
            age_hours: 200,
            verified: true,
          },
        ],
        pveVzdumpBackups: [
          {
            storage: 'local',
            volid: 'local:backup/fresh.tar.zst',
            backup_time: '2027-01-01T14:00:00.000Z',
            age_hours: 1,
            size_bytes: 100,
            protected: false,
          },
        ],
      }),
      { purpose: 'pre_delete', nowMs: NOW_MS }
    );
    expect(freshVzdumpOverStalePbs.backup_recovery.data_backup_status).toBe('pve_vzdump');
    expect(freshVzdumpOverStalePbs.decommission_gate?.rehydration_ready).toBe(true);

    // Matching job alone sets covered=true even without snapshots
    const jobOnly = buildManifestFromLiveCapture(
      baseBundle({ pbsConfigured: false, matchingBackupJobs: ['nightly'] }),
      { purpose: 'audit', nowMs: NOW_MS }
    );
    expect(jobOnly.backup_recovery.covered).toBe(true);
    expect(jobOnly.backup_recovery.data_backup_status).toBe('none');
    expect(jobOnly.backup_recovery.matching_jobs).toEqual(['nightly']);

    // isGuestManifestObject exact field validation
    expect(
      isGuestManifestObject({
        kind: 'other',
        schema_version: '1.0',
        drift_baseline: {},
      })
    ).toBe(false);
    expect(
      isGuestManifestObject({
        kind: 'proxmox_guest_manifest',
        schema_version: '1.0',
        drift_baseline: null,
      })
    ).toBe(false);
    expect(
      isGuestManifestObject({
        kind: 'proxmox_guest_manifest',
        schema_version: '1.0',
        drift_baseline: 'not-object',
      })
    ).toBe(false);
    expect(
      isGuestManifestObject({
        kind: 'proxmox_guest_manifest',
        schema_version: '1.0',
        drift_baseline: {},
      })
    ).toBe(true);

    // buildGuestDriftBaseline preserves null firewall_options and null ha
    const nullDepsDrift = buildGuestDriftBaseline({
      kind: 'lxc',
      rawConfig: { hostname: 'ct', tags: 'c;a;b' },
      firewallOptions: null,
      firewallRules: [],
      ha: null,
    });
    expect(nullDepsDrift.firewall_options).toBeNull();
    expect(nullDepsDrift.ha).toBeNull();
    expect(nullDepsDrift.tags).toEqual(['a', 'b', 'c']);
  });

  it('REQ-129 & REQ-130: kills remaining guestBlueprint live-capture, backup RPO boundary, disk/net regex & metadata mutants', () => {
    // 1. QEMU net0 + ipconfig0 + optional text/ssh/hostname trimming & truncation
    const longDesc = `  ${'x'.repeat(530)}  `;
    const qemuFull = buildManifestFromLiveCapture(
      baseBundle({
        kind: 'qemu',
        vmid: 101,
        rawConfig: {
          name: '  web-01  ',
          cores: 4,
          memory: 4096,
          description: longDesc,
          tags: 'zeta;alpha',
          ciuser: '  ubuntu  ',
          sshkeys: encodeURIComponent(
            'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyDataForMutationTesting123456 u@h'
          ),
          scsi0: 'local-lvm:vm-101-disk-0,size=20G',
          net0: 'virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr0,tag=100,firewall=1,name=ignored',
          ipconfig0: 'ip=10.1.2.3/24,gw=10.1.2.1,ip6=fd00::1/64,gw6=fd00::ff',
          scsiA: 'local-lvm:not-numeric-disk,size=99G',
        },
        statusCurrent: { status: 'running', uptime: 123 },
      }),
      {
        purpose: 'pre_delete',
        includeSshPublicKeys: true,
        workloadMetadata: {
          role: 'edge-api',
          notes: 'PVEAPIToken=root@pam!ci=FAKE_TEST_ONLY_PVE_SECRET_1234567890',
        },
        nowMs: NOW_MS,
      }
    );
    expect(qemuFull.identity.hostname).toBe('web-01');
    expect(qemuFull.blueprint.provision_guest_params.description).toBe('x'.repeat(512));
    expect(qemuFull.blueprint.provision_guest_params.tags).toEqual(['zeta', 'alpha']);
    expect(qemuFull.drift_baseline.tags).toEqual(['alpha', 'zeta']);
    expect(qemuFull.blueprint.provision_guest_params.ciuser).toBe('ubuntu');
    expect(qemuFull.blueprint.provision_guest_params.ssh_public_keys).toEqual([
      'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyDataForMutationTesting123456 u@h',
    ]);
    expect(qemuFull.blueprint.provision_guest_params.network).toEqual({
      ip: '10.1.2.3/24',
      gw: '10.1.2.1',
      ip6: 'fd00::1/64',
      gw6: 'fd00::ff',
      bridge: 'vmbr0',
      vlan_tag: 100,
      firewall: true,
    });
    expect(qemuFull.blueprint.required_inputs_for_replay).toEqual(['template_vmid']);
    expect(qemuFull.blueprint.override_hints).toEqual(['vmid', 'hostname', 'network.ip']);
    expect(qemuFull.blueprint.extended_config).toEqual({});
    expect(qemuFull.forensic_state.status_current).toEqual({ status: 'running', uptime: 123 });
    expect(qemuFull.workload_metadata?.role).toBe('edge-api');
    expect(qemuFull.workload_metadata?.notes).not.toContain('FAKE_TEST_ONLY_PVE_SECRET_1234567890');

    // 2. QEMU minimal/blank optional fields & null statusCurrent & fallback hostname
    const qemuMinimal = buildManifestFromLiveCapture(
      baseBundle({
        kind: 'qemu',
        vmid: 102,
        rawConfig: {
          name: '   ',
          description: '   ',
          tags: '',
          ciuser: '   ',
          sshkeys: '',
          net0: 'virtio=AA:BB:CC:DD:EE:01',
        },
        statusCurrent: null,
      }),
      { purpose: 'replica', includeSshPublicKeys: true, nowMs: NOW_MS }
    );
    expect(qemuMinimal.identity.hostname).toBe('qemu-102');
    expect('description' in qemuMinimal.blueprint.provision_guest_params).toBe(false);
    expect('tags' in qemuMinimal.blueprint.provision_guest_params).toBe(false);
    expect('ciuser' in qemuMinimal.blueprint.provision_guest_params).toBe(false);
    expect('ssh_public_keys' in qemuMinimal.blueprint.provision_guest_params).toBe(false);
    expect(qemuMinimal.blueprint.provision_guest_params.network).toEqual({ firewall: false });
    expect('status_current' in qemuMinimal.forensic_state).toBe(false);

    // 3. LXC zero swap, trimmed nameserver, hostname fallback & negative swap rejection
    const lxcEdge = buildManifestFromLiveCapture(
      baseBundle({
        kind: 'lxc',
        vmid: 201,
        rawConfig: {
          hostname: '  ct-01  ',
          swap: 0,
          nameserver: '  1.1.1.1  ',
          net0: 'name=eth0,bridge=vmbr0,ip=10.2.3.4/24',
        },
      }),
      { purpose: 'replica', nowMs: NOW_MS }
    );
    expect(lxcEdge.identity.hostname).toBe('ct-01');
    expect(lxcEdge.blueprint.provision_guest_params.swap_mb).toBe(0);
    expect(lxcEdge.blueprint.provision_guest_params.nameserver).toBe('1.1.1.1');
    expect(lxcEdge.blueprint.required_inputs_for_replay).toEqual(['ostemplate or template_vmid']);

    const lxcNeg = buildManifestFromLiveCapture(
      baseBundle({
        kind: 'lxc',
        vmid: 202,
        rawConfig: {
          hostname: '   ',
          swap: -5,
          nameserver: '   ',
        },
      }),
      { purpose: 'replica', nowMs: NOW_MS }
    );
    expect(lxcNeg.identity.hostname).toBe('lxc-202');
    expect('swap_mb' in lxcNeg.blueprint.provision_guest_params).toBe(false);
    expect('nameserver' in lxcNeg.blueprint.provision_guest_params).toBe(false);

    // 4. Backup coverage matrix & exact RPO equality boundaries (age_hours === 24)
    const pbsAtRpo = buildManifestFromLiveCapture(
      baseBundle({
        pbsSnapshots: [
          {
            pbs_target: 'pbs-1',
            datastore: 'ds',
            backup_id: 'ct/200',
            backup_time: '2026-01-01T00:00:00Z',
            verified: true,
            age_hours: 24,
          },
        ],
      }),
      { purpose: 'pre_delete', nowMs: NOW_MS }
    );
    expect(pbsAtRpo.backup_recovery.covered).toBe(true);
    expect(pbsAtRpo.backup_recovery.data_backup_status).toBe('pbs_verified');
    expect(pbsAtRpo.decommission_gate?.rehydration_ready).toBe(true);
    expect(pbsAtRpo.recreation_assessment.data_recovery_mode).toBe('pbs_snapshot');

    const vzAtRpo = buildManifestFromLiveCapture(
      baseBundle({
        pbsConfigured: false,
        pveVzdumpBackups: [
          {
            storage: 'local',
            volid: 'local:backup/vzdump-lxc-200.tar.zst',
            backup_time: '2026-01-01T00:00:00Z',
            age_hours: 24,
            size_bytes: 1048576,
            protected: false,
          },
        ],
      }),
      { purpose: 'pre_delete', rpoHours: 24, nowMs: NOW_MS }
    );
    expect(vzAtRpo.backup_recovery.covered).toBe(true);
    expect(vzAtRpo.backup_recovery.data_backup_status).toBe('pve_vzdump');
    expect(vzAtRpo.decommission_gate?.rehydration_ready).toBe(true);
    expect(vzAtRpo.recreation_assessment.data_recovery_mode).toBe('pve_vzdump');

    const jobOnly = buildManifestFromLiveCapture(
      baseBundle({ matchingBackupJobs: ['nightly-job'] }),
      { purpose: 'pre_delete', nowMs: NOW_MS }
    );
    expect(jobOnly.backup_recovery.covered).toBe(true);
    expect(jobOnly.backup_recovery.data_backup_status).toBe('none');
    expect(jobOnly.decommission_gate?.rehydration_ready).toBe(false);

    const noBackup = buildManifestFromLiveCapture(baseBundle(), {
      purpose: 'pre_delete',
      nowMs: NOW_MS,
    });
    expect(noBackup.backup_recovery.covered).toBe(false);
    expect(noBackup.backup_recovery.data_backup_status).toBe('none');

    // 5. Disk & network key strict regex anchors & multi-digit indexes
    const regexCheck = buildManifestFromLiveCapture(
      baseBundle({
        rawConfig: {
          scsi10: 's:d,size=1G',
          virtio10: 's:d,size=2G',
          sata10: 's:d,size=3G',
          ide10: 's:d,size=4G',
          unused10: 's:d,size=5G',
          mp10: '/a,mp=/b,size=6G',
          rootfs: 's:d,size=7G',
          xrootfs: 's:d,size=100G',
          rootfsx: 's:d,size=100G',
          virtioA: 's:d,size=100G',
          scsiA: 's:d,size=100G',
          sataA: 's:d,size=100G',
          ideA: 's:d,size=100G',
          unusedA: 's:d,size=100G',
          mpA: 's:d,size=100G',
          scsi1x: 's:d,size=100G',
          ipconfig10: 'ip=10.5.5.5/24',
          net10x: 'ip=10.6.6.6/24',
          ipconfigA: 'ip=10.7.7.7/24',
          ipconfig0x: 'ip=10.8.8.8/24',
        },
      }),
      { purpose: 'pre_delete', allowStateless: true, nowMs: NOW_MS }
    );
    expect(regexCheck.decommission_gate?.freed_capacity.disk_gb_total).toBe(28);
    expect(regexCheck.decommission_gate?.freed_capacity.ips).toEqual(['10.5.5.5/24']);
  });
});
