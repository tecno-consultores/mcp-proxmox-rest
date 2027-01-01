// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as path from 'node:path';
import { EXIT_CONFIG, EXIT_GUARDRAIL, ProxmoxSecurityError } from '../security/errors.js';
import { hasProtectedTags, parseProxmoxTagsString } from '../security/policy.js';
import { hasControlCharacters, redactUnknown } from '../security/redactor.js';
import { asRecord } from '../util/coerce.js';
import { assertConfinedExportDir, resolveDefaultExportDir } from './complianceExport.js';
import { canonicalizeConfig, computeSha256Hex } from './configDiff.js';
import {
  MAX_MANIFEST_LIST_ITEMS,
  boundArray,
  createNetworkSanitizerState,
  decodeProxmoxSshKeys,
  extractSshKeyFingerprints,
  redactManifestRecord,
  sanitizeNetworkValue,
} from './guestBlueprintSanitizer.js';

export type GuestBlueprintKind = 'qemu' | 'lxc';
export type ManifestPurpose = 'replica' | 'pre_delete' | 'audit' | 'provision';
export type ManifestLifecycleStage =
  'planned_dry_run' | 'provisioned' | 'partial_provision' | 'unknown_timeout' | 'live_capture';
export type DataBackupStatus = 'pbs_verified' | 'pbs_unverified' | 'pve_vzdump' | 'none';
export type DataRecoveryMode =
  'pbs_snapshot' | 'pve_vzdump' | 'stateless_reprovision' | 'manual_os_state_unknown';

export interface WorkloadMetadata {
  readonly role?: string;
  readonly stack?: string;
  readonly hostgrid_profile?: string;
  readonly notes?: string;
}

export interface GuestManifestIdentity {
  readonly target_id: string;
  readonly node: string;
  readonly kind: GuestBlueprintKind;
  readonly vmid: number;
  readonly hostname: string;
  readonly is_template: boolean;
  readonly captured_at: string;
}

export interface GuestBlueprintSection {
  readonly provision_guest_params: Record<string, unknown>;
  readonly required_inputs_for_replay: readonly string[];
  readonly inferred_hints: Record<string, unknown>;
  readonly extended_config: Record<string, unknown>;
  readonly ssh_key_fingerprints: readonly string[];
  readonly override_hints: readonly string[];
}

export interface GuestFirewallDependencies {
  readonly options: Record<string, unknown> | null;
  readonly rules: readonly Record<string, unknown>[];
  readonly aliases: readonly Record<string, unknown>[];
  readonly ipset: readonly Record<string, unknown>[];
}

export interface GuestDependenciesSection {
  readonly firewall: GuestFirewallDependencies;
  readonly ha: Record<string, unknown> | null;
  readonly replication: readonly Record<string, unknown>[];
  readonly backup_jobs: readonly Record<string, unknown>[];
  readonly pools: readonly string[];
  readonly acls: readonly Record<string, unknown>[];
  readonly local_snapshots: readonly Record<string, unknown>[];
  readonly pending_changes: readonly Record<string, unknown>[];
  readonly truncated?: Record<string, boolean>;
}

export interface LatestPbsSnapshotRef {
  readonly pbs_target: string;
  readonly datastore: string;
  readonly namespace?: string;
  readonly backup_id: string;
  readonly backup_time: string;
  readonly age_hours: number;
  readonly verified: boolean;
}

export interface PveVzdumpBackupRef {
  readonly storage: string;
  readonly volid: string;
  readonly backup_time: string;
  readonly age_hours: number;
  readonly size_bytes: number;
  readonly protected: boolean;
}

export interface GuestBackupRecovery {
  readonly pbs_configured: boolean;
  readonly covered: boolean;
  readonly data_backup_status: DataBackupStatus;
  readonly matching_jobs: readonly string[];
  readonly latest_pbs_snapshot: LatestPbsSnapshotRef | null;
  readonly latest_pve_vzdump: PveVzdumpBackupRef | null;
}

export interface RecreationAssessment {
  readonly fully_automatable_via_provision_guest: boolean;
  readonly data_recovery_mode: DataRecoveryMode;
  readonly recreation_gaps: readonly string[];
  readonly manual_steps: readonly string[];
}

export interface FreedCapacityEstimate {
  readonly cores: number;
  readonly memory_mb: number;
  readonly disk_gb_total: number;
  readonly ips: readonly string[];
}

export interface DecommissionGateReport {
  readonly config_rehydratable: boolean;
  readonly data_backup_status: DataBackupStatus;
  readonly rehydration_ready: boolean;
  readonly rpo_hours: number;
  readonly allow_stateless: boolean;
  readonly protected_tag_hit: boolean;
  readonly protection_flag_enabled: boolean;
  readonly is_template: boolean;
  readonly blockers: readonly string[];
  readonly warnings: readonly string[];
  readonly freed_capacity: FreedCapacityEstimate;
}

export interface GuestDriftBaseline {
  readonly kind: GuestBlueprintKind;
  readonly is_template: boolean;
  readonly config: Record<string, unknown>;
  readonly firewall_options: Record<string, unknown> | null;
  readonly firewall_rules: readonly Record<string, unknown>[];
  readonly ha: Record<string, unknown> | null;
  readonly tags: readonly string[];
}

export interface ManifestCollectionStatus {
  readonly captured_sections: readonly string[];
  readonly skipped_sections: readonly { readonly section: string; readonly reason: string }[];
}

export interface GuestManifestReceipt {
  readonly plan_id?: string;
  readonly principal_id?: string;
  readonly applied?: boolean | 'unknown';
  readonly created?: boolean;
  readonly upids: readonly string[];
  readonly manual_next_step?: Record<string, unknown> | null;
}

export interface GuestManifestV1 {
  readonly schema_version: '1.0';
  readonly kind: 'proxmox_guest_manifest';
  readonly purpose: ManifestPurpose;
  readonly lifecycle_stage: ManifestLifecycleStage;
  readonly sanitized_network: boolean;
  readonly identity: GuestManifestIdentity;
  readonly blueprint: GuestBlueprintSection;
  readonly forensic_state: Record<string, unknown>;
  readonly dependencies: GuestDependenciesSection;
  readonly backup_recovery: GuestBackupRecovery;
  readonly recreation_assessment: RecreationAssessment;
  readonly decommission_gate?: DecommissionGateReport;
  readonly drift_baseline: GuestDriftBaseline;
  readonly receipt?: GuestManifestReceipt;
  readonly workload_metadata?: WorkloadMetadata;
  readonly collection_status: ManifestCollectionStatus;
}

export interface LiveGuestCaptureBundle {
  readonly targetId: string;
  readonly node: string;
  readonly kind: GuestBlueprintKind;
  readonly vmid: number;
  readonly rawConfig: Record<string, unknown>;
  readonly statusCurrent: Record<string, unknown> | null;
  readonly dependencies: GuestDependenciesSection;
  readonly pbsConfigured: boolean;
  readonly pbsSnapshots: readonly LatestPbsSnapshotRef[];
  readonly pveVzdumpBackups: readonly PveVzdumpBackupRef[];
  readonly matchingBackupJobs: readonly string[];
  readonly collectionStatus: ManifestCollectionStatus;
  readonly warnings: readonly string[];
}

export interface BuildLiveManifestOptions {
  readonly purpose: ManifestPurpose;
  readonly includeSshPublicKeys?: boolean;
  readonly sanitizeNetwork?: boolean;
  readonly rpoHours?: number;
  readonly allowStateless?: boolean;
  readonly workloadMetadata?: WorkloadMetadata;
  readonly nowMs?: number;
}

export interface ManifestWriteResult {
  readonly manifestPath: string;
  readonly sha256Path: string;
  readonly sha256: string;
}

const SAFE_FILENAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,145}\.json$/;
const DISK_SIZE_RE = /size=([\d.]{1,14})([GMKT])/i;
const DISK_UNIT_FACTORS: Readonly<Record<string, number>> = Object.freeze({
  T: 1024,
  G: 1,
  M: 1 / 1024,
  K: 1 / (1024 * 1024),
});
const PRIMARY_QEMU_DISK_KEYS: readonly string[] = Object.freeze([
  'scsi0',
  'virtio0',
  'sata0',
  'ide0',
]);
const VOLATILE_DRIFT_CONFIG_KEYS: ReadonlySet<string> = new Set([
  'digest',
  'lock',
  'smbios1',
  'uptime',
  'pid',
  'mem',
  'netin',
  'netout',
  'diskread',
  'diskwrite',
  'loadavg',
  'timestamp',
  'status',
  'qmpstatus',
  'running-machine',
  'running-qemu',
]);
const VOLATILE_RULE_KEYS: ReadonlySet<string> = new Set(['digest', 'pos', 'ipversion']);
const CURATED_BASE_KEYS: ReadonlySet<string> = new Set([
  'hostname',
  'name',
  'cores',
  'memory',
  'swap',
  'onboot',
  'nameserver',
  'description',
  'tags',
  'unprivileged',
  'protection',
  'template',
  'ostype',
  'arch',
  'features',
  'rootfs',
  'net0',
  'ipconfig0',
  'ciuser',
  'sshkeys',
  'digest',
  'smbios1',
  'lock',
  'cipassword',
  'password',
]);
const EXTENDED_KEY_PREFIXES: readonly string[] = Object.freeze([
  'net',
  'mp',
  'scsi',
  'virtio',
  'sata',
  'ide',
  'unused',
  'hostpci',
  'usb',
  'virtiofs',
]);
const EXTENDED_EXACT_KEYS: ReadonlySet<string> = new Set([
  'efidisk0',
  'tpmstate0',
  'bios',
  'machine',
  'cpu',
  'numa',
  'balloon',
  'startup',
  'hookscript',
  'cicustom',
  'args',
  'agent',
  'scsihw',
  'sockets',
  'boot',
  'searchdomain',
]);

function compareCodepoint(a: string, b: string): number {
  if (a < b) return -1;
  return a > b ? 1 : 0;
}

function trimmedOrEmpty(raw?: string): string {
  return raw === undefined ? '' : raw.trim();
}

export function resolveDefaultManifestDir(
  env: Readonly<Record<string, string | undefined>> = process.env,
  explicitExportDir?: string
): string {
  const dedicated = trimmedOrEmpty(env.PROXMOX_MANIFEST_DIR);
  if (dedicated !== '') {
    return dedicated;
  }
  const explicit = trimmedOrEmpty(explicitExportDir);
  const baseExport = explicit !== '' ? explicit : resolveDefaultExportDir(env);
  return path.join(baseExport, 'manifests');
}

export function validateManifestFilename(filename: string): string {
  const trimmed = filename.trim();
  if (hasControlCharacters(trimmed) || trimmed.includes('..') || !SAFE_FILENAME_RE.test(trimmed)) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `Invalid manifest filename '${trimmed}': expected safe '*.json' basename without path separators or '..'.`,
      EXIT_CONFIG
    );
  }
  return trimmed;
}

function formatUtcStamp(nowMs: number): string {
  return new Date(nowMs)
    .toISOString()
    .replaceAll(/[-:]/g, '')
    .replace(/\.\d{3}Z$/, 'Z');
}

export function buildDefaultManifestFilename(input: {
  readonly targetId: string;
  readonly node: string;
  readonly kind: GuestBlueprintKind;
  readonly vmid: number;
  readonly purpose: ManifestPurpose;
  readonly nowMs?: number;
}): string {
  const safeTarget = input.targetId.replaceAll(/[^a-zA-Z0-9_-]/g, '_') || 'target';
  const safeNode = input.node.replaceAll(/[^a-zA-Z0-9_-]/g, '_') || 'node';
  const stamp = formatUtcStamp(input.nowMs ?? Date.now());
  return `${safeTarget}__${safeNode}__${input.kind}-${input.vmid}__${input.purpose}__${stamp}.manifest.json`;
}

export function validateManifestWriteTarget(input: {
  readonly baseDir: string;
  readonly manifestSubdir?: string;
  readonly filename?: string;
  readonly defaultFilename: string;
}): { readonly dir: string; readonly filePath: string; readonly sha256Path: string } {
  const dir = assertConfinedExportDir(input.manifestSubdir, input.baseDir);
  const name = validateManifestFilename(input.filename ?? input.defaultFilename);
  const filePath = path.join(dir, name);
  const sha256Path = `${filePath}.sha256`;
  if (fs.existsSync(filePath) || fs.existsSync(sha256Path)) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `Manifest artifact '${name}' already exists; O_EXCL forbids silent overwrite.`,
      EXIT_GUARDRAIL
    );
  }
  return { dir, filePath, sha256Path };
}

function openExclusive0600(filePath: string): number {
  const flags =
    fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW;
  try {
    return fs.openSync(filePath, flags, 0o600);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'EEXIST') {
      throw new ProxmoxSecurityError(
        'PERMISSION_DENIED',
        `Manifest target '${path.basename(filePath)}' already exists (O_EXCL).`,
        EXIT_GUARDRAIL
      );
    }
    throw err;
  }
}

export function writeFileExclusive0600NoFollow(filePath: string, content: string): void {
  const fd = openExclusive0600(filePath);
  try {
    fs.fchmodSync(fd, 0o600);
    fs.writeFileSync(fd, content, 'utf8');
  } finally {
    fs.closeSync(fd);
  }
}

export function writeGuestManifest0600(
  manifest: GuestManifestV1,
  target: {
    readonly baseDir: string;
    readonly manifestSubdir?: string;
    readonly filename?: string;
    readonly nowMs?: number;
  }
): ManifestWriteResult {
  const defaultFilename = buildDefaultManifestFilename({
    targetId: manifest.identity.target_id,
    node: manifest.identity.node,
    kind: manifest.identity.kind,
    vmid: manifest.identity.vmid,
    purpose: manifest.purpose,
    ...(target.nowMs !== undefined ? { nowMs: target.nowMs } : {}),
  });
  const resolved = validateManifestWriteTarget({
    baseDir: target.baseDir,
    ...(target.manifestSubdir !== undefined ? { manifestSubdir: target.manifestSubdir } : {}),
    ...(target.filename !== undefined ? { filename: target.filename } : {}),
    defaultFilename,
  });
  const redacted = redactManifestRecord(manifest as unknown as Record<string, unknown>);
  const canonical = canonicalizeConfig(redacted);
  const sha256 = computeSha256Hex(canonical);
  writeFileExclusive0600NoFollow(resolved.filePath, canonical);
  writeFileExclusive0600NoFollow(resolved.sha256Path, `${sha256}\n`);
  return {
    manifestPath: resolved.filePath,
    sha256Path: resolved.sha256Path,
    sha256,
  };
}

function isTruthyFlag(value: unknown): boolean {
  return value === 1 || value === '1' || value === true;
}

function toPositiveNumber(value: unknown): number | undefined {
  const n = typeof value === 'number' ? value : Number(value);
  return Number.isFinite(n) && n > 0 ? n : undefined;
}

function parseKvCsv(raw: unknown): Record<string, string> {
  if (typeof raw !== 'string' || raw.trim() === '') {
    return {};
  }
  const out: Record<string, string> = {};
  for (const part of raw.split(',')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
    }
  }
  return out;
}

function parseDiskSizeGb(raw: unknown): number {
  if (typeof raw !== 'string') return 0;
  const match = DISK_SIZE_RE.exec(raw);
  if (!match) return 0;
  const amount = Number(match[1]);
  const unit = match[2]!.toUpperCase();
  const factor = DISK_UNIT_FACTORS[unit]!;
  return Math.round(amount * factor * 100) / 100;
}

function parseStorageFromDiskSpec(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const firstToken = raw.split(',')[0]!.trim();
  const colonIdx = firstToken.indexOf(':');
  return colonIdx > 0 ? firstToken.slice(0, colonIdx) : undefined;
}

function findPrimaryQemuDisk(config: Record<string, unknown>): {
  readonly key: string;
  readonly value: string;
} | null {
  for (const key of PRIMARY_QEMU_DISK_KEYS) {
    const val = config[key];
    if (typeof val === 'string' && !val.includes('media=cdrom')) {
      return { key, value: val };
    }
  }
  return null;
}

function pickDefinedMapKeys(
  source: Record<string, string>,
  keys: readonly string[]
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const key of keys) {
    const val = source[key];
    if (val) out[key] = val;
  }
  return out;
}

function buildNet0OptionalMeta(
  kind: GuestBlueprintKind,
  net: Record<string, string>
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const tag = toPositiveNumber(net.tag);
  if (net.bridge) out.bridge = net.bridge;
  if (kind === 'lxc' && net.name) out.name = net.name;
  if (tag !== undefined) out.vlan_tag = tag;
  return out;
}

function parseNet0ForBlueprint(
  kind: GuestBlueprintKind,
  config: Record<string, unknown>
): Record<string, unknown> {
  const net = parseKvCsv(config.net0);
  const ipCfg = kind === 'qemu' ? parseKvCsv(config.ipconfig0) : net;
  return {
    ...pickDefinedMapKeys(ipCfg, ['ip', 'gw', 'ip6', 'gw6']),
    ...buildNet0OptionalMeta(kind, net),
    firewall: isTruthyFlag(net.firewall),
  };
}

function hasDockerFeaturesInConfig(config: Record<string, unknown>): boolean {
  const feat = parseKvCsv(config.features);
  return isTruthyFlag(feat.nesting) && isTruthyFlag(feat.keyctl);
}

function buildDiskMetaFromSpec(
  rawSpec: unknown,
  resizeDisk?: string
): { readonly storage?: string; readonly diskGb?: number; readonly resizeDisk?: string } {
  const storage = parseStorageFromDiskSpec(rawSpec);
  const gb = parseDiskSizeGb(rawSpec);
  const out: { storage?: string; diskGb?: number; resizeDisk?: string } = {};
  if (storage) out.storage = storage;
  if (gb > 0) out.diskGb = Math.ceil(gb);
  if (resizeDisk) out.resizeDisk = resizeDisk;
  return out;
}

function extractDiskMeta(
  kind: GuestBlueprintKind,
  config: Record<string, unknown>
): { readonly storage?: string; readonly diskGb?: number; readonly resizeDisk?: string } {
  if (kind === 'lxc') {
    return buildDiskMetaFromSpec(config.rootfs);
  }
  const primary = findPrimaryQemuDisk(config);
  return primary === null ? {} : buildDiskMetaFromSpec(primary.value, primary.key);
}

function isExtendedConfigKey(key: string, primaryQemuKey: string | null): boolean {
  if (CURATED_BASE_KEYS.has(key) || key === primaryQemuKey) return false;
  if (EXTENDED_EXACT_KEYS.has(key)) return true;
  return EXTENDED_KEY_PREFIXES.some(
    (prefix) => key.startsWith(prefix) && /^\d+$/.test(key.slice(prefix.length))
  );
}

function shouldKeepExtendedEntry(key: string, val: unknown, primaryKey: string | null): boolean {
  if (key === 'sockets' && toPositiveNumber(val) === 1) return false;
  return isExtendedConfigKey(key, primaryKey);
}

function resolvePrimaryQemuKey(
  kind: GuestBlueprintKind,
  config: Record<string, unknown>
): string | null {
  if (kind !== 'qemu') return null;
  const primary = findPrimaryQemuDisk(config);
  return primary === null ? null : primary.key;
}

function extractExtendedConfig(
  kind: GuestBlueprintKind,
  config: Record<string, unknown>
): Record<string, unknown> {
  const primaryKey = resolvePrimaryQemuKey(kind, config);
  const extended: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(config)) {
    if (shouldKeepExtendedEntry(key, val, primaryKey)) {
      extended[key] = val;
    }
  }
  return redactManifestRecord(extended);
}

function collectDependencyCountGaps(deps: GuestDependenciesSection): readonly string[] {
  const countSpecs: readonly (readonly [string, number])[] = [
    ['guest_firewall_rules', deps.firewall.rules.length],
    ['zfs_replication', deps.replication.length],
    ['resource_pools', deps.pools.length],
    ['guest_acls', deps.acls.length],
    ['pending_changes', deps.pending_changes.length],
  ];
  const gaps = countSpecs.filter(([, n]) => n > 0).map(([label, n]) => `${label}:${n}`);
  if (deps.ha !== null) gaps.push('ha_resource');
  return gaps;
}

function collectExtraConfigGaps(
  extended: Record<string, unknown>,
  deps: GuestDependenciesSection
): readonly string[] {
  const extKeys = [...Object.keys(extended)].sort(compareCodepoint);
  return [...extKeys.map((k) => `extended_config:${k}`), ...collectDependencyCountGaps(deps)];
}

function buildOptionalCommonFields(
  config: Record<string, unknown>,
  tags: readonly string[]
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const cores = toPositiveNumber(config.cores);
  const memoryMb = toPositiveNumber(config.memory);
  if (cores !== undefined) out.cores = cores;
  if (memoryMb !== undefined) out.memory_mb = memoryMb;
  if (config.onboot !== undefined) out.onboot = isTruthyFlag(config.onboot);
  return { ...out, ...buildOptionalTextFields(config, tags) };
}

function buildOptionalTextFields(
  config: Record<string, unknown>,
  tags: readonly string[]
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const desc = typeof config.description === 'string' ? config.description.trim() : '';
  if (desc !== '') out.description = desc.slice(0, 512);
  if (tags.length > 0) out.tags = [...tags];
  return out;
}

function toNonNegNumber(value: unknown): number | undefined {
  const n = typeof value === 'number' ? value : Number(value);
  return Number.isFinite(n) && n >= 0 ? n : undefined;
}

function buildLxcSpecificParams(config: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {
    unprivileged: isTruthyFlag(config.unprivileged),
    require_docker_features: hasDockerFeaturesInConfig(config),
  };
  const swapMb = toNonNegNumber(config.swap);
  if (swapMb !== undefined) out.swap_mb = swapMb;
  const ns = typeof config.nameserver === 'string' ? config.nameserver.trim() : '';
  if (ns !== '') out.nameserver = ns;
  return out;
}

function readTrimmedString(raw: unknown): string {
  return typeof raw === 'string' ? raw.trim() : '';
}

function buildQemuSpecificParams(
  config: Record<string, unknown>,
  sshKeys: readonly string[],
  includeKeys: boolean,
  resizeDisk?: string
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const ciuser = readTrimmedString(config.ciuser);
  if (ciuser !== '') out.ciuser = ciuser;
  if (resizeDisk) out.resize_disk = resizeDisk;
  return includeKeys && sshKeys.length > 0 ? { ...out, ssh_public_keys: [...sshKeys] } : out;
}

function resolveHostname(
  kind: GuestBlueprintKind,
  config: Record<string, unknown>,
  vmid: number
): string {
  const raw = kind === 'lxc' ? config.hostname : config.name;
  return typeof raw === 'string' && raw.trim() !== '' ? raw.trim() : `${kind}-${vmid}`;
}

function buildInferredHints(
  kind: GuestBlueprintKind,
  cfg: Record<string, unknown>
): Record<string, unknown> {
  const hints: Record<string, unknown> = {};
  if (typeof cfg.ostype === 'string') hints.ostype = cfg.ostype;
  if (typeof cfg.arch === 'string') hints.arch = cfg.arch;
  if (kind === 'lxc') hints.detected_docker_features = hasDockerFeaturesInConfig(cfg);
  return hints;
}

function buildDiskProvisionFields(disk: {
  readonly storage?: string;
  readonly diskGb?: number;
}): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (disk.storage) out.storage = disk.storage;
  if (disk.diskGb !== undefined) out.disk_gb = disk.diskGb;
  return out;
}

function buildBlueprintFromConfig(
  bundle: LiveGuestCaptureBundle,
  includeSshPublicKeys: boolean
): GuestBlueprintSection {
  const cfg = redactManifestRecord(bundle.rawConfig);
  const tags = parseProxmoxTagsString(cfg.tags);
  const disk = extractDiskMeta(bundle.kind, cfg);
  const sshKeys = bundle.kind === 'qemu' ? decodeProxmoxSshKeys(cfg.sshkeys) : [];
  const kindFields =
    bundle.kind === 'lxc'
      ? buildLxcSpecificParams(cfg)
      : buildQemuSpecificParams(cfg, sshKeys, includeSshPublicKeys, disk.resizeDisk);
  const provisionParams: Record<string, unknown> = {
    kind: bundle.kind,
    node: bundle.node,
    hostname: resolveHostname(bundle.kind, cfg, bundle.vmid),
    ...buildOptionalCommonFields(cfg, tags),
    ...buildDiskProvisionFields(disk),
    network: parseNet0ForBlueprint(bundle.kind, cfg),
    ...kindFields,
  };
  return {
    provision_guest_params: provisionParams,
    required_inputs_for_replay:
      bundle.kind === 'lxc' ? ['ostemplate or template_vmid'] : ['template_vmid'],
    inferred_hints: buildInferredHints(bundle.kind, cfg),
    extended_config: extractExtendedConfig(bundle.kind, cfg),
    ssh_key_fingerprints: extractSshKeyFingerprints(sshKeys),
    override_hints: ['vmid', 'hostname', 'network.ip'],
  };
}

function pickFreshBackupStatus(
  verifiedPbs: LatestPbsSnapshotRef | null,
  latestVzdump: PveVzdumpBackupRef | null,
  rpoHours: number
): DataBackupStatus | null {
  if (verifiedPbs !== null && verifiedPbs.age_hours <= rpoHours) return 'pbs_verified';
  if (latestVzdump !== null && latestVzdump.age_hours <= rpoHours) return 'pve_vzdump';
  return null;
}

function classifyBackupStatus(
  verifiedPbs: LatestPbsSnapshotRef | null,
  latestPbs: LatestPbsSnapshotRef | null,
  latestVzdump: PveVzdumpBackupRef | null,
  rpoHours: number
): DataBackupStatus {
  const fresh = pickFreshBackupStatus(verifiedPbs, latestVzdump, rpoHours);
  if (fresh !== null) return fresh;
  if (verifiedPbs !== null) return 'pbs_verified';
  if (latestVzdump !== null) return 'pve_vzdump';
  return latestPbs !== null ? 'pbs_unverified' : 'none';
}

function hasAnyBackupCoverage(
  latestPbs: LatestPbsSnapshotRef | null,
  latestVzdump: PveVzdumpBackupRef | null,
  jobs: readonly string[]
): boolean {
  return latestPbs !== null || latestVzdump !== null || jobs.length > 0;
}

function pickBestBackupRecovery(
  bundle: LiveGuestCaptureBundle,
  rpoHours: number
): GuestBackupRecovery {
  const sortedPbs = [...bundle.pbsSnapshots].sort((a, b) => a.age_hours - b.age_hours);
  const sortedVzdump = [...bundle.pveVzdumpBackups].sort((a, b) => a.age_hours - b.age_hours);
  const verifiedPbs = sortedPbs.find((s) => s.verified) ?? null;
  const latestPbs = verifiedPbs ?? sortedPbs[0] ?? null;
  const latestVzdump = sortedVzdump[0] ?? null;
  return {
    pbs_configured: bundle.pbsConfigured,
    covered: hasAnyBackupCoverage(latestPbs, latestVzdump, bundle.matchingBackupJobs),
    data_backup_status: classifyBackupStatus(verifiedPbs, latestPbs, latestVzdump, rpoHours),
    matching_jobs: [...bundle.matchingBackupJobs],
    latest_pbs_snapshot: latestPbs,
    latest_pve_vzdump: latestVzdump,
  };
}

function resolveDataRecoveryMode(
  backup: GuestBackupRecovery,
  allowStateless: boolean
): DataRecoveryMode {
  if (
    backup.data_backup_status === 'pbs_verified' ||
    backup.data_backup_status === 'pbs_unverified'
  ) {
    return 'pbs_snapshot';
  }
  if (backup.data_backup_status === 'pve_vzdump') return 'pve_vzdump';
  return allowStateless ? 'stateless_reprovision' : 'manual_os_state_unknown';
}

function computeTotalDiskGb(config: Record<string, unknown>): number {
  let total = 0;
  for (const [key, val] of Object.entries(config)) {
    if (/^(?:rootfs|mp\d+|scsi\d+|virtio\d+|sata\d+|ide\d+|unused\d+)$/.test(key)) {
      total += parseDiskSizeGb(val);
    }
  }
  return Math.round(total * 100) / 100;
}

const DYNAMIC_IP_MODES: ReadonlySet<string> = new Set(['dhcp', 'auto']);

function isStaticIpValue(raw?: string): raw is string {
  return raw !== undefined && raw !== '' && !DYNAMIC_IP_MODES.has(raw);
}

function extractIpsFromNetEntry(val: unknown): readonly string[] {
  const kv = parseKvCsv(val);
  return [kv.ip, kv.ip6].filter(isStaticIpValue);
}

function extractConfiguredIps(config: Record<string, unknown>): readonly string[] {
  const ips: string[] = [];
  for (const [key, val] of Object.entries(config)) {
    if (/^(?:net\d+|ipconfig\d+)$/.test(key)) {
      ips.push(...extractIpsFromNetEntry(val));
    }
  }
  return [...new Set(ips)];
}

function hasFreshValidBackup(backup: GuestBackupRecovery, rpoHours: number): boolean {
  const pbs = backup.latest_pbs_snapshot;
  if (pbs !== null && pbs.verified && pbs.age_hours <= rpoHours) return true;
  const vz = backup.latest_pve_vzdump;
  return vz !== null && vz.age_hours <= rpoHours;
}

function resolveMissingBackupBlocker(backup: GuestBackupRecovery): string {
  if (backup.data_backup_status === 'pbs_unverified') return 'NO_FRESH_VERIFIED_BACKUP';
  if (backup.latest_pbs_snapshot !== null || backup.latest_pve_vzdump !== null) {
    return 'BACKUP_EXCEEDS_RPO';
  }
  return 'NO_BACKUP_FOUND';
}

function evaluateBackupGate(
  backup: GuestBackupRecovery,
  rpoHours: number,
  allowStateless: boolean
): { readonly blockers: readonly string[]; readonly warnings: readonly string[] } {
  const blockers: string[] = [];
  const warnings: string[] = [];
  if (!backup.pbs_configured) {
    warnings.push('NO_PBS_TARGET_CONFIGURED: evaluated native PVE vzdump backups instead.');
  }
  if (backup.data_backup_status === 'pbs_unverified') {
    warnings.push('PBS_SNAPSHOT_UNVERIFIED: latest PBS snapshot is not verified.');
  }
  if (!allowStateless && !hasFreshValidBackup(backup, rpoHours)) {
    blockers.push(resolveMissingBackupBlocker(backup));
  }
  return { blockers, warnings };
}

function collectGuestLockBlockers(
  protectionFlag: boolean,
  protectedTagHit: boolean,
  isTemplate: boolean
): string[] {
  const blockers: string[] = [];
  if (protectionFlag) blockers.push('PROTECTION_FLAG_ENABLED');
  if (protectedTagHit) blockers.push('PROTECTED_TAG_HIT');
  if (isTemplate) blockers.push('TEMPLATE_GUEST');
  return blockers;
}

export function evaluateDecommissionGate(input: {
  readonly rawConfig: Record<string, unknown>;
  readonly backupRecovery: GuestBackupRecovery;
  readonly rpoHours?: number;
  readonly allowStateless?: boolean;
}): DecommissionGateReport {
  const rpoHours = input.rpoHours ?? 24;
  const allowStateless = input.allowStateless === true;
  const protectedTagHit = hasProtectedTags(parseProxmoxTagsString(input.rawConfig.tags));
  const protectionFlag = isTruthyFlag(input.rawConfig.protection);
  const isTemplate = isTruthyFlag(input.rawConfig.template);
  const backupEval = evaluateBackupGate(input.backupRecovery, rpoHours, allowStateless);
  const blockers = [
    ...collectGuestLockBlockers(protectionFlag, protectedTagHit, isTemplate),
    ...backupEval.blockers,
  ];
  return {
    config_rehydratable: true,
    data_backup_status: input.backupRecovery.data_backup_status,
    rehydration_ready: blockers.length === 0,
    rpo_hours: rpoHours,
    allow_stateless: allowStateless,
    protected_tag_hit: protectedTagHit,
    protection_flag_enabled: protectionFlag,
    is_template: isTemplate,
    blockers,
    warnings: backupEval.warnings,
    freed_capacity: {
      cores: toPositiveNumber(input.rawConfig.cores) ?? 0,
      memory_mb: toPositiveNumber(input.rawConfig.memory) ?? 0,
      disk_gb_total: computeTotalDiskGb(input.rawConfig),
      ips: extractConfiguredIps(input.rawConfig),
    },
  };
}

function stripKeys(
  record: Record<string, unknown>,
  excluded: ReadonlySet<string>
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(record)) {
    if (!excluded.has(k.toLowerCase())) {
      out[k] = v;
    }
  }
  return out;
}

export function buildGuestDriftBaseline(input: {
  readonly kind: GuestBlueprintKind;
  readonly rawConfig: Record<string, unknown>;
  readonly firewallOptions: Record<string, unknown> | null;
  readonly firewallRules: readonly Record<string, unknown>[];
  readonly ha: Record<string, unknown> | null;
}): GuestDriftBaseline {
  const redactedCfg = redactManifestRecord(input.rawConfig);
  const fwOpts =
    input.firewallOptions !== null
      ? stripKeys(redactManifestRecord(input.firewallOptions), new Set(['digest']))
      : null;
  const fwRules = input.firewallRules.map((rule) =>
    stripKeys(redactManifestRecord(rule), VOLATILE_RULE_KEYS)
  );
  const haClean =
    input.ha !== null ? stripKeys(redactManifestRecord(input.ha), new Set(['digest'])) : null;
  return {
    kind: input.kind,
    is_template: isTruthyFlag(redactedCfg.template),
    config: stripKeys(redactedCfg, VOLATILE_DRIFT_CONFIG_KEYS),
    firewall_options: fwOpts,
    firewall_rules: fwRules,
    ha: haClean,
    tags: [...parseProxmoxTagsString(redactedCfg.tags)].sort(compareCodepoint),
  };
}

function buildManualSteps(
  blueprint: GuestBlueprintSection,
  gaps: readonly string[],
  backup: GuestBackupRecovery
): readonly string[] {
  const steps: string[] = [];
  if (blueprint.required_inputs_for_replay.length > 0) {
    steps.push(
      `Provide required replay inputs: ${blueprint.required_inputs_for_replay.join(', ')}.`
    );
  }
  if (gaps.length > 0) {
    steps.push(
      'Re-apply non-curated resources listed in recreation_gaps[] (extended_config / firewall / HA / pools).'
    );
  }
  if (backup.data_backup_status === 'pbs_verified' || backup.data_backup_status === 'pve_vzdump') {
    steps.push(
      'Restore workload disk data from referenced backup snapshot if stateful recovery is needed.'
    );
  }
  return steps;
}

function applyOptionalNetworkSanitization(
  manifest: GuestManifestV1,
  sanitize: boolean
): GuestManifestV1 {
  if (!sanitize) return manifest;
  const sanitized = sanitizeNetworkValue(
    manifest,
    createNetworkSanitizerState()
  ) as GuestManifestV1;
  return { ...sanitized, sanitized_network: true };
}

function buildOptionalLiveExtras(
  bundle: LiveGuestCaptureBundle,
  backupRecovery: GuestBackupRecovery,
  options: BuildLiveManifestOptions
): Pick<GuestManifestV1, 'decommission_gate' | 'workload_metadata'> {
  const out: { decommission_gate?: DecommissionGateReport; workload_metadata?: WorkloadMetadata } =
    {};
  if (options.purpose === 'pre_delete') {
    out.decommission_gate = evaluateDecommissionGate({
      rawConfig: bundle.rawConfig,
      backupRecovery,
      rpoHours: options.rpoHours ?? 24,
      allowStateless: options.allowStateless === true,
    });
  }
  if (options.workloadMetadata !== undefined) {
    out.workload_metadata = redactUnknown(options.workloadMetadata) as WorkloadMetadata;
  }
  return out;
}

export function buildManifestFromLiveCapture(
  bundle: LiveGuestCaptureBundle,
  options: BuildLiveManifestOptions
): GuestManifestV1 {
  const nowMs = options.nowMs ?? Date.now();
  const rpoHours = options.rpoHours ?? 24;
  const blueprint = buildBlueprintFromConfig(bundle, options.includeSshPublicKeys !== false);
  const backupRecovery = pickBestBackupRecovery(bundle, rpoHours);
  const gaps = collectExtraConfigGaps(blueprint.extended_config, bundle.dependencies);
  const forensicState: Record<string, unknown> = {
    raw_config: redactManifestRecord(bundle.rawConfig),
    ...(bundle.statusCurrent !== null
      ? { status_current: redactManifestRecord(bundle.statusCurrent) }
      : {}),
  };
  const manifest: GuestManifestV1 = {
    schema_version: '1.0',
    kind: 'proxmox_guest_manifest',
    purpose: options.purpose,
    lifecycle_stage: 'live_capture',
    sanitized_network: false,
    identity: {
      target_id: bundle.targetId,
      node: bundle.node,
      kind: bundle.kind,
      vmid: bundle.vmid,
      hostname: resolveHostname(bundle.kind, bundle.rawConfig, bundle.vmid),
      is_template: isTruthyFlag(bundle.rawConfig.template),
      captured_at: new Date(nowMs).toISOString(),
    },
    blueprint,
    forensic_state: forensicState,
    dependencies: bundle.dependencies,
    backup_recovery: backupRecovery,
    recreation_assessment: {
      fully_automatable_via_provision_guest: false,
      data_recovery_mode: resolveDataRecoveryMode(backupRecovery, options.allowStateless === true),
      recreation_gaps: gaps,
      manual_steps: buildManualSteps(blueprint, gaps, backupRecovery),
    },
    ...buildOptionalLiveExtras(bundle, backupRecovery, options),
    drift_baseline: buildGuestDriftBaseline({
      kind: bundle.kind,
      rawConfig: bundle.rawConfig,
      firewallOptions: bundle.dependencies.firewall.options,
      firewallRules: bundle.dependencies.firewall.rules,
      ha: bundle.dependencies.ha,
    }),
    collection_status: bundle.collectionStatus,
  };
  return applyOptionalNetworkSanitization(manifest, options.sanitizeNetwork === true);
}

export interface BuildProvisionManifestInput {
  readonly targetId: string;
  readonly node: string;
  readonly kind: GuestBlueprintKind;
  readonly vmid: number;
  readonly hostname: string;
  readonly lifecycleStage: ManifestLifecycleStage;
  readonly provisionParams: Record<string, unknown>;
  readonly sshPublicKeys: readonly string[];
  readonly guestConfig?: Record<string, unknown>;
  readonly pbsBackupCoverage?: {
    readonly covered: boolean;
    readonly matching_jobs: readonly string[];
  };
  readonly receipt: GuestManifestReceipt;
  readonly workloadMetadata?: WorkloadMetadata;
  readonly nowMs?: number;
}

const EMPTY_DEPENDENCIES: GuestDependenciesSection = Object.freeze({
  firewall: Object.freeze({ options: null, rules: [], aliases: [], ipset: [] }),
  ha: null,
  replication: [],
  backup_jobs: [],
  pools: [],
  acls: [],
  local_snapshots: [],
  pending_changes: [],
});

function buildProvisionBackupSummary(
  coverage?: BuildProvisionManifestInput['pbsBackupCoverage']
): GuestBackupRecovery {
  const covered = coverage?.covered ?? false;
  return {
    pbs_configured: covered,
    covered,
    data_backup_status: 'none',
    matching_jobs: [...(coverage?.matching_jobs ?? [])],
    latest_pbs_snapshot: null,
    latest_pve_vzdump: null,
  };
}

function buildProvisionDriftConfig(
  redactedParams: Record<string, unknown>,
  guestConfig?: Record<string, unknown>
): Record<string, unknown> {
  if (guestConfig === undefined) return redactedParams;
  const redactedCfg = redactManifestRecord(guestConfig);
  return Object.keys(redactedCfg).length > 0 ? redactedCfg : redactedParams;
}

function buildProvisionForensicAndSections(guestConfig?: Record<string, unknown>): {
  readonly forensicState: Record<string, unknown>;
  readonly sections: readonly string[];
} {
  if (guestConfig === undefined) {
    return { forensicState: {}, sections: ['provision_spec'] };
  }
  return {
    forensicState: { raw_config: redactManifestRecord(guestConfig) },
    sections: ['provision_spec', 'guest_config'],
  };
}

export function buildManifestFromProvision(input: BuildProvisionManifestInput): GuestManifestV1 {
  const redactedParams = redactManifestRecord(input.provisionParams);
  const manualSteps = input.receipt.manual_next_step
    ? ['Complete manual_next_step (e.g. Nesting + keyctl toggle) and start the container.']
    : [];
  const { forensicState, sections } = buildProvisionForensicAndSections(input.guestConfig);
  return {
    schema_version: '1.0',
    kind: 'proxmox_guest_manifest',
    purpose: 'provision',
    lifecycle_stage: input.lifecycleStage,
    sanitized_network: false,
    identity: {
      target_id: input.targetId,
      node: input.node,
      kind: input.kind,
      vmid: input.vmid,
      hostname: input.hostname,
      is_template: false,
      captured_at: new Date(input.nowMs ?? Date.now()).toISOString(),
    },
    blueprint: {
      provision_guest_params: redactedParams,
      required_inputs_for_replay: [],
      inferred_hints: {},
      extended_config: {},
      ssh_key_fingerprints: extractSshKeyFingerprints(input.sshPublicKeys),
      override_hints: ['vmid', 'hostname', 'network.ip'],
    },
    forensic_state: forensicState,
    dependencies: EMPTY_DEPENDENCIES,
    backup_recovery: buildProvisionBackupSummary(input.pbsBackupCoverage),
    recreation_assessment: {
      fully_automatable_via_provision_guest: manualSteps.length === 0,
      data_recovery_mode: 'stateless_reprovision',
      recreation_gaps: [],
      manual_steps: manualSteps,
    },
    drift_baseline: buildGuestDriftBaseline({
      kind: input.kind,
      rawConfig: buildProvisionDriftConfig(redactedParams, input.guestConfig),
      firewallOptions: null,
      firewallRules: [],
      ha: null,
    }),
    receipt: input.receipt,
    ...(input.workloadMetadata !== undefined
      ? { workload_metadata: redactUnknown(input.workloadMetadata) as WorkloadMetadata }
      : {}),
    collection_status: { captured_sections: sections, skipped_sections: [] },
  };
}

function collectTruncatedMap(
  entries: readonly (readonly [string, boolean])[]
): Record<string, boolean> | undefined {
  const truncated: Record<string, boolean> = {};
  for (const [key, isTrunc] of entries) {
    if (isTrunc) truncated[key] = true;
  }
  return Object.keys(truncated).length > 0 ? truncated : undefined;
}

export function boundManifestForInlineResponse(
  manifest: GuestManifestV1,
  limit = MAX_MANIFEST_LIST_ITEMS
): GuestManifestV1 {
  const deps = manifest.dependencies;
  const rules = boundArray(deps.firewall.rules, limit);
  const aliases = boundArray(deps.firewall.aliases, limit);
  const ipset = boundArray(deps.firewall.ipset, limit);
  const snaps = boundArray(deps.local_snapshots, limit);
  const acls = boundArray(deps.acls, limit);
  const pending = boundArray(deps.pending_changes, limit);
  const truncated = collectTruncatedMap([
    ['firewall_rules', rules.truncated],
    ['firewall_aliases', aliases.truncated],
    ['firewall_ipset', ipset.truncated],
    ['local_snapshots', snaps.truncated],
    ['acls', acls.truncated],
    ['pending_changes', pending.truncated],
  ]);
  return {
    ...manifest,
    dependencies: {
      ...deps,
      firewall: {
        options: deps.firewall.options,
        rules: rules.items,
        aliases: aliases.items,
        ipset: ipset.items,
      },
      local_snapshots: snaps.items,
      acls: acls.items,
      pending_changes: pending.items,
      ...(truncated !== undefined ? { truncated } : {}),
    },
  };
}

export function buildCompactManifestSummary(
  manifest: GuestManifestV1,
  writeResult: ManifestWriteResult
): Record<string, unknown> {
  return {
    written: true,
    manifest_path: writeResult.manifestPath,
    sha256_path: writeResult.sha256Path,
    sha256: writeResult.sha256,
    schema_version: manifest.schema_version,
    purpose: manifest.purpose,
    lifecycle_stage: manifest.lifecycle_stage,
    sanitized_network: manifest.sanitized_network,
    identity: manifest.identity,
    blueprint: manifest.blueprint,
    backup_recovery: manifest.backup_recovery,
    recreation_assessment: manifest.recreation_assessment,
    ...(manifest.decommission_gate ? { decommission_gate: manifest.decommission_gate } : {}),
    collection_status: manifest.collection_status,
  };
}

export function isGuestManifestObject(raw: unknown): raw is GuestManifestV1 {
  const rec = asRecord(raw);
  return (
    rec.kind === 'proxmox_guest_manifest' &&
    rec.schema_version === '1.0' &&
    typeof rec.drift_baseline === 'object' &&
    rec.drift_baseline !== null
  );
}
