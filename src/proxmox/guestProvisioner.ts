// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { EXIT_CONFIG, ProxmoxSecurityError } from '../security/errors.js';
import { redactUnknown } from '../security/redactor.js';
import { asRecord } from '../util/coerce.js';
import {
  buildLxcCreatePayload,
  buildManualDockerNextStep,
  buildQemuCloudInitConfigPayload,
  parseOstemplateVolid,
  type GuestProvisionSpec,
  type ManualNextStep,
} from './provisionValidator.js';
import type { ProxmoxRestClient } from './restClient.js';
import { extractNodeFromUpid, pollUpidTask, type UpidPollOptions } from './upidPoller.js';

export interface ProvisionPreflightResult {
  readonly vmid: number;
  readonly node: string;
  readonly kind: 'lxc' | 'qemu';
  readonly nodeRamFreeMb: number;
  readonly nodeCpuCores: number;
  readonly storageAvailGb: number | null;
  readonly bridgeFound: boolean;
  readonly templatePresent: boolean;
  readonly templateStorage?: string;
  readonly templateToDownload?: string;
  readonly availableOfficialTemplates: readonly string[];
  readonly warnings: readonly string[];
}

export interface PbsBackupCoverageReport {
  readonly covered: boolean;
  readonly matching_jobs: readonly string[];
  readonly warning?: string;
}

export interface ProvisionExecutionOutcome {
  readonly applied: true | 'unknown';
  readonly vmid: number;
  readonly node: string;
  readonly kind: 'lxc' | 'qemu';
  readonly upids: readonly string[];
  readonly timeout_upid?: string;
  readonly rolled_back: false;
  readonly guest_status?: Record<string, unknown>;
  readonly guest_config?: Record<string, unknown>;
  readonly pbs_backup_coverage?: PbsBackupCoverageReport;
  readonly manual_next_step?: ManualNextStep;
  readonly warnings: readonly string[];
}

interface UpidTracker {
  readonly upids: string[];
  lastUpid: string;
}

interface ProvisionExecCtx {
  readonly client: ProxmoxRestClient;
  readonly spec: GuestProvisionSpec;
  readonly preflight: ProvisionPreflightResult;
  readonly tracker: UpidTracker;
  readonly pollOptions?: UpidPollOptions;
}

const BYTES_PER_MB = 1024 * 1024;
const BYTES_PER_GB = 1024 * 1024 * 1024;
const DISK_SIZE_GB_RE = /size=(\d+)([GMKT])/;

function asArray(payload: unknown): readonly Record<string, unknown>[] {
  const data = asRecord(payload).data;
  return Array.isArray(data) ? data.map((item) => asRecord(item)) : [];
}

function asNumber(value: unknown, fallback = 0): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback;
}

function extractUpid(payload: unknown): string {
  const data = asRecord(payload).data;
  return typeof data === 'string' ? data : '';
}

function assertNodeCapacity(
  node: string,
  ramFreeMb: number,
  cpuCores: number,
  spec: GuestProvisionSpec
): void {
  if (ramFreeMb >= 0 && ramFreeMb < spec.memoryMb) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `Node '${node}' lacks RAM headroom: ${ramFreeMb} MB free < ${spec.memoryMb} MB requested.`,
      EXIT_CONFIG
    );
  }
  if (cpuCores > 0 && spec.cores > cpuCores) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `Node '${node}' has ${cpuCores} CPU core(s) < ${spec.cores} requested.`,
      EXIT_CONFIG
    );
  }
}

async function checkNodeHeadroom(
  client: ProxmoxRestClient,
  spec: GuestProvisionSpec
): Promise<{ readonly ramFreeMb: number; readonly cpuCores: number }> {
  const payload = await client.getJson(`/api2/json/nodes/${encodeURIComponent(spec.node)}/status`);
  const data = asRecord(asRecord(payload).data);
  const mem = asRecord(data.memory);
  const totalBytes = asNumber(mem.total);
  const usedBytes = asNumber(mem.used);
  const freeBytes = asNumber(mem.free, Math.max(0, totalBytes - usedBytes));
  const ramFreeMb = totalBytes > 0 ? Math.floor(freeBytes / BYTES_PER_MB) : -1;
  const cpuCores = asNumber(asRecord(data.cpuinfo).cpus);
  assertNodeCapacity(spec.node, ramFreeMb, cpuCores, spec);
  return { ramFreeMb: Math.max(0, ramFreeMb), cpuCores };
}

function assertStorageEntryActive(
  entry: Record<string, unknown> | undefined,
  storage: string,
  node: string
): Record<string, unknown> {
  if (entry === undefined || entry.active === 0 || entry.enabled === 0) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `Storage '${storage}' is missing or inactive on node '${node}'.`,
      EXIT_CONFIG
    );
  }
  return entry;
}

async function checkStorageAvailability(
  client: ProxmoxRestClient,
  spec: GuestProvisionSpec
): Promise<number | null> {
  const items = asArray(
    await client.getJson(`/api2/json/nodes/${encodeURIComponent(spec.node)}/storage`)
  );
  const entry = assertStorageEntryActive(
    items.find((item) => item.storage === spec.storage),
    spec.storage,
    spec.node
  );
  if (typeof entry.avail !== 'number') {
    return null;
  }
  const availGb = Math.floor(entry.avail / BYTES_PER_GB);
  if (availGb < spec.diskGb) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `Storage '${spec.storage}' has ${availGb} GB available < ${spec.diskGb} GB requested.`,
      EXIT_CONFIG
    );
  }
  return availGb;
}

async function checkNetworkBridge(
  client: ProxmoxRestClient,
  spec: GuestProvisionSpec,
  warnings: string[]
): Promise<boolean> {
  const items = asArray(
    await client.getJson(`/api2/json/nodes/${encodeURIComponent(spec.node)}/network`)
  );
  const iface = items.find((item) => item.iface === spec.network.bridge);
  if (iface === undefined) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `Network bridge '${spec.network.bridge}' was not found on node '${spec.node}'.`,
      EXIT_CONFIG
    );
  }
  if (spec.network.vlanTag !== undefined && iface.bridge_vlan_aware === 0) {
    warnings.push(
      `Bridge '${spec.network.bridge}' has bridge_vlan_aware=0; verify VLAN ${spec.network.vlanTag} tagging on node '${spec.node}'.`
    );
  }
  return true;
}

async function fetchNextClusterVmid(client: ProxmoxRestClient): Promise<number> {
  const raw = asRecord(await client.getJson('/api2/json/cluster/nextid')).data;
  const nextId = Number(raw);
  const valid = Number.isInteger(nextId) && nextId >= 100 && nextId <= 999_999_999;
  if (!valid) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `Proxmox /cluster/nextid returned invalid VMID '${String(raw)}'.`,
      EXIT_CONFIG
    );
  }
  return nextId;
}

function assertVmidAvailability(vmid: number, exists: boolean, configureExistingVm: boolean): void {
  if (configureExistingVm && !exists) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `VM ${vmid} does not exist for configure_existing_vm=true.`,
      EXIT_CONFIG
    );
  }
  if (!configureExistingVm && exists) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `VMID ${vmid} already exists in cluster resources.`,
      EXIT_CONFIG
    );
  }
}

async function resolveProvisionVmid(
  client: ProxmoxRestClient,
  spec: GuestProvisionSpec
): Promise<number> {
  if (spec.vmid === undefined) {
    return fetchNextClusterVmid(client);
  }
  const resources = asArray(await client.getJson('/api2/json/cluster/resources?type=vm'));
  const exists = resources.some((item) => Number(item.vmid) === spec.vmid);
  assertVmidAvailability(spec.vmid, exists, spec.configureExistingVm);
  return spec.vmid;
}

function selectOfficialUbuntuAppliances(
  appliances: readonly Record<string, unknown>[],
  requestedFilename: string
): { readonly exact?: string; readonly candidates: readonly string[] } {
  const templates = appliances
    .map((item) => (typeof item.template === 'string' ? item.template : ''))
    .filter((name) => name !== '');
  const exact = templates.find((name) => name === requestedFilename);
  const ubuntu = templates.filter((name) => /ubuntu-(?:26\.04|24\.04)/i.test(name));
  const candidates = (ubuntu.length > 0 ? ubuntu : templates).slice(0, 8);
  return { ...(exact ? { exact } : {}), candidates };
}

function resolveMissingLxcTemplate(
  spec: GuestProvisionSpec,
  storage: string,
  filename: string,
  aplinfo: readonly Record<string, unknown>[]
) {
  const { exact, candidates } = selectOfficialUbuntuAppliances(aplinfo, filename);
  const chosen = exact ?? candidates[0];
  if (spec.downloadTemplateIfMissing && chosen !== undefined) {
    return {
      templatePresent: false,
      templateStorage: storage,
      templateToDownload: chosen,
      availableOfficialTemplates: candidates,
    };
  }
  const note =
    candidates.length > 0 ? ` Available official templates: ${candidates.join(', ')}.` : '';
  throw new ProxmoxSecurityError(
    'INVALID_CONFIG',
    `LXC ostemplate '${spec.ostemplate}' not found on storage '${storage}'.${note}`,
    EXIT_CONFIG
  );
}

async function checkLxcTemplateAvailability(client: ProxmoxRestClient, spec: GuestProvisionSpec) {
  const { storage, filename } = parseOstemplateVolid(spec.ostemplate!);
  const content = asArray(
    await client.getJson(
      `/api2/json/nodes/${encodeURIComponent(spec.node)}/storage/${encodeURIComponent(storage)}/content?content=vztmpl`
    )
  );
  if (content.some((item) => item.volid === spec.ostemplate)) {
    return { templatePresent: true, templateStorage: storage, availableOfficialTemplates: [] };
  }
  const aplinfo = asArray(
    await client.getJson(`/api2/json/nodes/${encodeURIComponent(spec.node)}/aplinfo`)
  );
  return resolveMissingLxcTemplate(spec, storage, filename, aplinfo);
}

async function checkQemuTemplateAvailability(
  client: ProxmoxRestClient,
  spec: GuestProvisionSpec
): Promise<boolean> {
  if (spec.configureExistingVm || spec.templateVmid === undefined) {
    return true;
  }
  const cfgPath = `/api2/json/nodes/${encodeURIComponent(spec.node)}/qemu/${spec.templateVmid}/config`;
  const data = asRecord(asRecord(await client.getJson(cfgPath)).data);
  if (Object.keys(data).length === 0) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `QEMU Cloud-Init template VMID ${spec.templateVmid} not found on node '${spec.node}'.`,
      EXIT_CONFIG
    );
  }
  return true;
}

export async function runProvisionPreflight(
  client: ProxmoxRestClient,
  spec: GuestProvisionSpec
): Promise<ProvisionPreflightResult> {
  const warnings: string[] = [];
  const { ramFreeMb, cpuCores } = await checkNodeHeadroom(client, spec);
  const storageAvailGb = await checkStorageAvailability(client, spec);
  const bridgeFound = await checkNetworkBridge(client, spec, warnings);
  const vmid = await resolveProvisionVmid(client, spec);
  const base = {
    vmid,
    node: spec.node,
    kind: spec.kind,
    nodeRamFreeMb: ramFreeMb,
    nodeCpuCores: cpuCores,
    storageAvailGb,
    bridgeFound,
    warnings,
  };
  if (spec.kind === 'lxc') {
    return { ...base, ...(await checkLxcTemplateAvailability(client, spec)) };
  }
  const templatePresent = await checkQemuTemplateAvailability(client, spec);
  return { ...base, templatePresent, availableOfficialTemplates: [] };
}

function parseCsvVmidSet(raw: unknown): ReadonlySet<number> {
  if (typeof raw !== 'string' || raw.trim() === '') {
    return new Set();
  }
  const ids = raw
    .split(/[,\s;]+/)
    .map((part) => Number(part.trim()))
    .filter((num) => Number.isInteger(num) && num >= 100);
  return new Set(ids);
}

function isJobEnabledForNode(job: Record<string, unknown>, node: string): boolean {
  if (job.enabled === 0 || job.enabled === false) {
    return false;
  }
  const jobNode = typeof job.node === 'string' ? job.node.trim() : '';
  return jobNode === '' || jobNode === node;
}

function jobCoversGuest(job: Record<string, unknown>, node: string, vmid: number): boolean {
  if (!isJobEnabledForNode(job, node)) {
    return false;
  }
  if (job.all === 1 || job.all === true) {
    return !parseCsvVmidSet(job.exclude).has(vmid);
  }
  return parseCsvVmidSet(job.vmid).has(vmid);
}

function formatBackupJobLabel(job: Record<string, unknown>): string {
  if (typeof job.id === 'string' && job.id !== '') {
    return job.id;
  }
  return typeof job.storage === 'string' && job.storage !== '' ? job.storage : 'backup-job';
}

export async function checkPbsBackupCoverage(
  client: ProxmoxRestClient,
  node: string,
  vmid: number
): Promise<PbsBackupCoverageReport> {
  const jobs = asArray(
    await client.getJson('/api2/json/cluster/backup').catch(() => ({ data: [] }))
  );
  const matching = jobs.filter((job) => jobCoversGuest(job, node, vmid)).map(formatBackupJobLabel);
  if (matching.length > 0) {
    return { covered: true, matching_jobs: matching };
  }
  return {
    covered: false,
    matching_jobs: [],
    warning: `Guest ${vmid} on node '${node}' is not covered by any enabled cluster/PBS backup job.`,
  };
}

async function pollTrackedUpid(ctx: ProvisionExecCtx, payload: unknown): Promise<void> {
  const upid = extractUpid(payload);
  if (upid === '') {
    return;
  }
  ctx.tracker.upids.push(upid);
  ctx.tracker.lastUpid = upid;
  const effectiveNode = extractNodeFromUpid(upid) ?? ctx.spec.node;
  await pollUpidTask(ctx.client, effectiveNode, upid, ctx.pollOptions);
}

const SIZE_UNIT_TO_GB: Readonly<Record<string, (val: number) => number>> = Object.freeze({
  G: (val) => val,
  T: (val) => val * 1024,
  M: (val) => Math.ceil(val / 1024),
});

function parseCurrentDiskGb(diskConfig: unknown): number | null {
  if (typeof diskConfig !== 'string') {
    return null;
  }
  const match = DISK_SIZE_GB_RE.exec(diskConfig);
  const converter = match ? SIZE_UNIT_TO_GB[match[2]!] : undefined;
  return match && converter ? converter(Number(match[1])) : null;
}

async function applyQemuGrowOnlyResize(ctx: ProvisionExecCtx): Promise<void> {
  const encodedNode = encodeURIComponent(ctx.spec.node);
  const vmid = ctx.preflight.vmid;
  const cfg = asRecord(
    asRecord(await ctx.client.getJson(`/api2/json/nodes/${encodedNode}/qemu/${vmid}/config`)).data
  );
  const currentGb = parseCurrentDiskGb(cfg[ctx.spec.resizeDisk]);
  if (currentGb === null) {
    return;
  }
  if (ctx.spec.diskGb < currentGb) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `QEMU disk resize is strictly grow-only: requested ${ctx.spec.diskGb}G < current ${currentGb}G on ${ctx.spec.resizeDisk}.`,
      EXIT_CONFIG
    );
  }
  if (ctx.spec.diskGb > currentGb) {
    const res = await ctx.client.putJson(`/api2/json/nodes/${encodedNode}/qemu/${vmid}/resize`, {
      disk: ctx.spec.resizeDisk,
      size: `${ctx.spec.diskGb}G`,
    });
    await pollTrackedUpid(ctx, res);
  }
}

async function ensureLxcStartedIfRequested(
  ctx: ProvisionExecCtx,
  encodedNode: string
): Promise<void> {
  if (ctx.spec.requireDockerFeatures || !ctx.spec.start) {
    return;
  }
  const vmid = ctx.preflight.vmid;
  const status = asRecord(
    asRecord(await ctx.client.getJson(`/api2/json/nodes/${encodedNode}/lxc/${vmid}/status/current`))
      .data
  );
  if (status.status !== 'running') {
    const started = await ctx.client.postJson(
      `/api2/json/nodes/${encodedNode}/lxc/${vmid}/status/start`
    );
    await pollTrackedUpid(ctx, started);
  }
}

async function runLxcProvisionSteps(ctx: ProvisionExecCtx): Promise<void> {
  const encodedNode = encodeURIComponent(ctx.spec.node);
  if (ctx.preflight.templateToDownload && ctx.preflight.templateStorage) {
    const dl = await ctx.client.postJson(`/api2/json/nodes/${encodedNode}/aplinfo`, {
      storage: ctx.preflight.templateStorage,
      template: ctx.preflight.templateToDownload,
    });
    await pollTrackedUpid(ctx, dl);
  }
  const created = await ctx.client.postJson(
    `/api2/json/nodes/${encodedNode}/lxc`,
    buildLxcCreatePayload(ctx.spec, ctx.preflight.vmid)
  );
  await pollTrackedUpid(ctx, created);
  await ensureLxcStartedIfRequested(ctx, encodedNode);
}

async function runQemuProvisionSteps(ctx: ProvisionExecCtx): Promise<void> {
  const encodedNode = encodeURIComponent(ctx.spec.node);
  const vmid = ctx.preflight.vmid;
  if (!ctx.spec.configureExistingVm && ctx.spec.templateVmid !== undefined) {
    const cloned = await ctx.client.postJson(
      `/api2/json/nodes/${encodedNode}/qemu/${ctx.spec.templateVmid}/clone`,
      { newid: vmid, name: ctx.spec.hostname, full: 1, storage: ctx.spec.storage }
    );
    await pollTrackedUpid(ctx, cloned);
  }
  const configured = await ctx.client.putJson(
    `/api2/json/nodes/${encodedNode}/qemu/${vmid}/config`,
    buildQemuCloudInitConfigPayload(ctx.spec)
  );
  await pollTrackedUpid(ctx, configured);
  await applyQemuGrowOnlyResize(ctx);
  if (ctx.spec.start) {
    const started = await ctx.client.postJson(
      `/api2/json/nodes/${encodedNode}/qemu/${vmid}/status/start`
    );
    await pollTrackedUpid(ctx, started);
  }
}

async function verifyPostProvisionState(
  client: ProxmoxRestClient,
  spec: GuestProvisionSpec,
  vmid: number
) {
  const base = `/api2/json/nodes/${encodeURIComponent(spec.node)}/${spec.kind}/${vmid}`;
  const statusRes = await client.getJson(`${base}/status/current`);
  const configRes = await client.getJson(`${base}/config`);
  const pbsBackupCoverage = await checkPbsBackupCoverage(client, spec.node, vmid);
  return {
    guestStatus: asRecord(redactUnknown(asRecord(statusRes).data)),
    guestConfig: asRecord(redactUnknown(asRecord(configRes).data)),
    pbsBackupCoverage,
  };
}

function buildTimeoutOutcome(
  ctx: ProvisionExecCtx,
  err: ProxmoxSecurityError
): ProvisionExecutionOutcome {
  return {
    applied: 'unknown',
    vmid: ctx.preflight.vmid,
    node: ctx.spec.node,
    kind: ctx.spec.kind,
    upids: ctx.tracker.upids,
    timeout_upid: ctx.tracker.lastUpid,
    rolled_back: false,
    warnings: [
      `${err.message} Guest provisioning status is UNKNOWN; automatic deletion/rollback is forbidden (inspect manually).`,
    ],
  };
}

async function runKindProvisionWorkflow(ctx: ProvisionExecCtx): Promise<void> {
  if (ctx.spec.kind === 'lxc') {
    await runLxcProvisionSteps(ctx);
    return;
  }
  await runQemuProvisionSteps(ctx);
}

function buildSuccessOutcome(
  ctx: ProvisionExecCtx,
  verified: Awaited<ReturnType<typeof verifyPostProvisionState>>
): ProvisionExecutionOutcome {
  const warnings = [...ctx.preflight.warnings];
  if (verified.pbsBackupCoverage.warning) {
    warnings.push(verified.pbsBackupCoverage.warning);
  }
  const manualNextStep =
    ctx.spec.kind === 'lxc' && ctx.spec.requireDockerFeatures
      ? buildManualDockerNextStep(ctx.spec.node, ctx.preflight.vmid)
      : undefined;
  return {
    applied: true,
    vmid: ctx.preflight.vmid,
    node: ctx.spec.node,
    kind: ctx.spec.kind,
    upids: ctx.tracker.upids,
    rolled_back: false,
    guest_status: verified.guestStatus,
    guest_config: verified.guestConfig,
    pbs_backup_coverage: verified.pbsBackupCoverage,
    ...(manualNextStep ? { manual_next_step: manualNextStep } : {}),
    warnings,
  };
}

export async function executeGuestProvision(
  client: ProxmoxRestClient,
  spec: GuestProvisionSpec,
  preflight: ProvisionPreflightResult,
  pollOptions?: UpidPollOptions
): Promise<ProvisionExecutionOutcome> {
  const ctx: ProvisionExecCtx = {
    client,
    spec,
    preflight,
    tracker: { upids: [], lastUpid: '' },
    ...(pollOptions ? { pollOptions } : {}),
  };
  try {
    await runKindProvisionWorkflow(ctx);
  } catch (err) {
    if (err instanceof ProxmoxSecurityError && err.code === 'UPID_TIMEOUT') {
      return buildTimeoutOutcome(ctx, err);
    }
    throw err;
  }
  const verified = await verifyPostProvisionState(client, spec, preflight.vmid);
  return buildSuccessOutcome(ctx, verified);
}
