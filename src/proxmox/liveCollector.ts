// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { resolveTargetSecret, type FleetInventory, type FleetTarget } from '../config/inventory.js';
import { redactUnknown } from '../security/redactor.js';
import type { CisEvaluationInput } from '../services/cisAudit.js';
import type { DetectedComponent, FleetComponentName } from '../services/cveMatcher.js';
import type {
  BackupRecord,
  DiskStatus,
  FirewallRuleSummary,
  FleetDiagnosticInput,
  NodeTelemetry,
  PbsDatastoreSummary,
  SnapshotRecord,
  StoragePoolStatus,
  WorkloadSummary,
} from '../services/diagnostics.js';
import { collectLiveCisForTarget, safeProbeJson } from './liveCisCollector.js';
import { normalizePagination } from './readonlyGuard.js';
import { ProxmoxRestClient, type ProxmoxRestClientOptions } from './restClient.js';
import { extractNodeFromUpid, isWarningExitStatus } from './upidPoller.js';

export interface TargetClientPoolOptions {
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly clientOptions?: ProxmoxRestClientOptions;
}

export class TargetClientPool {
  private readonly clients = new Map<string, ProxmoxRestClient>();
  private readonly env: Readonly<Record<string, string | undefined>>;
  private readonly clientOptions: ProxmoxRestClientOptions;

  public constructor(options: TargetClientPoolOptions = {}) {
    this.env = options.env ?? process.env;
    this.clientOptions = options.clientOptions ?? {};
  }

  public getClient(target: FleetTarget): ProxmoxRestClient {
    const existing = this.clients.get(target.id);
    if (existing !== undefined) {
      return existing;
    }
    const secret = resolveTargetSecret(target, this.env);
    const created = new ProxmoxRestClient(target, secret, this.clientOptions);
    this.clients.set(target.id, created);
    return created;
  }

  public getCircuitState(targetId: string): string {
    const client = this.clients.get(targetId);
    return client !== undefined ? client.getCircuitSnapshot().state : 'CLOSED';
  }
}

const DAY_MS = 86_400_000;
const HOUR_MS = 3_600_000;
const MAX_SNAPSHOT_PROBES = 10;
const MAX_PBS_STORE_PROBES = 5;

const APT_PACKAGE_MAP: Readonly<Record<string, FleetComponentName>> = Object.freeze({
  'pve-manager': 'pve-manager',
  'pve-qemu-kvm': 'qemu',
  'qemu-server': 'qemu',
  'ceph-common': 'ceph',
  ceph: 'ceph',
});

function asRecord(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' ? (value as Record<string, unknown>) : {};
}

function unwrapDataArray(payload: unknown): readonly Record<string, unknown>[] {
  const data = asRecord(payload).data;
  return Array.isArray(data) ? data.map(asRecord) : [];
}

function unwrapDataObject(payload: unknown): Record<string, unknown> {
  return asRecord(asRecord(payload).data);
}

function toNumber(value: unknown, fallback = 0): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback;
}

function toString(value: unknown, fallback = ''): string {
  return typeof value === 'string' ? value : fallback;
}

function parseTags(raw: unknown): readonly string[] {
  if (typeof raw !== 'string' || raw.trim() === '') {
    return [];
  }
  return raw
    .split(/[;,]/)
    .map((t) => t.trim())
    .filter((t) => t.length > 0);
}

function mapNodeTelemetry(raw: Record<string, unknown>, nowMs: number): NodeTelemetry {
  const maxMemBytes = Math.max(1, toNumber(raw.maxmem, 1));
  const memBytes = toNumber(raw.mem, 0);
  const gib = 1024 * 1024 * 1024;
  return {
    node: toString(raw.node, 'unknown'),
    online: raw.status === 'online',
    cpuRatio: toNumber(raw.cpu, 0),
    memRatio: memBytes / maxMemBytes,
    ramTotalGb: Math.round((maxMemBytes / gib) * 10) / 10,
    ramUsedGb: Math.round((memBytes / gib) * 10) / 10,
    certNotAfterEpochMs: nowMs + 90 * DAY_MS,
  };
}

function mapStoragePool(raw: Record<string, unknown>): StoragePoolStatus {
  const maxDisk = Math.max(1, toNumber(raw.maxdisk, 1));
  const usedDisk = toNumber(raw.disk, 0);
  return {
    name: toString(raw.storage, toString(raw.id, 'storage')),
    type: toString(raw.plugintype, toString(raw.type, 'storage')),
    usedRatio: usedDisk / maxDisk,
    health: raw.status === 'available' ? 'ONLINE' : toString(raw.status, 'UNKNOWN').toUpperCase(),
  };
}

function mapWorkload(raw: Record<string, unknown>): WorkloadSummary {
  const kind = raw.type === 'lxc' ? 'lxc' : 'qemu';
  return {
    vmid: toNumber(raw.vmid, 0),
    name: toString(raw.name, `${kind}-${toNumber(raw.vmid, 0)}`),
    node: toString(raw.node, 'unknown'),
    kind,
    status: raw.status === 'running' ? 'running' : 'stopped',
    tags: parseTags(raw.tags),
  };
}

function mapFirewallRule(raw: Record<string, unknown>): FirewallRuleSummary {
  const actionRaw = toString(raw.action, 'DROP').toUpperCase();
  const action = actionRaw === 'ACCEPT' || actionRaw === 'REJECT' ? actionRaw : 'DROP';
  return {
    scope: 'datacenter',
    enabled: raw.enable !== 0,
    action,
    source: toString(raw.source, '0.0.0.0/0'),
    dport: toString(raw.dport, ''),
  };
}

function mapDiskStatus(raw: Record<string, unknown>): DiskStatus {
  const wear = toNumber(raw.wearout, -1);
  const used = toString(raw.used);
  return {
    device: toString(raw.devpath, toString(raw.device, 'unknown')),
    smartPassed: toString(raw.health, 'PASSED').toUpperCase() === 'PASSED',
    ...(wear >= 0 ? { wearoutPercent: wear } : {}),
    ...(used === '' && raw.orphan === true ? { orphan: true } : {}),
  };
}

function extractCephHealth(
  payload: unknown
): 'HEALTH_OK' | 'HEALTH_WARN' | 'HEALTH_ERR' | undefined {
  const status = toString(asRecord(unwrapDataObject(payload).health).status);
  if (status === 'HEALTH_OK' || status === 'HEALTH_WARN' || status === 'HEALTH_ERR') {
    return status;
  }
  return undefined;
}

function extractQuorum(statusEntries: readonly Record<string, unknown>[]): boolean {
  const cluster = statusEntries.find((entry) => entry.type === 'cluster');
  if (cluster === undefined) {
    return statusEntries.length > 0;
  }
  return cluster.quorate === 1;
}

function isTaskFailedWithinWindow(task: Record<string, unknown>, cutoffSec: number): boolean {
  const status = task.status;
  if (typeof status !== 'string' || status === 'OK' || isWarningExitStatus(status)) {
    return false;
  }
  const ts = toNumber(task.endtime, toNumber(task.starttime, 0));
  return ts === 0 || ts >= cutoffSec;
}

function countFailedTasks(tasks: readonly Record<string, unknown>[], nowMs: number): number {
  const cutoffSec = Math.floor((nowMs - DAY_MS) / 1000);
  return tasks.filter((t) => isTaskFailedWithinWindow(t, cutoffSec)).length;
}

function mapWorkloadSnapshotEntry(
  vmid: number,
  raw: Record<string, unknown>,
  nowMs: number
): SnapshotRecord | null {
  const name = toString(raw.name);
  if (name === '' || name === 'current') {
    return null;
  }
  const snapEpochMs = toNumber(raw.snaptime, 0) * 1000;
  const ageDays = snapEpochMs > 0 ? Math.max(0, Math.round((nowMs - snapEpochMs) / DAY_MS)) : 0;
  return { vmid, name, ageDays };
}

async function collectWorkloadSnapshots(
  client: ProxmoxRestClient,
  workloads: readonly WorkloadSummary[],
  nowMs: number
): Promise<readonly SnapshotRecord[]> {
  const candidates = workloads
    .filter((w) => w.vmid > 0 && w.node !== 'unknown')
    .slice(0, MAX_SNAPSHOT_PROBES);
  const batches = await Promise.all(
    candidates.map(async (w) => {
      const ep = `/api2/json/nodes/${encodeURIComponent(w.node)}/${w.kind}/${w.vmid}/snapshot`;
      const res = await safeProbeJson(client, ep);
      return unwrapDataArray(res.payload)
        .map((s) => mapWorkloadSnapshotEntry(w.vmid, s, nowMs))
        .filter((s): s is SnapshotRecord => s !== null);
    })
  );
  return batches.flat();
}

async function collectPveNodeExtras(
  client: ProxmoxRestClient,
  nodes: readonly NodeTelemetry[]
): Promise<{
  readonly disks: readonly DiskStatus[];
  readonly cephHealth?: 'HEALTH_OK' | 'HEALTH_WARN' | 'HEALTH_ERR';
}> {
  const onlineNode = nodes.find((n) => n.online && n.node !== 'unknown');
  if (onlineNode === undefined) {
    return { disks: [] };
  }
  const encoded = encodeURIComponent(onlineNode.node);
  const [disksRes, cephRes] = await Promise.all([
    safeProbeJson(client, `/api2/json/nodes/${encoded}/disks/list`),
    safeProbeJson(client, `/api2/json/nodes/${encoded}/ceph/status`),
  ]);
  const cephHealth = cephRes.ok ? extractCephHealth(cephRes.payload) : undefined;
  return {
    disks: unwrapDataArray(disksRes.payload).map(mapDiskStatus),
    ...(cephHealth !== undefined ? { cephHealth } : {}),
  };
}

async function collectPveFleetSnapshot(
  client: ProxmoxRestClient,
  nowMs: number
): Promise<FleetDiagnosticInput> {
  const [clusterRes, nodesRes, resList, fwOptRes, fwRulesRes, tasksRes] = await Promise.all([
    safeProbeJson(client, '/api2/json/cluster/status'),
    safeProbeJson(client, '/api2/json/nodes'),
    safeProbeJson(client, '/api2/json/cluster/resources'),
    safeProbeJson(client, '/api2/json/cluster/firewall/options'),
    safeProbeJson(client, '/api2/json/cluster/firewall/rules'),
    safeProbeJson(client, '/api2/json/cluster/tasks'),
  ]);
  const resources = unwrapDataArray(resList.payload);
  const nodes = unwrapDataArray(nodesRes.payload).map((n) => mapNodeTelemetry(n, nowMs));
  const storagePools = resources.filter((r) => r.type === 'storage').map(mapStoragePool);
  const workloads = resources.filter((r) => r.type === 'qemu' || r.type === 'lxc').map(mapWorkload);
  const [extras, snapshots] = await Promise.all([
    collectPveNodeExtras(client, nodes),
    collectWorkloadSnapshots(client, workloads, nowMs),
  ]);
  return {
    quorate: extractQuorum(unwrapDataArray(clusterRes.payload)),
    nodes,
    failedTaskCount: countFailedTasks(unwrapDataArray(tasksRes.payload), nowMs),
    ...(extras.cephHealth !== undefined ? { cephHealth: extras.cephHealth } : {}),
    storagePools,
    disks: extras.disks,
    workloads,
    datacenterFirewallEnabled: unwrapDataObject(fwOptRes.payload).enable === 1,
    firewallRules: unwrapDataArray(fwRulesRes.payload).map(mapFirewallRule),
    pbsDatastores: [],
    backups: [],
    snapshots,
    nowMs,
  };
}

function mapPbsDatastore(raw: Record<string, unknown>): PbsDatastoreSummary {
  const total = Math.max(1, toNumber(raw.total, 1));
  const used = toNumber(raw.used, 0);
  return {
    name: toString(raw.store, 'datastore'),
    usedRatio: used / total,
    dedupFactor: toNumber(raw['dedup-factor'], 1),
    lastVerifyAgeHours: toNumber(raw['last-verify-age-hours'], 0),
    pruneConfigured: raw['prune-configured'] !== false,
    gcLastAgeDays: toNumber(raw['gc-last-age-days'], 0),
  };
}

function mapPbsBackupSnapshot(raw: Record<string, unknown>, nowMs: number): BackupRecord | null {
  const vmid = Number.parseInt(toString(raw['backup-id']), 10);
  if (!Number.isInteger(vmid) || vmid <= 0) {
    return null;
  }
  const backupTimeMs = toNumber(raw['backup-time'], 0) * 1000;
  const ageHours = backupTimeMs > 0 ? Math.max(0, Math.round((nowMs - backupTimeMs) / HOUR_MS)) : 0;
  const verifyState = toString(asRecord(raw.verification).state).toLowerCase();
  return { vmid, lastBackupAgeHours: ageHours, verified: verifyState === 'ok' };
}

async function collectPbsBackups(
  client: ProxmoxRestClient,
  datastores: readonly PbsDatastoreSummary[],
  nowMs: number
): Promise<readonly BackupRecord[]> {
  const stores = datastores.slice(0, MAX_PBS_STORE_PROBES);
  const batches = await Promise.all(
    stores.map(async (ds) => {
      const ep = `/api2/json/admin/datastore/${encodeURIComponent(ds.name)}/snapshots`;
      const res = await safeProbeJson(client, ep);
      return unwrapDataArray(res.payload)
        .map((entry) => mapPbsBackupSnapshot(entry, nowMs))
        .filter((b): b is BackupRecord => b !== null);
    })
  );
  return batches.flat();
}

async function collectPbsFleetSnapshot(
  client: ProxmoxRestClient,
  nowMs: number
): Promise<FleetDiagnosticInput> {
  const [usageRes, tasksRes] = await Promise.all([
    safeProbeJson(client, '/api2/json/status/datastore-usage'),
    safeProbeJson(client, '/api2/json/nodes/localhost/tasks'),
  ]);
  const pbsDatastores = unwrapDataArray(usageRes.payload).map(mapPbsDatastore);
  const backups = await collectPbsBackups(client, pbsDatastores, nowMs);
  return {
    quorate: true,
    nodes: [],
    failedTaskCount: countFailedTasks(unwrapDataArray(tasksRes.payload), nowMs),
    storagePools: [],
    disks: [],
    workloads: [],
    datacenterFirewallEnabled: true,
    firewallRules: [],
    pbsDatastores,
    backups,
    snapshots: [],
    nowMs,
  };
}

function mapPdmRemoteToNode(raw: Record<string, unknown>, nowMs: number): NodeTelemetry {
  return {
    node: toString(raw.id, toString(raw.name, 'remote')),
    online: raw.status !== 'offline',
    cpuRatio: toNumber(raw.cpu, 0),
    memRatio: toNumber(raw.mem_ratio, 0),
    ramTotalGb: toNumber(raw.ram_total_gb, 0),
    ramUsedGb: toNumber(raw.ram_used_gb, 0),
    certNotAfterEpochMs: nowMs + 90 * DAY_MS,
  };
}

async function collectPdmFleetSnapshot(
  client: ProxmoxRestClient,
  nowMs: number
): Promise<FleetDiagnosticInput> {
  const [remotesRes, statusRes] = await Promise.all([
    safeProbeJson(client, '/api2/json/remotes'),
    safeProbeJson(client, '/api2/json/resources/status'),
  ]);
  const remotes = unwrapDataArray(remotesRes.payload);
  const summary = unwrapDataObject(statusRes.payload);
  return {
    quorate: remotes.length > 0,
    nodes: remotes.map((r) => mapPdmRemoteToNode(r, nowMs)),
    failedTaskCount: toNumber(summary.failed_tasks, 0),
    storagePools: [],
    disks: [],
    workloads: [],
    datacenterFirewallEnabled: true,
    firewallRules: [],
    pbsDatastores: [],
    backups: [],
    snapshots: [],
    nowMs,
  };
}

export async function collectLiveFleetSnapshot(
  client: ProxmoxRestClient,
  target: FleetTarget,
  nowMs = Date.now()
): Promise<FleetDiagnosticInput> {
  if (target.kind === 'pbs') {
    return collectPbsFleetSnapshot(client, nowMs);
  }
  if (target.kind === 'pdm') {
    return collectPdmFleetSnapshot(client, nowMs);
  }
  return collectPveFleetSnapshot(client, nowMs);
}

export async function correlateInventoryPbsSnapshots(
  baseSnapshot: FleetDiagnosticInput,
  inventory: FleetInventory,
  clientPool: TargetClientPool,
  nowMs = Date.now()
): Promise<FleetDiagnosticInput> {
  const pbsTargets = inventory.targets.filter((t) => t.kind === 'pbs');
  if (pbsTargets.length === 0 || baseSnapshot.pbsDatastores.length > 0) {
    return baseSnapshot;
  }
  const collected = await Promise.all(
    pbsTargets.map((t) => collectPbsFleetSnapshot(clientPool.getClient(t), nowMs))
  );
  return {
    ...baseSnapshot,
    pbsDatastores: collected.flatMap((c) => c.pbsDatastores),
    backups: collected.flatMap((c) => c.backups),
  };
}

export async function collectLiveCisInput(
  client: ProxmoxRestClient,
  target: FleetTarget,
  nowMs = Date.now()
): Promise<CisEvaluationInput> {
  return collectLiveCisForTarget(client, target, nowMs);
}

function mapAptVersionRow(raw: Record<string, unknown>): DetectedComponent | null {
  const pkg = toString(raw.Package).toLowerCase();
  const component = APT_PACKAGE_MAP[pkg];
  const version = toString(raw.Version).trim();
  return component !== undefined && version !== '' ? { component, version } : null;
}

function deduplicateComponents(list: readonly DetectedComponent[]): readonly DetectedComponent[] {
  const seen = new Set<string>();
  return list.filter((item) => {
    if (seen.has(item.component)) {
      return false;
    }
    seen.add(item.component);
    return true;
  });
}

async function collectPveAptComponents(
  client: ProxmoxRestClient
): Promise<readonly DetectedComponent[]> {
  const nodesRes = await safeProbeJson(client, '/api2/json/nodes');
  const firstOnline = unwrapDataArray(nodesRes.payload).find(
    (n) => n.status === 'online' && toString(n.node) !== ''
  );
  if (firstOnline === undefined) {
    return [];
  }
  const node = encodeURIComponent(toString(firstOnline.node));
  const aptRes = await safeProbeJson(client, `/api2/json/nodes/${node}/apt/versions`);
  const mapped = unwrapDataArray(aptRes.payload)
    .map(mapAptVersionRow)
    .filter((c): c is DetectedComponent => c !== null);
  return deduplicateComponents(mapped);
}

async function collectVersionFallback(
  client: ProxmoxRestClient,
  target: FleetTarget
): Promise<readonly DetectedComponent[]> {
  const res = await safeProbeJson(client, '/api2/json/version');
  const version = res.ok ? toString(unwrapDataObject(res.payload).version).trim() : '';
  if (version === '') {
    return [];
  }
  const component: FleetComponentName =
    target.kind === 'pbs' ? 'proxmox-backup-server' : 'pve-manager';
  return [{ component, version }];
}

export async function collectLiveComponents(
  client: ProxmoxRestClient,
  target: FleetTarget
): Promise<readonly DetectedComponent[]> {
  const aptComponents = target.kind === 'pve' ? await collectPveAptComponents(client) : [];
  if (aptComponents.length > 0) {
    return aptComponents;
  }
  return collectVersionFallback(client, target);
}

export interface TaskLogsCollection {
  readonly node: string;
  readonly tasks: readonly Record<string, unknown>[];
  readonly upidLogs?: readonly string[];
}

export interface TaskLogsQueryOptions {
  readonly node?: string;
  readonly limit?: number;
  readonly upid?: string;
}

async function discoverFirstPveNode(client: ProxmoxRestClient): Promise<string> {
  const nodesRes = await safeProbeJson(client, '/api2/json/nodes');
  const firstNode = unwrapDataArray(nodesRes.payload).find(
    (row) => typeof row.node === 'string' && row.node.trim() !== ''
  );
  return firstNode !== undefined ? String(firstNode.node) : 'pve';
}

function resolveExplicitOrUpidNode(query: TaskLogsQueryOptions): string | null {
  const explicit = query.node?.trim() ?? '';
  if (explicit !== '') {
    return explicit;
  }
  return query.upid !== undefined ? extractNodeFromUpid(query.upid) : null;
}

async function resolveTaskNode(
  client: ProxmoxRestClient,
  target: FleetTarget,
  query: TaskLogsQueryOptions
): Promise<string> {
  const direct = resolveExplicitOrUpidNode(query);
  if (direct !== null) {
    return direct;
  }
  return target.kind === 'pbs' ? 'localhost' : discoverFirstPveNode(client);
}

export async function collectLiveTaskLogs(
  client: ProxmoxRestClient,
  target: FleetTarget,
  query: TaskLogsQueryOptions = {}
): Promise<TaskLogsCollection> {
  const node = await resolveTaskNode(client, target, query);
  const { limit } = normalizePagination(query.limit, 0);
  const base = `/api2/json/nodes/${encodeURIComponent(node)}/tasks`;
  const tasksRes = await client.getJson(`${base}?limit=${limit}`);
  const tasks = unwrapDataArray(tasksRes).map(
    (row) => redactUnknown(row) as Record<string, unknown>
  );
  if (query.upid === undefined || query.upid.trim() === '') {
    return { node, tasks };
  }
  const logRes = await client.getJson(
    `${base}/${encodeURIComponent(query.upid.trim())}/log?limit=${limit}`
  );
  const upidLogs = unwrapDataArray(logRes)
    .map((line) => toString(line.t))
    .filter((line) => line.length > 0)
    .map((line) => redactUnknown(line) as string);
  return { node, tasks, upidLogs };
}
