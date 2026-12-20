// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { resolveTargetSecret, type FleetTarget } from '../config/inventory.js';
import { redactUnknown } from '../security/redactor.js';
import type { CisEvaluationInput } from '../services/cisAudit.js';
import type { DetectedComponent } from '../services/cveMatcher.js';
import type {
  FirewallRuleSummary,
  FleetDiagnosticInput,
  NodeTelemetry,
  PbsDatastoreSummary,
  StoragePoolStatus,
  WorkloadSummary,
} from '../services/diagnostics.js';
import { normalizePagination } from './readonlyGuard.js';
import { ProxmoxRestClient, type ProxmoxRestClientOptions } from './restClient.js';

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

interface SafeEndpointResult {
  readonly ok: boolean;
  readonly forbidden: boolean;
  readonly payload: unknown;
}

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

async function safeGetJson(
  client: ProxmoxRestClient,
  apiPath: string
): Promise<SafeEndpointResult> {
  try {
    const payload = await client.getJson(apiPath);
    return { ok: true, forbidden: false, payload };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return { ok: false, forbidden: message.includes('HTTP 403'), payload: null };
  }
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
    certNotAfterEpochMs: nowMs + 90 * 86_400_000,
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

function extractQuorum(statusEntries: readonly Record<string, unknown>[]): boolean {
  const cluster = statusEntries.find((entry) => entry.type === 'cluster');
  if (cluster === undefined) {
    return statusEntries.length > 0;
  }
  return cluster.quorate === 1;
}

function countFailedTasks(tasks: readonly Record<string, unknown>[]): number {
  return tasks.filter((t) => typeof t.status === 'string' && t.status !== 'OK').length;
}

async function collectPveFleetSnapshot(
  client: ProxmoxRestClient,
  nowMs: number
): Promise<FleetDiagnosticInput> {
  const [clusterRes, nodesRes, resList, fwOptRes, fwRulesRes, tasksRes] = await Promise.all([
    safeGetJson(client, '/api2/json/cluster/status'),
    safeGetJson(client, '/api2/json/nodes'),
    safeGetJson(client, '/api2/json/cluster/resources'),
    safeGetJson(client, '/api2/json/cluster/firewall/options'),
    safeGetJson(client, '/api2/json/cluster/firewall/rules'),
    safeGetJson(client, '/api2/json/cluster/tasks'),
  ]);
  const resources = unwrapDataArray(resList.payload);
  const storagePools = resources.filter((r) => r.type === 'storage').map(mapStoragePool);
  const workloads = resources.filter((r) => r.type === 'qemu' || r.type === 'lxc').map(mapWorkload);
  return {
    quorate: extractQuorum(unwrapDataArray(clusterRes.payload)),
    nodes: unwrapDataArray(nodesRes.payload).map((n) => mapNodeTelemetry(n, nowMs)),
    failedTaskCount: countFailedTasks(unwrapDataArray(tasksRes.payload)),
    storagePools,
    disks: [],
    workloads,
    datacenterFirewallEnabled: unwrapDataObject(fwOptRes.payload).enable === 1,
    firewallRules: unwrapDataArray(fwRulesRes.payload).map(mapFirewallRule),
    pbsDatastores: [],
    backups: [],
    snapshots: [],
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

async function collectPbsFleetSnapshot(
  client: ProxmoxRestClient,
  nowMs: number
): Promise<FleetDiagnosticInput> {
  const [usageRes, tasksRes] = await Promise.all([
    safeGetJson(client, '/api2/json/status/datastore-usage'),
    safeGetJson(client, '/api2/json/nodes/localhost/tasks'),
  ]);
  return {
    quorate: true,
    nodes: [],
    failedTaskCount: countFailedTasks(unwrapDataArray(tasksRes.payload)),
    storagePools: [],
    disks: [],
    workloads: [],
    datacenterFirewallEnabled: true,
    firewallRules: [],
    pbsDatastores: unwrapDataArray(usageRes.payload).map(mapPbsDatastore),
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
  return collectPveFleetSnapshot(client, nowMs);
}

function recordForbiddenIfNeeded(
  result: SafeEndpointResult,
  endpointKey: string,
  forbidden: string[]
): void {
  if (result.forbidden) {
    forbidden.push(endpointKey);
  }
}

async function collectPbsCisInput(client: ProxmoxRestClient): Promise<CisEvaluationInput> {
  const checks: Record<string, boolean> = {};
  const forbiddenEndpoints: string[] = [];
  const dsRes = await safeGetJson(client, '/api2/json/admin/datastore');
  recordForbiddenIfNeeded(dsRes, 'pbs_datastore', forbiddenEndpoints);
  if (dsRes.ok) {
    checks['PBS-BAK-01'] = unwrapDataArray(dsRes.payload).length > 0;
  }
  return { checks, forbiddenEndpoints };
}

function applyPveCisCheck(
  checks: Map<string, boolean>,
  key: string,
  res: SafeEndpointResult,
  predicate: (payload: unknown) => boolean
): void {
  if (res.ok) {
    checks.set(key, predicate(res.payload));
  }
}

async function collectPveCisInput(client: ProxmoxRestClient): Promise<CisEvaluationInput> {
  const checks = new Map<string, boolean>();
  const forbiddenEndpoints: string[] = [];
  const [usersRes, tfaRes, fwOptRes, clusterRes] = await Promise.all([
    safeGetJson(client, '/api2/json/access/users'),
    safeGetJson(client, '/api2/json/access/tfa'),
    safeGetJson(client, '/api2/json/cluster/firewall/options'),
    safeGetJson(client, '/api2/json/cluster/status'),
  ]);
  recordForbiddenIfNeeded(usersRes, 'access_tokens', forbiddenEndpoints);
  recordForbiddenIfNeeded(tfaRes, 'access_tfa', forbiddenEndpoints);
  recordForbiddenIfNeeded(fwOptRes, 'firewall_options', forbiddenEndpoints);
  recordForbiddenIfNeeded(clusterRes, 'cluster_status', forbiddenEndpoints);
  applyPveCisCheck(checks, 'PVE-SEC-04', fwOptRes, (p) => unwrapDataObject(p).enable === 1);
  applyPveCisCheck(checks, 'PVE-SEC-03', tfaRes, (p) => unwrapDataArray(p).length > 0);
  applyPveCisCheck(checks, 'PVE-HA-01', clusterRes, (p) => extractQuorum(unwrapDataArray(p)));
  return { checks: Object.fromEntries(checks), forbiddenEndpoints };
}

export async function collectLiveCisInput(
  client: ProxmoxRestClient,
  target: FleetTarget
): Promise<CisEvaluationInput> {
  return target.kind === 'pbs' ? collectPbsCisInput(client) : collectPveCisInput(client);
}

export async function collectLiveComponents(
  client: ProxmoxRestClient,
  target: FleetTarget
): Promise<readonly DetectedComponent[]> {
  const res = await safeGetJson(client, '/api2/json/version');
  if (!res.ok) {
    return [];
  }
  const data = unwrapDataObject(res.payload);
  const version = toString(data.version, '').trim();
  if (version === '') {
    return [];
  }
  const component = target.kind === 'pbs' ? 'proxmox-backup-server' : 'pve-manager';
  return [{ component, version }];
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

function resolveTaskNode(target: FleetTarget, node?: string): string {
  return node ?? (target.kind === 'pbs' ? 'localhost' : 'pve');
}

export async function collectLiveTaskLogs(
  client: ProxmoxRestClient,
  target: FleetTarget,
  options: TaskLogsQueryOptions = {}
): Promise<TaskLogsCollection> {
  const resolvedNode = resolveTaskNode(target, options.node);
  const clampedLimit = normalizePagination(options.limit, 0).limit;
  const encodedNode = encodeURIComponent(resolvedNode);
  const tasksPayload = await client.getJson(
    `/api2/json/nodes/${encodedNode}/tasks?limit=${clampedLimit}`
  );
  const tasks = unwrapDataArray(redactUnknown(tasksPayload));
  const upid = options.upid?.trim() ?? '';
  if (upid === '') {
    return { node: resolvedNode, tasks };
  }
  const logPayload = await client.getJson(
    `/api2/json/nodes/${encodedNode}/tasks/${encodeURIComponent(upid)}/log?limit=${clampedLimit}`
  );
  const upidLogs = unwrapDataArray(redactUnknown(logPayload))
    .map((entry) => toString(entry.t, ''))
    .filter((line) => line.length > 0);
  return { node: resolvedNode, tasks, upidLogs };
}
