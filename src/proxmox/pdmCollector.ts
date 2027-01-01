// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { EXIT_TRANSPORT, ProxmoxSecurityError } from '../security/errors.js';
import { parseProxmoxTagsString } from '../security/policy.js';
import type {
  FleetDiagnosticInput,
  NodeTelemetry,
  PbsDatastoreSummary,
  StoragePoolStatus,
  WorkloadSummary,
} from '../services/diagnostics.js';
import {
  asRecord,
  toNumber,
  toStringValue as toString,
  unwrapDataArray,
  unwrapDataObject,
} from '../util/coerce.js';
import { PDM_COLLECTOR_ENDPOINTS } from './collectorEndpoints.js';
import { safeProbeJson, type SafeGetResult } from './liveCisCollector.js';
import type { ProxmoxRestClient } from './restClient.js';
import { isWarningExitStatus } from './upidPoller.js';

const DAY_MS = 86_400_000;
const GIB_BYTES = 1024 * 1024 * 1024;
const UNVERIFIED_AGE_HOURS = 99_999;

type CephHealthLevel = 'HEALTH_OK' | 'HEALTH_WARN' | 'HEALTH_ERR';

const CEPH_SEVERITY_RANK: Readonly<Record<CephHealthLevel, number>> = Object.freeze({
  HEALTH_OK: 1,
  HEALTH_WARN: 2,
  HEALTH_ERR: 3,
});

function roundOneDecimal(value: number): number {
  return Math.round(value * 10) / 10;
}

function formatScopedName(remote: string, name: string): string {
  const cleanRemote = remote.trim();
  const cleanName = name.trim();
  if (cleanRemote === '') {
    return cleanName;
  }
  return cleanName === '' ? cleanRemote : `${cleanRemote}/${cleanName}`;
}

function extractPdmResourceList(payload: unknown): readonly Record<string, unknown>[] {
  const direct = unwrapDataArray(payload);
  if (direct.length > 0) {
    return direct;
  }
  const obj = unwrapDataObject(payload);
  const nested = obj.resources;
  if (!Array.isArray(nested)) {
    return [];
  }
  return nested.map(asRecord);
}

function buildRemoteFolderMap(
  remotes: readonly Record<string, unknown>[]
): ReadonlyMap<string, string> {
  const map = new Map<string, string>();
  for (const remote of remotes) {
    const id = toString(remote.id, toString(remote.name)).trim();
    const folder = toString(remote.folder).trim();
    if (id !== '' && folder !== '') {
      map.set(id, folder);
    }
  }
  return map;
}

function isRemoteDisabled(remote: Record<string, unknown>): boolean {
  return remote.disable === true || remote.disable === 1 || remote.disabled === true;
}

function isRemoteOffline(remote: Record<string, unknown>): boolean {
  const status = toString(remote.status).trim().toLowerCase();
  return status === 'offline' || status === 'error' || status === 'unreachable';
}

function collectRemoteWarnings(remotes: readonly Record<string, unknown>[]): string[] {
  const warnings: string[] = [];
  for (const remote of remotes) {
    const id = toString(remote.id, toString(remote.name, 'remote'));
    if (isRemoteDisabled(remote)) {
      warnings.push(`PDM remote '${id}' is disabled; telemetry may be stale.`);
    } else if (isRemoteOffline(remote)) {
      warnings.push(`PDM remote '${id}' is ${toString(remote.status, 'offline')}.`);
    }
  }
  return warnings;
}

function mapPdmNodeResource(raw: Record<string, unknown>): NodeTelemetry {
  const remote = toString(raw.remote);
  const rawNode = toString(raw.node, toString(raw.name, toString(raw.id, 'node')));
  const maxMemBytes = Math.max(1, toNumber(raw.maxmem, 1));
  const memBytes = Math.max(0, toNumber(raw.mem, 0));
  const maxCpu = toNumber(raw.maxcpu, 0);
  const status = toString(raw.status, 'online').trim().toLowerCase();
  return {
    node: formatScopedName(remote, rawNode),
    online: status !== 'offline' && status !== 'unknown',
    cpuRatio: toNumber(raw.cpu, 0),
    ...(maxCpu > 0 ? { cpuCores: maxCpu } : {}),
    memRatio: memBytes / maxMemBytes,
    ramTotalGb: roundOneDecimal(maxMemBytes / GIB_BYTES),
    ramUsedGb: roundOneDecimal(memBytes / GIB_BYTES),
  };
}

function mapPdmRemoteFallbackNode(raw: Record<string, unknown>): NodeTelemetry {
  return {
    node: toString(raw.id, toString(raw.name, 'remote')),
    online: !isRemoteDisabled(raw) && !isRemoteOffline(raw),
    cpuRatio: toNumber(raw.cpu, 0),
    memRatio: toNumber(raw.mem_ratio, 0),
    ramTotalGb: toNumber(raw.ram_total_gb, 0),
    ramUsedGb: toNumber(raw.ram_used_gb, 0),
  };
}

function buildWorkloadCorrelationTags(
  raw: Record<string, unknown>,
  remote: string,
  folderByRemote: ReadonlyMap<string, string>
): readonly string[] {
  const tags = [...parseProxmoxTagsString(raw.tags)];
  if (remote !== '') {
    tags.push(`remote:${remote}`);
    const folder = folderByRemote.get(remote);
    if (folder !== undefined) {
      tags.push(`folder:${folder}`);
    }
  }
  return [...new Set(tags)];
}

function extractNumericVmid(raw: Record<string, unknown>): number {
  const direct = toNumber(raw.vmid, 0);
  if (direct > 0) {
    return direct;
  }
  const tail = toString(raw.id).split('/').at(-1) ?? '';
  return /^\d+$/.test(tail) ? Number(tail) : 0;
}

function mapPdmWorkloadResource(
  raw: Record<string, unknown>,
  folderByRemote: ReadonlyMap<string, string>
): WorkloadSummary {
  const remote = toString(raw.remote).trim();
  const kind = toString(raw.type).toLowerCase() === 'lxc' ? 'lxc' : 'qemu';
  const vmid = extractNumericVmid(raw);
  const lockRaw = toString(raw.lock).trim();
  const rawNode = toString(raw.node, 'unknown');
  return {
    vmid,
    name: toString(raw.name, `${kind}-${vmid}`),
    node: formatScopedName(remote, rawNode),
    kind,
    status: toString(raw.status).toLowerCase() === 'running' ? 'running' : 'stopped',
    ...(lockRaw !== '' ? { locked: true } : {}),
    tags: buildWorkloadCorrelationTags(raw, remote, folderByRemote),
  };
}

function mapPdmStorageResource(raw: Record<string, unknown>): StoragePoolStatus {
  const remote = toString(raw.remote);
  const rawName = toString(raw.storage, toString(raw.name, toString(raw.id, 'storage')));
  const maxDisk = toNumber(raw.maxdisk, 0);
  const usedDisk = Math.max(0, toNumber(raw.disk, 0));
  const denom = Math.max(1, maxDisk);
  const status = toString(raw.status, 'available').trim().toLowerCase();
  const health = status === 'available' || status === 'online' ? 'ONLINE' : status.toUpperCase();
  return {
    name: formatScopedName(remote, rawName),
    type: toString(raw.plugintype, 'storage'),
    usedRatio: usedDisk / denom,
    health,
    ...(maxDisk > 0
      ? {
          totalGb: roundOneDecimal(maxDisk / GIB_BYTES),
          usedGb: roundOneDecimal(usedDisk / GIB_BYTES),
          availGb: roundOneDecimal(Math.max(0, maxDisk - usedDisk) / GIB_BYTES),
        }
      : {}),
  };
}

function mapPdmDatastoreResource(raw: Record<string, unknown>): PbsDatastoreSummary {
  const remote = toString(raw.remote);
  const rawName = toString(raw.datastore, toString(raw.name, toString(raw.id, 'datastore')));
  const total = Math.max(1, toNumber(raw.maxdisk, toNumber(raw.total, 1)));
  const used = Math.max(0, toNumber(raw.disk, toNumber(raw.used, 0)));
  return {
    name: formatScopedName(remote, rawName),
    usedRatio: used / total,
    dedupFactor: toNumber(raw.dedup, toNumber(raw['dedup-factor'], 1)),
    lastVerifyAgeHours: toNumber(raw.last_verify_age_hours, UNVERIFIED_AGE_HOURS),
    pruneConfigured: raw.prune_configured === true,
    gcLastAgeDays: toNumber(raw.gc_last_age_days, 0),
  };
}

function parseCephHealthString(value: unknown): CephHealthLevel | undefined {
  const text = toString(value).trim().toUpperCase();
  if (text === 'HEALTH_OK' || text === 'HEALTH_WARN' || text === 'HEALTH_ERR') {
    return text;
  }
  return undefined;
}

function readSingleCephRowHealth(row: Record<string, unknown>): CephHealthLevel | undefined {
  const nestedHealth = asRecord(row.health);
  return parseCephHealthString(nestedHealth.status ?? row.status);
}

function pickWorstCephHealth(
  current: CephHealthLevel | undefined,
  candidate: CephHealthLevel | undefined
): CephHealthLevel | undefined {
  if (candidate === undefined) {
    return current;
  }
  if (current === undefined) {
    return candidate;
  }
  return CEPH_SEVERITY_RANK[candidate] > CEPH_SEVERITY_RANK[current] ? candidate : current;
}

function extractPdmCephHealth(payload: unknown): CephHealthLevel | undefined {
  const rows = unwrapDataArray(payload);
  if (rows.length > 0) {
    return rows.reduce<CephHealthLevel | undefined>(
      (worst, row) => pickWorstCephHealth(worst, readSingleCephRowHealth(row)),
      undefined
    );
  }
  return readSingleCephRowHealth(unwrapDataObject(payload));
}

function collectPdmSdnWarnings(payload: unknown): string[] {
  const warnings: string[] = [];
  for (const row of unwrapDataArray(payload)) {
    const status = toString(row.status).trim().toLowerCase();
    if (status === 'error' || status === 'degraded') {
      const id = formatScopedName(
        toString(row.remote),
        toString(row.zone, toString(row.id, 'sdn'))
      );
      warnings.push(`PDM SDN zone '${id}' reported status '${status}'.`);
    }
  }
  return warnings;
}

function isRecentFailedTask(task: Record<string, unknown>, nowMs: number): boolean {
  const status = toString(task.status);
  if (status === '' || status === 'OK' || isWarningExitStatus(status)) {
    return false;
  }
  const startSec = toNumber(task.starttime, 0);
  return startSec === 0 || nowMs - startSec * 1000 <= DAY_MS;
}

function countPdmFailedTasks(
  tasksRes: SafeGetResult,
  statusRes: SafeGetResult,
  nowMs: number
): number {
  const summaryCount = toNumber(unwrapDataObject(statusRes.payload).failed_tasks, 0);
  if (!tasksRes.ok) {
    return summaryCount;
  }
  const tasks = unwrapDataArray(tasksRes.payload);
  const recentFailed = tasks.filter((t) => isRecentFailedTask(t, nowMs)).length;
  return Math.max(recentFailed, summaryCount);
}

async function probePdmResources(client: ProxmoxRestClient): Promise<SafeGetResult> {
  const primary = await safeProbeJson(client, PDM_COLLECTOR_ENDPOINTS.resources);
  if (primary.ok || primary.forbidden || primary.circuitOpen) {
    return primary;
  }
  return safeProbeJson(client, PDM_COLLECTOR_ENDPOINTS.resourcesList);
}

function assertPdmCoreProbesOk(probes: readonly SafeGetResult[], targetId: string): void {
  if (probes.some((p) => p.ok)) {
    return;
  }
  const firstErr = probes.find((p) => p.error !== undefined)?.error;
  const detail = firstErr instanceof Error ? firstErr.message : 'All PDM core probes failed.';
  throw new ProxmoxSecurityError(
    'TRANSPORT_ERROR',
    `Live collection failed for PDM target '${targetId}': ${detail}`,
    EXIT_TRANSPORT
  );
}

function collectPdmRbacWarnings(probes: readonly SafeGetResult[]): string[] {
  if (!probes.some((p) => p.forbidden)) {
    return [];
  }
  return [
    'PDMAPIToken permission check failed (HTTP 403): grant Auditor/ResourceAuditor role on /resource or /folder/{path} in PDM Access Control.',
  ];
}

function partitionPdmResources(
  resources: readonly Record<string, unknown>[],
  remotes: readonly Record<string, unknown>[]
): {
  readonly nodes: readonly NodeTelemetry[];
  readonly workloads: readonly WorkloadSummary[];
  readonly storagePools: readonly StoragePoolStatus[];
  readonly pbsDatastores: readonly PbsDatastoreSummary[];
} {
  const folderByRemote = buildRemoteFolderMap(remotes);
  const nodeRows = resources.filter((r) => toString(r.type).toLowerCase() === 'node');
  const nodes =
    nodeRows.length > 0 ? nodeRows.map(mapPdmNodeResource) : remotes.map(mapPdmRemoteFallbackNode);
  const workloads = resources
    .filter((r) => {
      const t = toString(r.type).toLowerCase();
      return t === 'qemu' || t === 'lxc';
    })
    .map((r) => mapPdmWorkloadResource(r, folderByRemote));
  const storagePools = resources
    .filter((r) => toString(r.type).toLowerCase() === 'storage')
    .map(mapPdmStorageResource);
  const pbsDatastores = resources
    .filter((r) => {
      const t = toString(r.type).toLowerCase();
      return t === 'datastore' || t === 'pbs-datastore';
    })
    .map(mapPdmDatastoreResource);
  return { nodes, workloads, storagePools, pbsDatastores };
}

function buildPdmWarnings(
  allProbes: readonly SafeGetResult[],
  remotes: readonly Record<string, unknown>[],
  sdnRes: SafeGetResult
): readonly string[] {
  const sdnWarnings = sdnRes.ok ? collectPdmSdnWarnings(sdnRes.payload) : [];
  return [...collectPdmRbacWarnings(allProbes), ...collectRemoteWarnings(remotes), ...sdnWarnings];
}

export async function collectPdmFleetSnapshot(
  client: ProxmoxRestClient,
  nowMs: number
): Promise<FleetDiagnosticInput> {
  const [remotesRes, resourcesRes, statusRes, tasksRes, cephRes, sdnRes] = await Promise.all([
    safeProbeJson(client, PDM_COLLECTOR_ENDPOINTS.remotes),
    probePdmResources(client),
    safeProbeJson(client, PDM_COLLECTOR_ENDPOINTS.resourcesStatus),
    safeProbeJson(client, PDM_COLLECTOR_ENDPOINTS.nodeTasks),
    safeProbeJson(client, PDM_COLLECTOR_ENDPOINTS.ceph),
    safeProbeJson(client, PDM_COLLECTOR_ENDPOINTS.sdn),
  ]);
  assertPdmCoreProbesOk([remotesRes, resourcesRes, statusRes], client.getTarget().id);
  const remotes = unwrapDataArray(remotesRes.payload);
  const resources = extractPdmResourceList(resourcesRes.payload);
  const part = partitionPdmResources(resources, remotes);
  const cephHealth = cephRes.ok ? extractPdmCephHealth(cephRes.payload) : undefined;
  const warnings = buildPdmWarnings(
    [remotesRes, resourcesRes, statusRes, tasksRes, cephRes, sdnRes],
    remotes,
    sdnRes
  );
  const quorate = part.nodes.some((n) => n.online) || remotes.length > 0;
  return {
    quorate,
    nodes: part.nodes,
    failedTaskCount: countPdmFailedTasks(tasksRes, statusRes, nowMs),
    ...(cephHealth !== undefined ? { cephHealth } : {}),
    storagePools: part.storagePools,
    disks: [],
    workloads: part.workloads,
    datacenterFirewallEnabled: true,
    firewallRules: [],
    pbsDatastores: part.pbsDatastores,
    backups: [],
    snapshots: [],
    nowMs,
    ...(warnings.length > 0 ? { warnings } : {}),
  };
}
