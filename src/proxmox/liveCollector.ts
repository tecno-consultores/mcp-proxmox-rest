// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { resolveTargetSecret, type FleetInventory, type FleetTarget } from '../config/inventory.js';
import { EXIT_TRANSPORT, ProxmoxSecurityError } from '../security/errors.js';
import { parseProxmoxTagsString } from '../security/policy.js';
import { redactUnknown } from '../security/redactor.js';
import type { CisEvaluationInput } from '../services/cisAudit.js';
import type { DetectedComponent, FleetComponentName } from '../services/cveMatcher.js';
import type {
  BackupRecord,
  DiskStatus,
  FirewallRuleSummary,
  FleetDiagnosticInput,
  NetworkBridgeSummary,
  NodeTelemetry,
  PbsDatastoreSummary,
  SnapshotRecord,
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
import { PBS_COLLECTOR_ENDPOINTS, PVE_COLLECTOR_ENDPOINTS } from './collectorEndpoints.js';
import { collectLiveCisForTarget, safeProbeJson, type SafeGetResult } from './liveCisCollector.js';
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

  public async close(): Promise<void> {
    const closing = [...this.clients.values()].map((client) => client.close());
    this.clients.clear();
    await Promise.allSettled(closing);
  }
}

const DAY_MS = 86_400_000;
const HOUR_MS = 3_600_000;
const MAX_SNAPSHOT_PROBES = 50;
const MAX_GUEST_CONFIG_PROBES = 50;
const MAX_PBS_STORE_PROBES = 5;
const MAX_NETWORK_NODE_PROBES = 8;
const UNVERIFIED_AGE_HOURS = 99_999;
const GIB_BYTES = 1024 * 1024 * 1024;
const BRIDGE_TYPES: ReadonlySet<string> = new Set(['bridge', 'OVSBridge']);
const HEALTHY_SMART_STATES: ReadonlySet<string> = new Set(['PASSED', 'OK', 'UNKNOWN']);

export type FleetSnapshotScope =
  | 'full'
  | 'cluster'
  | 'blast'
  | 'storage'
  | 'workloads'
  | 'network'
  | 'ha'
  | 'snapshots'
  | 'backup';

const APT_PACKAGE_MAP: Readonly<Record<string, FleetComponentName>> = Object.freeze({
  'pve-manager': 'pve-manager',
  'pve-qemu-kvm': 'qemu',
  'qemu-server': 'qemu-server',
  'ceph-common': 'ceph',
  ceph: 'ceph',
});

function isTemplateResource(raw: Record<string, unknown>): boolean {
  return raw.template === 1 || raw.template === '1';
}

function assertAnyProbeSucceeded(results: readonly SafeGetResult[], targetLabel: string): void {
  if (results.some((r) => r.ok)) {
    return;
  }
  const firstErr = results.find((r) => r.error !== undefined)?.error;
  if (firstErr instanceof ProxmoxSecurityError) {
    throw firstErr;
  }
  const detail = firstErr instanceof Error ? firstErr.message : 'all core REST probes failed';
  throw new ProxmoxSecurityError(
    'TRANSPORT_ERROR',
    `Target '${targetLabel}' is unreachable or unauthorized: ${detail}`,
    EXIT_TRANSPORT
  );
}

function extractSoonestCertEpochMs(certsPayload: unknown): number {
  const notAfterSecs = unwrapDataArray(certsPayload)
    .map((c) => toNumber(c.notafter, 0))
    .filter((sec) => sec > 0);
  return notAfterSecs.length > 0 ? Math.min(...notAfterSecs) * 1000 : 0;
}

function roundOneDecimal(value: number): number {
  return Math.round(value * 10) / 10;
}

function mapNodeTelemetry(
  raw: Record<string, unknown>,
  certNotAfterEpochMs: number
): NodeTelemetry {
  const maxMemBytes = Math.max(1, toNumber(raw.maxmem, 1));
  const memBytes = toNumber(raw.mem, 0);
  const maxCpu = toNumber(raw.maxcpu, 0);
  return {
    node: toString(raw.node, 'unknown'),
    online: raw.status === 'online',
    cpuRatio: toNumber(raw.cpu, 0),
    ...(maxCpu > 0 ? { cpuCores: maxCpu } : {}),
    memRatio: memBytes / maxMemBytes,
    ramTotalGb: roundOneDecimal(maxMemBytes / GIB_BYTES),
    ramUsedGb: roundOneDecimal(memBytes / GIB_BYTES),
    certNotAfterEpochMs,
  };
}

function parseStorageContent(rawContent: unknown): readonly string[] | undefined {
  if (typeof rawContent !== 'string' || rawContent.trim() === '') {
    return undefined;
  }
  const items = rawContent
    .split(',')
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
  return items.length > 0 ? items : undefined;
}

function mapStorageCapacity(raw: Record<string, unknown>) {
  const rawMax = toNumber(raw.maxdisk, 0);
  if (rawMax <= 0) {
    return {};
  }
  const rawUsed = Math.max(0, toNumber(raw.disk, 0));
  const totalGb = roundOneDecimal(rawMax / GIB_BYTES);
  const usedGb = roundOneDecimal(rawUsed / GIB_BYTES);
  const availGb = roundOneDecimal(Math.max(0, rawMax - rawUsed) / GIB_BYTES);
  return { totalGb, usedGb, availGb };
}

function mapStoragePool(raw: Record<string, unknown>): StoragePoolStatus {
  const maxDisk = Math.max(1, toNumber(raw.maxdisk, 1));
  const usedDisk = toNumber(raw.disk, 0);
  const content = parseStorageContent(raw.content);
  return {
    name: toString(raw.storage, toString(raw.id, 'storage')),
    type: toString(raw.plugintype, toString(raw.type, 'storage')),
    usedRatio: usedDisk / maxDisk,
    health: raw.status === 'available' ? 'ONLINE' : toString(raw.status, 'UNKNOWN').toUpperCase(),
    ...mapStorageCapacity(raw),
    ...(content !== undefined ? { content } : {}),
  };
}

function deduplicateStorageResources(
  resources: readonly Record<string, unknown>[]
): readonly StoragePoolStatus[] {
  const seenShared = new Set<string>();
  return resources
    .filter((r) => r.type === 'storage')
    .filter((r) => {
      const name = toString(r.storage, toString(r.id, 'storage'));
      if (r.shared !== 1) {
        return true;
      }
      if (seenShared.has(name)) {
        return false;
      }
      seenShared.add(name);
      return true;
    })
    .map(mapStoragePool);
}

function mapWorkload(raw: Record<string, unknown>): WorkloadSummary {
  const kind = raw.type === 'lxc' ? 'lxc' : 'qemu';
  const lockRaw = toString(raw.lock).trim();
  return {
    vmid: toNumber(raw.vmid, 0),
    name: toString(raw.name, `${kind}-${toNumber(raw.vmid, 0)}`),
    node: toString(raw.node, 'unknown'),
    kind,
    status: raw.status === 'running' ? 'running' : 'stopped',
    ...(lockRaw !== '' ? { locked: true } : {}),
    tags: parseProxmoxTagsString(raw.tags),
  };
}

function parseQemuAgentEnabled(rawAgent: unknown): boolean {
  if (typeof rawAgent === 'number') {
    return rawAgent === 1;
  }
  const text = toString(rawAgent).trim();
  return text === '1' || text.startsWith('1,') || text.includes('enabled=1');
}

function isLxcUnprivilegedFlag(raw: unknown): boolean {
  return raw === 1 || raw === '1';
}

function enrichWorkloadWithConfig(
  base: WorkloadSummary,
  cfg: Record<string, unknown>
): WorkloadSummary {
  const lockStr = toString(cfg.lock).trim();
  const locked = base.locked === true || lockStr !== '';
  if (base.kind === 'lxc') {
    return {
      ...base,
      unprivileged: isLxcUnprivilegedFlag(cfg.unprivileged),
      ...(locked ? { locked: true } : {}),
    };
  }
  return {
    ...base,
    guestAgentEnabled: parseQemuAgentEnabled(cfg.agent),
    ...(locked ? { locked: true } : {}),
  };
}

async function enrichWorkloadsFromConfigs(
  client: ProxmoxRestClient,
  workloads: readonly WorkloadSummary[],
  warnings: string[]
): Promise<readonly WorkloadSummary[]> {
  if (workloads.length > MAX_GUEST_CONFIG_PROBES) {
    warnings.push(
      `Guest config inspection truncated to ${MAX_GUEST_CONFIG_PROBES} of ${workloads.length} workloads.`
    );
  }
  const probed = workloads.slice(0, MAX_GUEST_CONFIG_PROBES);
  const rest = workloads.slice(MAX_GUEST_CONFIG_PROBES);
  const enriched = await Promise.all(
    probed.map(async (w) => {
      if (w.vmid <= 0 || w.node === 'unknown') {
        return w;
      }
      const res = await safeProbeJson(
        client,
        PVE_COLLECTOR_ENDPOINTS.guestConfig(w.node, w.kind, w.vmid)
      );
      return res.ok ? enrichWorkloadWithConfig(w, unwrapDataObject(res.payload)) : w;
    })
  );
  return [...enriched, ...rest];
}

function mapFirewallRule(raw: Record<string, unknown>): FirewallRuleSummary {
  const actionRaw = toString(raw.action, 'DROP').toUpperCase();
  const action = actionRaw === 'ACCEPT' || actionRaw === 'REJECT' ? actionRaw : 'DROP';
  const macro = toString(raw.macro);
  return {
    scope: 'datacenter',
    enabled: raw.enable !== 0,
    direction: toString(raw.type).toLowerCase() === 'out' ? 'out' : 'in',
    action,
    source: toString(raw.source, '0.0.0.0/0'),
    dport: toString(raw.dport, ''),
    ...(macro !== '' ? { macro } : {}),
  };
}

function parseOptionalWearout(raw: unknown): number | undefined {
  const text = typeof raw === 'number' ? String(raw) : toString(raw).trim();
  return /^\d+$/.test(text) ? Number.parseInt(text, 10) : undefined;
}

function mapDiskStatus(raw: Record<string, unknown>): DiskStatus {
  const wear = parseOptionalWearout(raw.wearout);
  const used = toString(raw.used).trim().toLowerCase();
  const isUnused = used === '' || used === 'unused';
  return {
    device: toString(raw.devpath, toString(raw.device, 'unknown')),
    smartPassed: HEALTHY_SMART_STATES.has(toString(raw.health, 'PASSED').toUpperCase()),
    ...(wear !== undefined ? { wearoutPercent: wear } : {}),
    ...(isUnused ? { orphan: true } : {}),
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
  nowMs: number,
  warnings: string[]
): Promise<readonly SnapshotRecord[]> {
  const valid = workloads.filter((w) => w.vmid > 0 && w.node !== 'unknown');
  if (valid.length > MAX_SNAPSHOT_PROBES) {
    warnings.push(
      `Snapshot inspection truncated to ${MAX_SNAPSHOT_PROBES} of ${valid.length} workloads.`
    );
  }
  const candidates = valid.slice(0, MAX_SNAPSHOT_PROBES);
  const batches = await Promise.all(
    candidates.map(async (w) => {
      const ep = PVE_COLLECTOR_ENDPOINTS.guestSnapshot(w.node, w.kind, w.vmid);
      const res = await safeProbeJson(client, ep);
      return unwrapDataArray(res.payload)
        .map((s) => mapWorkloadSnapshotEntry(w.vmid, s, nowMs))
        .filter((s): s is SnapshotRecord => s !== null);
    })
  );
  return batches.flat();
}

async function collectPveNodeCerts(
  client: ProxmoxRestClient,
  rawNodes: readonly Record<string, unknown>[]
): Promise<readonly NodeTelemetry[]> {
  return Promise.all(
    rawNodes.map(async (raw) => {
      const nodeName = toString(raw.node, 'unknown');
      if (raw.status !== 'online' || nodeName === 'unknown') {
        return mapNodeTelemetry(raw, 0);
      }
      const certRes = await safeProbeJson(
        client,
        PVE_COLLECTOR_ENDPOINTS.nodeCertificatesInfo(nodeName)
      );
      const certMs = certRes.ok ? extractSoonestCertEpochMs(certRes.payload) : 0;
      return mapNodeTelemetry(raw, certMs);
    })
  );
}

function mapBridgeVlanAware(raw: Record<string, unknown>) {
  if (raw.bridge_vlan_aware === undefined) {
    return {};
  }
  return { vlanAware: raw.bridge_vlan_aware === 1 || raw.bridge_vlan_aware === true };
}

function mapBridgeOptionalFields(raw: Record<string, unknown>) {
  const cidr = toString(raw.cidr).trim();
  const address = toString(raw.address).trim();
  const bridgePorts = toString(raw.bridge_ports).trim();
  return {
    ...(cidr !== '' ? { cidr } : {}),
    ...(address !== '' ? { address } : {}),
    ...(bridgePorts !== '' ? { bridgePorts } : {}),
    ...mapBridgeVlanAware(raw),
  };
}

function mapNetworkBridge(node: string, raw: Record<string, unknown>): NetworkBridgeSummary | null {
  const type = toString(raw.type).trim();
  const iface = toString(raw.iface).trim();
  if (!BRIDGE_TYPES.has(type) || iface === '') {
    return null;
  }
  return {
    node,
    iface,
    type,
    active: raw.active === 1 || raw.active === true,
    ...mapBridgeOptionalFields(raw),
  };
}

async function collectPveNodeBridges(
  client: ProxmoxRestClient,
  nodes: readonly NodeTelemetry[]
): Promise<readonly NetworkBridgeSummary[]> {
  const onlineNodes = nodes
    .filter((n) => n.online && n.node !== 'unknown')
    .slice(0, MAX_NETWORK_NODE_PROBES);
  const batches = await Promise.all(
    onlineNodes.map(async (n) => {
      const res = await safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.nodeNetwork(n.node));
      return unwrapDataArray(res.payload)
        .map((entry) => mapNetworkBridge(n.node, entry))
        .filter((b): b is NetworkBridgeSummary => b !== null);
    })
  );
  return batches.flat();
}

async function collectPveNodeDisks(
  client: ProxmoxRestClient,
  onlineNodes: readonly NodeTelemetry[]
): Promise<readonly DiskStatus[]> {
  const batches = await Promise.all(
    onlineNodes.map(async (n) => {
      const res = await safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.nodeDisksList(n.node));
      return unwrapDataArray(res.payload).map(mapDiskStatus);
    })
  );
  return batches.flat();
}

async function collectPveNodeExtras(
  client: ProxmoxRestClient,
  nodes: readonly NodeTelemetry[]
): Promise<{
  readonly disks: readonly DiskStatus[];
  readonly bridges: readonly NetworkBridgeSummary[];
  readonly cephHealth?: 'HEALTH_OK' | 'HEALTH_WARN' | 'HEALTH_ERR';
}> {
  const onlineNodes = nodes
    .filter((n) => n.online && n.node !== 'unknown')
    .slice(0, MAX_NETWORK_NODE_PROBES);
  const firstOnline = onlineNodes[0];
  if (firstOnline === undefined) {
    return { disks: [], bridges: [] };
  }
  const [disks, cephRes, bridges] = await Promise.all([
    collectPveNodeDisks(client, onlineNodes),
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.nodeCephStatus(firstOnline.node)),
    collectPveNodeBridges(client, nodes),
  ]);
  const cephHealth = cephRes.ok ? extractCephHealth(cephRes.payload) : undefined;
  return {
    disks,
    bridges,
    ...(cephHealth !== undefined ? { cephHealth } : {}),
  };
}

async function probeOptionalClusterCephHealth(
  client: ProxmoxRestClient,
  nodes: readonly NodeTelemetry[]
): Promise<FleetDiagnosticInput['cephHealth'] | undefined> {
  const firstOnline = nodes.find((n) => n.online)?.node;
  if (firstOnline === undefined) {
    return undefined;
  }
  const cephRes = await safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.nodeCephStatus(firstOnline));
  return cephRes.ok ? extractCephHealth(cephRes.payload) : undefined;
}

const EMPTY_OK_PROBE: SafeGetResult = Object.freeze({
  ok: true,
  forbidden: false,
  circuitOpen: false,
  payload: [],
});

async function resolveClusterNodesAndTasks(
  client: ProxmoxRestClient,
  rawNodes: readonly Record<string, unknown>[],
  tasksPayload: unknown,
  opts: { readonly includeCertsAndTasks: boolean; readonly nowMs: number }
): Promise<{ readonly nodes: readonly NodeTelemetry[]; readonly failedTaskCount: number }> {
  if (!opts.includeCertsAndTasks) {
    return { nodes: rawNodes.map((n) => mapNodeTelemetry(n, 0)), failedTaskCount: 0 };
  }
  return {
    nodes: await collectPveNodeCerts(client, rawNodes),
    failedTaskCount: countFailedTasks(unwrapDataArray(tasksPayload), opts.nowMs),
  };
}

async function fetchClusterScopeProbes(
  client: ProxmoxRestClient,
  opts: { readonly includeCertsAndTasks: boolean }
): Promise<readonly [SafeGetResult, SafeGetResult, SafeGetResult]> {
  return Promise.all([
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.clusterStatus),
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.nodes),
    opts.includeCertsAndTasks
      ? safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.clusterTasks)
      : Promise.resolve(EMPTY_OK_PROBE),
  ]);
}

async function collectPveClusterScope(
  client: ProxmoxRestClient,
  nowMs: number,
  includeCertsAndTasks: boolean,
  includeCeph = false
): Promise<FleetDiagnosticInput> {
  const [clusterRes, nodesRes, tasksRes] = await fetchClusterScopeProbes(client, {
    includeCertsAndTasks,
  });
  assertAnyProbeSucceeded(includeCeph ? [nodesRes] : [clusterRes, nodesRes], client.getTarget().id);
  const { nodes, failedTaskCount } = await resolveClusterNodesAndTasks(
    client,
    unwrapDataArray(nodesRes.payload),
    tasksRes.payload,
    { includeCertsAndTasks, nowMs }
  );
  const cephHealth = includeCeph ? await probeOptionalClusterCephHealth(client, nodes) : undefined;
  return {
    quorate: extractQuorum(unwrapDataArray(clusterRes.payload)),
    nodes,
    failedTaskCount,
    ...(cephHealth !== undefined ? { cephHealth } : {}),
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

async function collectPveWorkloadsScope(
  client: ProxmoxRestClient,
  nowMs: number,
  enrichConfigs: boolean
): Promise<FleetDiagnosticInput> {
  const resList = await safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.clusterResources);
  assertAnyProbeSucceeded([resList], client.getTarget().id);
  const resources = unwrapDataArray(resList.payload);
  const warnings: string[] = [];
  const rawWorkloads = resources
    .filter((r) => (r.type === 'qemu' || r.type === 'lxc') && !isTemplateResource(r))
    .map(mapWorkload);
  const workloads = enrichConfigs
    ? await enrichWorkloadsFromConfigs(client, rawWorkloads, warnings)
    : rawWorkloads;
  return {
    quorate: true,
    nodes: [],
    failedTaskCount: 0,
    storagePools: [],
    disks: [],
    workloads,
    datacenterFirewallEnabled: true,
    firewallRules: [],
    pbsDatastores: [],
    backups: [],
    snapshots: [],
    nowMs,
    ...(warnings.length > 0 ? { warnings } : {}),
  };
}

async function collectPveStorageOrSnapshotsScope(
  client: ProxmoxRestClient,
  nowMs: number,
  includeSnapshots: boolean
): Promise<FleetDiagnosticInput> {
  const [nodesRes, resList] = await Promise.all([
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.nodes),
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.clusterResources),
  ]);
  assertAnyProbeSucceeded([nodesRes, resList], client.getTarget().id);
  const resources = unwrapDataArray(resList.payload);
  const nodes = unwrapDataArray(nodesRes.payload).map((n) => mapNodeTelemetry(n, 0));
  const warnings: string[] = [];
  const workloads = resources
    .filter((r) => (r.type === 'qemu' || r.type === 'lxc') && !isTemplateResource(r))
    .map(mapWorkload);
  const [extras, snapshots] = await Promise.all([
    collectPveNodeExtras(client, nodes),
    includeSnapshots
      ? collectWorkloadSnapshots(client, workloads, nowMs, warnings)
      : Promise.resolve([]),
  ]);
  return {
    quorate: true,
    nodes,
    failedTaskCount: 0,
    ...(extras.cephHealth !== undefined ? { cephHealth: extras.cephHealth } : {}),
    storagePools: deduplicateStorageResources(resources),
    disks: extras.disks,
    workloads,
    datacenterFirewallEnabled: true,
    firewallRules: [],
    pbsDatastores: [],
    backups: [],
    snapshots,
    nowMs,
    ...(warnings.length > 0 ? { warnings } : {}),
  };
}

async function collectPveNetworkScope(
  client: ProxmoxRestClient,
  nowMs: number
): Promise<FleetDiagnosticInput> {
  const [nodesRes, fwOptRes, fwRulesRes] = await Promise.all([
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.nodes),
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.clusterFirewallOptions),
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.clusterFirewallRules),
  ]);
  assertAnyProbeSucceeded([nodesRes, fwOptRes, fwRulesRes], client.getTarget().id);
  const nodes = unwrapDataArray(nodesRes.payload).map((n) => mapNodeTelemetry(n, 0));
  const bridges = await collectPveNodeBridges(client, nodes);
  return {
    quorate: true,
    nodes,
    failedTaskCount: 0,
    storagePools: [],
    disks: [],
    workloads: [],
    datacenterFirewallEnabled: unwrapDataObject(fwOptRes.payload).enable === 1,
    firewallRules: unwrapDataArray(fwRulesRes.payload).map(mapFirewallRule),
    bridges,
    pbsDatastores: [],
    backups: [],
    snapshots: [],
    nowMs,
  };
}

async function collectPveFullSnapshot(
  client: ProxmoxRestClient,
  nowMs: number
): Promise<FleetDiagnosticInput> {
  const [clusterRes, nodesRes, resList, fwOptRes, fwRulesRes, tasksRes] = await Promise.all([
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.clusterStatus),
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.nodes),
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.clusterResources),
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.clusterFirewallOptions),
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.clusterFirewallRules),
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.clusterTasks),
  ]);
  assertAnyProbeSucceeded([clusterRes, nodesRes, resList], client.getTarget().id);
  const resources = unwrapDataArray(resList.payload);
  const warnings: string[] = [];
  const rawWorkloads = resources
    .filter((r) => (r.type === 'qemu' || r.type === 'lxc') && !isTemplateResource(r))
    .map(mapWorkload);
  const [nodes, workloads] = await Promise.all([
    collectPveNodeCerts(client, unwrapDataArray(nodesRes.payload)),
    enrichWorkloadsFromConfigs(client, rawWorkloads, warnings),
  ]);
  const [extras, snapshots] = await Promise.all([
    collectPveNodeExtras(client, nodes),
    collectWorkloadSnapshots(client, workloads, nowMs, warnings),
  ]);
  return {
    quorate: extractQuorum(unwrapDataArray(clusterRes.payload)),
    nodes,
    failedTaskCount: countFailedTasks(unwrapDataArray(tasksRes.payload), nowMs),
    ...(extras.cephHealth !== undefined ? { cephHealth: extras.cephHealth } : {}),
    storagePools: deduplicateStorageResources(resources),
    disks: extras.disks,
    workloads,
    datacenterFirewallEnabled: unwrapDataObject(fwOptRes.payload).enable === 1,
    firewallRules: unwrapDataArray(fwRulesRes.payload).map(mapFirewallRule),
    bridges: extras.bridges,
    pbsDatastores: [],
    backups: [],
    snapshots,
    nowMs,
    ...(warnings.length > 0 ? { warnings } : {}),
  };
}

const PVE_SCOPE_COLLECTORS: Readonly<
  Record<
    FleetSnapshotScope,
    (client: ProxmoxRestClient, nowMs: number) => Promise<FleetDiagnosticInput>
  >
> = Object.freeze({
  cluster: (client, nowMs) => collectPveClusterScope(client, nowMs, true),
  blast: (client, nowMs) => collectPveClusterScope(client, nowMs, false, true),
  ha: (client, nowMs) => collectPveClusterScope(client, nowMs, false),
  workloads: (client, nowMs) => collectPveWorkloadsScope(client, nowMs, true),
  backup: (client, nowMs) => collectPveWorkloadsScope(client, nowMs, false),
  storage: (client, nowMs) => collectPveStorageOrSnapshotsScope(client, nowMs, false),
  snapshots: (client, nowMs) => collectPveStorageOrSnapshotsScope(client, nowMs, true),
  network: (client, nowMs) => collectPveNetworkScope(client, nowMs),
  full: (client, nowMs) => collectPveFullSnapshot(client, nowMs),
});

async function collectPveFleetSnapshot(
  client: ProxmoxRestClient,
  nowMs: number,
  scope: FleetSnapshotScope = 'full'
): Promise<FleetDiagnosticInput> {
  return PVE_SCOPE_COLLECTORS[scope](client, nowMs);
}

function computeDedupFactor(
  gcStatus: Record<string, unknown>,
  fallbackRaw: Record<string, unknown>
): number {
  const indexBytes = toNumber(gcStatus['index-data-bytes'], 0);
  const diskBytes = toNumber(gcStatus['disk-bytes'], 0);
  if (indexBytes > 0 && diskBytes > 0) {
    return Math.round((indexBytes / diskBytes) * 100) / 100;
  }
  return toNumber(fallbackRaw['dedup-factor'], 1);
}

function computeVerifyAgeHours(
  storeName: string,
  verifyJobs: readonly Record<string, unknown>[],
  nowMs: number
): number {
  const matching = verifyJobs.filter((j) => toString(j.store) === storeName);
  const latestEnd = matching.reduce(
    (max, j) => Math.max(max, toNumber(j['last-run-endtime'], 0)),
    0
  );
  return latestEnd > 0
    ? Math.max(0, Math.round((nowMs - latestEnd * 1000) / HOUR_MS))
    : UNVERIFIED_AGE_HOURS;
}

function computeGcAgeDays(gcData: Record<string, unknown>, nowMs: number): number {
  const lastEnd = toNumber(gcData['last-run-endtime'], 0);
  return lastEnd > 0 ? Math.max(0, Math.round((nowMs - lastEnd * 1000) / DAY_MS)) : 0;
}

interface PbsStoreContext {
  readonly client: ProxmoxRestClient;
  readonly verifyJobs: readonly Record<string, unknown>[];
  readonly pruneStores: ReadonlySet<string>;
  readonly pruneProbeOk: boolean;
  readonly nowMs: number;
}

function resolvePruneConfigured(
  storeName: string,
  ctx: PbsStoreContext,
  rawUsage: Record<string, unknown>
): boolean {
  if (ctx.pruneProbeOk) {
    return ctx.pruneStores.has(storeName);
  }
  return rawUsage['prune-configured'] === true;
}

async function buildPbsDatastoreSummary(
  ctx: PbsStoreContext,
  rawUsage: Record<string, unknown>
): Promise<PbsDatastoreSummary> {
  const storeName = toString(rawUsage.store, 'datastore');
  const [statusRes, gcRes] = await Promise.all([
    safeProbeJson(ctx.client, PBS_COLLECTOR_ENDPOINTS.datastoreStatus(storeName)),
    safeProbeJson(ctx.client, PBS_COLLECTOR_ENDPOINTS.datastoreGc(storeName)),
  ]);
  const statusObj = statusRes.ok ? unwrapDataObject(statusRes.payload) : {};
  const gcObj = gcRes.ok ? unwrapDataObject(gcRes.payload) : {};
  const gcStatus = asRecord(statusObj['gc-status'] ?? rawUsage['gc-status'] ?? gcObj);
  const total = Math.max(1, toNumber(rawUsage.total, toNumber(statusObj.total, 1)));
  const used = toNumber(rawUsage.used, toNumber(statusObj.used, 0));
  return {
    name: storeName,
    usedRatio: used / total,
    dedupFactor: computeDedupFactor(gcStatus, rawUsage),
    lastVerifyAgeHours: computeVerifyAgeHours(storeName, ctx.verifyJobs, ctx.nowMs),
    pruneConfigured: resolvePruneConfigured(storeName, ctx, rawUsage),
    gcLastAgeDays: computeGcAgeDays(gcObj, ctx.nowMs),
  };
}

interface ParsedPbsSnapshot {
  readonly key: string;
  readonly backupTimeSec: number;
  readonly record: BackupRecord;
}

const STRICT_VMID_RE = /^\d+$/;
const GUEST_BACKUP_TYPES: ReadonlySet<string> = new Set(['vm', 'ct']);

function isSupportedGuestBackupType(rawType: string): boolean {
  return rawType === '' || GUEST_BACKUP_TYPES.has(rawType);
}

function parsePbsBackupVmid(raw: Record<string, unknown>): number | null {
  const backupType = toString(raw['backup-type']).trim().toLowerCase();
  const rawId = toString(raw['backup-id']).trim();
  if (!isSupportedGuestBackupType(backupType) || !STRICT_VMID_RE.test(rawId)) {
    return null;
  }
  const vmid = Number.parseInt(rawId, 10);
  return Number.isSafeInteger(vmid) && vmid > 0 ? vmid : null;
}

function computePbsSnapshotAgeHours(backupTimeSec: number, nowMs: number): number {
  return backupTimeSec > 0
    ? Math.max(0, Math.round((nowMs - backupTimeSec * 1000) / HOUR_MS))
    : UNVERIFIED_AGE_HOURS;
}

function resolvePbsSnapshotNamespace(raw: Record<string, unknown>, queriedNs?: string): string {
  const explicit = toString(raw.namespace).trim();
  return explicit !== '' ? explicit : (queriedNs ?? '');
}

function parsePbsSnapshotEntry(
  raw: Record<string, unknown>,
  nowMs: number,
  context: { readonly storeName: string; readonly queriedNs?: string }
): ParsedPbsSnapshot | null {
  const vmid = parsePbsBackupVmid(raw);
  if (vmid === null) {
    return null;
  }
  const ns = resolvePbsSnapshotNamespace(raw, context.queriedNs);
  const backupTimeSec = toNumber(raw['backup-time'], 0);
  const verifyState = toString(asRecord(raw.verification).state).toLowerCase();
  const record: BackupRecord = {
    vmid,
    ...(ns !== '' ? { namespace: ns } : {}),
    lastBackupAgeHours: computePbsSnapshotAgeHours(backupTimeSec, nowMs),
    verified: verifyState === 'ok',
  };
  return { key: `${context.storeName}:${ns}:${vmid}`, backupTimeSec, record };
}

function selectNewestSnapshots(entries: readonly ParsedPbsSnapshot[]): readonly BackupRecord[] {
  const newest = new Map<string, ParsedPbsSnapshot>();
  for (const item of entries) {
    const prev = newest.get(item.key);
    if (prev === undefined || item.backupTimeSec > prev.backupTimeSec) {
      newest.set(item.key, item);
    }
  }
  return [...newest.values()].map((entry) => entry.record);
}

const MAX_PBS_NAMESPACE_PROBES = 10;

async function collectSingleStoreSnapshots(
  client: ProxmoxRestClient,
  storeName: string,
  nowMs: number
): Promise<readonly ParsedPbsSnapshot[]> {
  const rootPath = PBS_COLLECTOR_ENDPOINTS.datastoreSnapshots(storeName);
  const [rootRes, nsRes] = await Promise.all([
    safeProbeJson(client, rootPath),
    safeProbeJson(client, PBS_COLLECTOR_ENDPOINTS.datastoreNamespace(storeName)),
  ]);
  const namespaces = nsRes.ok
    ? unwrapDataArray(nsRes.payload)
        .map((n) => toString(n.ns).trim())
        .filter((ns) => ns !== '')
        .slice(0, MAX_PBS_NAMESPACE_PROBES)
    : [];
  const nsBatches = await Promise.all(
    namespaces.map(async (ns) => ({
      ns,
      res: await safeProbeJson(client, `${rootPath}?ns=${encodeURIComponent(ns)}`),
    }))
  );
  const allBatches: Array<{ readonly ns: string; readonly res: SafeGetResult }> = [
    { ns: '', res: rootRes },
    ...nsBatches,
  ];
  return allBatches.flatMap(({ ns, res }) =>
    unwrapDataArray(res.payload)
      .map((entry) => parsePbsSnapshotEntry(entry, nowMs, { storeName, queriedNs: ns }))
      .filter((b): b is ParsedPbsSnapshot => b !== null)
  );
}

async function collectPbsBackups(
  client: ProxmoxRestClient,
  datastores: readonly PbsDatastoreSummary[],
  nowMs: number,
  warnings: string[]
): Promise<readonly BackupRecord[]> {
  if (datastores.length > MAX_PBS_STORE_PROBES) {
    warnings.push(
      `PBS datastore snapshot inspection truncated to ${MAX_PBS_STORE_PROBES} of ${datastores.length} stores.`
    );
  }
  const stores = datastores.slice(0, MAX_PBS_STORE_PROBES);
  const batches = await Promise.all(
    stores.map((ds) => collectSingleStoreSnapshots(client, ds.name, nowMs))
  );
  return selectNewestSnapshots(batches.flat());
}

async function collectPbsFleetSnapshot(
  client: ProxmoxRestClient,
  nowMs: number
): Promise<FleetDiagnosticInput> {
  const [usageRes, tasksRes, verifyRes, pruneRes] = await Promise.all([
    safeProbeJson(client, PBS_COLLECTOR_ENDPOINTS.datastoreUsage),
    safeProbeJson(client, PBS_COLLECTOR_ENDPOINTS.nodeTasks),
    safeProbeJson(client, PBS_COLLECTOR_ENDPOINTS.adminVerify),
    safeProbeJson(client, PBS_COLLECTOR_ENDPOINTS.adminPrune),
  ]);
  assertAnyProbeSucceeded([usageRes, tasksRes], client.getTarget().id);
  const verifyJobs = unwrapDataArray(verifyRes.payload);
  const pruneStores = new Set(
    unwrapDataArray(pruneRes.payload)
      .map((p) => toString(p.store))
      .filter((s) => s !== '')
  );
  const rawStores = unwrapDataArray(usageRes.payload);
  const storeCtx: PbsStoreContext = {
    client,
    verifyJobs,
    pruneStores,
    pruneProbeOk: pruneRes.ok,
    nowMs,
  };
  const pbsDatastores = await Promise.all(
    rawStores.map((raw) => buildPbsDatastoreSummary(storeCtx, raw))
  );
  const warnings: string[] = [];
  const backups = await collectPbsBackups(client, pbsDatastores, nowMs, warnings);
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
    ...(warnings.length > 0 ? { warnings } : {}),
  };
}

function mapPdmRemoteToNode(raw: Record<string, unknown>): NodeTelemetry {
  return {
    node: toString(raw.id, toString(raw.name, 'remote')),
    online: raw.status !== 'offline',
    cpuRatio: toNumber(raw.cpu, 0),
    memRatio: toNumber(raw.mem_ratio, 0),
    ramTotalGb: toNumber(raw.ram_total_gb, 0),
    ramUsedGb: toNumber(raw.ram_used_gb, 0),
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
  assertAnyProbeSucceeded([remotesRes, statusRes], client.getTarget().id);
  const remotes = unwrapDataArray(remotesRes.payload);
  const summary = unwrapDataObject(statusRes.payload);
  return {
    quorate: remotes.length > 0,
    nodes: remotes.map((r) => mapPdmRemoteToNode(r)),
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
  nowMs = Date.now(),
  scope: FleetSnapshotScope = 'full'
): Promise<FleetDiagnosticInput> {
  if (target.kind === 'pbs') {
    return collectPbsFleetSnapshot(client, nowMs);
  }
  if (target.kind === 'pdm') {
    return collectPdmFleetSnapshot(client, nowMs);
  }
  return collectPveFleetSnapshot(client, nowMs, scope);
}

function formatPbsCorrelationFailure(targetId: string, reason: unknown): string {
  const detail = reason instanceof Error ? reason.message : String(reason);
  return `PBS correlation degraded for '${targetId}': ${detail}`;
}

function mergeSettledPbsResults(
  settled: readonly PromiseSettledResult<FleetDiagnosticInput>[],
  pbsTargets: readonly FleetTarget[],
  baseWarnings: readonly string[]
): { readonly collected: readonly FleetDiagnosticInput[]; readonly warnings: readonly string[] } {
  const collected: FleetDiagnosticInput[] = [];
  const warnings: string[] = [...baseWarnings];
  settled.forEach((res, idx) => {
    if (res.status === 'fulfilled') {
      collected.push(res.value);
      warnings.push(...(res.value.warnings ?? []));
      return;
    }
    warnings.push(formatPbsCorrelationFailure(pbsTargets[idx]?.id ?? 'pbs', res.reason));
  });
  return { collected, warnings };
}

function buildCorrelatedPbsSnapshot(
  baseSnapshot: FleetDiagnosticInput,
  collected: readonly FleetDiagnosticInput[],
  warnings: readonly string[]
): FleetDiagnosticInput {
  return {
    ...baseSnapshot,
    pbsDatastores: collected.flatMap((c) => c.pbsDatastores),
    backups: collected.flatMap((c) => c.backups),
    ...(warnings.length > 0 ? { warnings } : {}),
  };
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
  const settled = await Promise.allSettled(
    pbsTargets.map((t) => collectPbsFleetSnapshot(clientPool.getClient(t), nowMs))
  );
  const { collected, warnings } = mergeSettledPbsResults(
    settled,
    pbsTargets,
    baseSnapshot.warnings ?? []
  );
  return buildCorrelatedPbsSnapshot(baseSnapshot, collected, warnings);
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
  const nodesRes = await safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.nodes);
  const firstOnline = unwrapDataArray(nodesRes.payload).find(
    (n) => n.status === 'online' && toString(n.node) !== ''
  );
  if (firstOnline === undefined) {
    return [];
  }
  const aptRes = await safeProbeJson(
    client,
    PVE_COLLECTOR_ENDPOINTS.nodeAptVersions(toString(firstOnline.node))
  );
  const mapped = unwrapDataArray(aptRes.payload)
    .map(mapAptVersionRow)
    .filter((c): c is DetectedComponent => c !== null);
  return deduplicateComponents(mapped);
}

function resolveFallbackComponentName(kind: FleetTarget['kind']): FleetComponentName {
  if (kind === 'pbs') return 'proxmox-backup-server';
  if (kind === 'pdm') return 'proxmox-datacenter-manager';
  return 'pve-manager';
}

async function collectVersionFallback(
  client: ProxmoxRestClient,
  target: FleetTarget
): Promise<readonly DetectedComponent[]> {
  const res = await safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.version);
  const version = res.ok ? toString(unwrapDataObject(res.payload).version).trim() : '';
  if (version === '') {
    return [];
  }
  return [{ component: resolveFallbackComponentName(target.kind), version }];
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
  readonly offset?: number;
  readonly upid?: string;
}

async function discoverFirstPveNode(client: ProxmoxRestClient): Promise<string> {
  const nodesRes = await safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.nodes);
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
  return target.kind === 'pbs' || target.kind === 'pdm'
    ? 'localhost'
    : discoverFirstPveNode(client);
}

export async function collectLiveTaskLogs(
  client: ProxmoxRestClient,
  target: FleetTarget,
  query: TaskLogsQueryOptions = {}
): Promise<TaskLogsCollection> {
  const node = await resolveTaskNode(client, target, query);
  const { limit, offset } = normalizePagination(query.limit, query.offset);
  const base = PVE_COLLECTOR_ENDPOINTS.nodeTasks(node);
  const startParam = offset > 0 ? `&start=${offset}` : '';
  const tasksRes = await client.getJson(`${base}?limit=${limit}${startParam}`);
  const tasks = unwrapDataArray(tasksRes).map(
    (row) => redactUnknown(row) as Record<string, unknown>
  );
  if (query.upid === undefined || query.upid.trim() === '') {
    return { node, tasks };
  }
  const logRes = await client.getJson(
    `${base}/${encodeURIComponent(query.upid.trim())}/log?limit=${limit}${startParam}`
  );
  const upidLogs = unwrapDataArray(logRes)
    .map((line) => toString(line.t))
    .filter((line) => line.length > 0)
    .map((line) => redactUnknown(line) as string);
  return { node, tasks, upidLogs };
}
