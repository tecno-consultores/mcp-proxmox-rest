// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { FleetInventory, FleetTarget } from '../config/inventory.js';
import { redactString } from '../security/redactor.js';
import {
  buildGuestDriftBaseline,
  type GuestBlueprintKind,
  type GuestDependenciesSection,
  type GuestDriftBaseline,
  type LatestPbsSnapshotRef,
  type LiveGuestCaptureBundle,
  type PveVzdumpBackupRef,
} from '../services/guestBlueprint.js';
import { asRecord } from '../util/coerce.js';
import { PBS_COLLECTOR_ENDPOINTS, PVE_COLLECTOR_ENDPOINTS } from './collectorEndpoints.js';
import type { TargetClientPool } from './liveCollector.js';
import type { ProxmoxRestClient } from './restClient.js';

const MAX_IPSET_EXPANSIONS = 16;
const MAX_BACKUP_STORAGES_PER_NODE = 8;
const MS_PER_HOUR = 3_600_000;

interface SectionTracker {
  readonly captured: string[];
  readonly skipped: { readonly section: string; readonly reason: string }[];
  readonly warnings: string[];
}

interface GuestLocator {
  readonly node: string;
  readonly kind: GuestBlueprintKind;
  readonly vmid: number;
}

function asArray(payload: unknown): readonly Record<string, unknown>[] {
  const data = asRecord(payload).data;
  return Array.isArray(data) ? data.map((item) => asRecord(item)) : [];
}

function asScalarText(value: unknown): string {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  return '';
}

function formatSkipReason(err: unknown): string {
  const msg = err instanceof Error ? err.message : String(err);
  return redactString(msg).slice(0, 160);
}

async function safeGetObject(
  client: ProxmoxRestClient,
  apiPath: string,
  section: string,
  tracker: SectionTracker
): Promise<Record<string, unknown> | null> {
  try {
    const raw = await client.getJson(apiPath);
    tracker.captured.push(section);
    return asRecord(asRecord(raw).data);
  } catch (err) {
    const reason = formatSkipReason(err);
    tracker.skipped.push({ section, reason });
    tracker.warnings.push(`SKIPPED_${section.toUpperCase()}: ${reason}`);
    return null;
  }
}

async function safeGetArray(
  client: ProxmoxRestClient,
  apiPath: string,
  section: string,
  tracker: SectionTracker
): Promise<readonly Record<string, unknown>[]> {
  try {
    const raw = await client.getJson(apiPath);
    tracker.captured.push(section);
    return asArray(raw);
  } catch (err) {
    const reason = formatSkipReason(err);
    tracker.skipped.push({ section, reason });
    tracker.warnings.push(`SKIPPED_${section.toUpperCase()}: ${reason}`);
    return [];
  }
}

async function expandGuestIpsets(
  client: ProxmoxRestClient,
  guest: GuestLocator,
  ipsetList: readonly Record<string, unknown>[],
  tracker: SectionTracker
): Promise<readonly Record<string, unknown>[]> {
  const capped = ipsetList.slice(0, MAX_IPSET_EXPANSIONS);
  const out: Record<string, unknown>[] = [];
  for (const entry of capped) {
    const name = asScalarText(entry.name).trim();
    if (name === '') continue;
    const ep = PVE_COLLECTOR_ENDPOINTS.guestFirewallIpsetEntries(
      guest.node,
      guest.kind,
      guest.vmid,
      name
    );
    const members = await safeGetArray(client, ep, `firewall_ipset:${name}`, tracker);
    out.push({ ...entry, entries: members });
  }
  return out;
}

function matchHaResource(
  rows: readonly Record<string, unknown>[],
  kind: GuestBlueprintKind,
  vmid: number
): Record<string, unknown> | null {
  const prefix = kind === 'qemu' ? `vm:${vmid}` : `ct:${vmid}`;
  return rows.find((row) => row.sid === prefix) ?? null;
}

function filterReplicationForGuest(
  rows: readonly Record<string, unknown>[],
  vmid: number
): readonly Record<string, unknown>[] {
  return rows.filter((row) => Number(row.guest) === vmid);
}

function parseTokenSet(raw: unknown): ReadonlySet<string> {
  return new Set(
    asScalarText(raw)
      .split(/[\s,;]+/)
      .filter(Boolean)
  );
}

function isJobActiveOnNode(job: Record<string, unknown>, node: string): boolean {
  if (job.enabled === 0 || job.enabled === false) return false;
  const jobNode = asScalarText(job.node).trim();
  return jobNode === '' || jobNode === node;
}

function jobCoversVmid(job: Record<string, unknown>, node: string, vmid: number): boolean {
  if (!isJobActiveOnNode(job, node)) return false;
  const idStr = String(vmid);
  if (parseTokenSet(job.exclude).has(idStr)) return false;
  if (job.all === 1 || job.all === true) return true;
  return parseTokenSet(job.vmid).has(idStr);
}

function poolContainsVmid(pool: Record<string, unknown>, vmid: number): boolean {
  const members = Array.isArray(pool.members) ? pool.members : [];
  return members.some((m) => Number(asRecord(m).vmid) === vmid);
}

function filterPoolsForGuest(
  pools: readonly Record<string, unknown>[],
  vmid: number
): readonly string[] {
  return pools
    .filter((pool) => poolContainsVmid(pool, vmid))
    .map((pool) => asScalarText(pool.poolid))
    .filter((id) => id !== '');
}

function filterAclsForGuest(
  acls: readonly Record<string, unknown>[],
  vmid: number
): readonly Record<string, unknown>[] {
  const expected = `/vms/${vmid}`;
  return acls.filter((row) => row.path === expected);
}

function isActiveBackupStorage(entry: Record<string, unknown>): boolean {
  const active = entry.active === undefined || entry.active === 1 || entry.active === true;
  const content = asScalarText(entry.content).split(',');
  return active && content.includes('backup');
}

function computeAgeHours(nowMs: number, epochSec: number): number {
  const diff = nowMs - epochSec * 1000;
  return Math.max(0, Math.round((diff / MS_PER_HOUR) * 100) / 100);
}

function toFiniteNonNeg(raw: unknown): number {
  const n = Number(raw);
  return Number.isFinite(n) && n >= 0 ? n : 0;
}

function toVzdumpRef(
  storage: string,
  row: Record<string, unknown>,
  nowMs: number
): PveVzdumpBackupRef | null {
  const volid = asScalarText(row.volid);
  const ctimeSec = Number(row.ctime);
  if (volid === '' || !Number.isFinite(ctimeSec) || ctimeSec <= 0) {
    return null;
  }
  return {
    storage,
    volid,
    backup_time: new Date(ctimeSec * 1000).toISOString(),
    age_hours: computeAgeHours(nowMs, ctimeSec),
    size_bytes: toFiniteNonNeg(row.size),
    protected: row.protected === 1 || row.protected === true,
  };
}

function extractActiveBackupStorageNames(storages: readonly Record<string, unknown>[]): string[] {
  return storages
    .filter(isActiveBackupStorage)
    .map((s) => asScalarText(s.storage))
    .filter((s) => s !== '')
    .slice(0, MAX_BACKUP_STORAGES_PER_NODE);
}

async function collectVzdumpFromStorage(input: {
  readonly client: ProxmoxRestClient;
  readonly node: string;
  readonly store: string;
  readonly vmid: number;
  readonly nowMs: number;
  readonly tracker: SectionTracker;
}): Promise<readonly PveVzdumpBackupRef[]> {
  const ep = PVE_COLLECTOR_ENDPOINTS.nodeStorageBackupContent(input.node, input.store, input.vmid);
  const items = await safeGetArray(input.client, ep, `vzdump:${input.store}`, input.tracker);
  return items
    .map((item) => toVzdumpRef(input.store, item, input.nowMs))
    .filter((ref): ref is PveVzdumpBackupRef => ref !== null);
}

async function collectNodeVzdumpBackups(input: {
  readonly client: ProxmoxRestClient;
  readonly node: string;
  readonly vmid: number;
  readonly nowMs: number;
  readonly tracker: SectionTracker;
}): Promise<readonly PveVzdumpBackupRef[]> {
  const storages = await safeGetArray(
    input.client,
    PVE_COLLECTOR_ENDPOINTS.nodeStorage(input.node),
    'node_backup_storages',
    input.tracker
  );
  const names = extractActiveBackupStorageNames(storages);
  const backups: PveVzdumpBackupRef[] = [];
  for (const store of names) {
    const refs = await collectVzdumpFromStorage({ ...input, store });
    backups.push(...refs);
  }
  return backups;
}

function isValidPbsRowFields(bType: string, bId: string, bTimeSec: number): boolean {
  return bType !== '' && bId !== '' && Number.isFinite(bTimeSec) && bTimeSec > 0;
}

function toPbsSnapshotRef(input: {
  readonly pbsTarget: string;
  readonly store: string;
  readonly row: Record<string, unknown>;
  readonly nowMs: number;
}): LatestPbsSnapshotRef | null {
  const bType = asScalarText(input.row['backup-type']);
  const bId = asScalarText(input.row['backup-id']);
  const bTimeSec = Number(input.row['backup-time']);
  if (!isValidPbsRowFields(bType, bId, bTimeSec)) {
    return null;
  }
  const ns = asScalarText(input.row.ns);
  const verification = asRecord(input.row.verification);
  return {
    pbs_target: input.pbsTarget,
    datastore: input.store,
    ...(ns !== '' ? { namespace: ns } : {}),
    backup_id: `${bType}/${bId}`,
    backup_time: new Date(bTimeSec * 1000).toISOString(),
    age_hours: computeAgeHours(input.nowMs, bTimeSec),
    verified: verification.state === 'ok',
  };
}

function matchesGuestPbsRow(
  row: Record<string, unknown>,
  expectedType: string,
  expectedId: string
): boolean {
  return (
    asScalarText(row['backup-type']) === expectedType &&
    asScalarText(row['backup-id']) === expectedId
  );
}

async function collectPbsSnapshotsFromStore(input: {
  readonly pbsClient: ProxmoxRestClient;
  readonly pbsTargetId: string;
  readonly storeName: string;
  readonly expectedType: string;
  readonly expectedId: string;
  readonly nowMs: number;
  readonly tracker: SectionTracker;
}): Promise<readonly LatestPbsSnapshotRef[]> {
  const snaps = await safeGetArray(
    input.pbsClient,
    PBS_COLLECTOR_ENDPOINTS.datastoreSnapshots(input.storeName),
    `pbs_snapshots:${input.pbsTargetId}/${input.storeName}`,
    input.tracker
  );
  return snaps
    .filter((row) => matchesGuestPbsRow(row, input.expectedType, input.expectedId))
    .map((row) =>
      toPbsSnapshotRef({
        pbsTarget: input.pbsTargetId,
        store: input.storeName,
        row,
        nowMs: input.nowMs,
      })
    )
    .filter((ref): ref is LatestPbsSnapshotRef => ref !== null);
}

async function collectPbsSnapshotsForSingleTarget(input: {
  readonly pbsTarget: FleetTarget;
  readonly clientPool: TargetClientPool;
  readonly kind: GuestBlueprintKind;
  readonly vmid: number;
  readonly nowMs: number;
  readonly tracker: SectionTracker;
}): Promise<readonly LatestPbsSnapshotRef[]> {
  const pbsClient = input.clientPool.getClient(input.pbsTarget);
  const stores = await safeGetArray(
    pbsClient,
    PBS_COLLECTOR_ENDPOINTS.adminDatastore,
    `pbs_datastores:${input.pbsTarget.id}`,
    input.tracker
  );
  const storeNames = stores.map((s) => asScalarText(s.store)).filter((s) => s !== '');
  const expectedType = input.kind === 'qemu' ? 'vm' : 'ct';
  const expectedId = String(input.vmid);
  const out: LatestPbsSnapshotRef[] = [];
  for (const storeName of storeNames) {
    const refs = await collectPbsSnapshotsFromStore({
      pbsClient,
      pbsTargetId: input.pbsTarget.id,
      storeName,
      expectedType,
      expectedId,
      nowMs: input.nowMs,
      tracker: input.tracker,
    });
    out.push(...refs);
  }
  return out;
}

async function collectCorrelatedPbsForGuest(input: {
  readonly inventory: FleetInventory;
  readonly clientPool: TargetClientPool;
  readonly kind: GuestBlueprintKind;
  readonly vmid: number;
  readonly nowMs: number;
  readonly tracker: SectionTracker;
}): Promise<{
  readonly pbsConfigured: boolean;
  readonly snapshots: readonly LatestPbsSnapshotRef[];
}> {
  const pbsTargets = input.inventory.targets.filter((t) => t.kind === 'pbs');
  if (pbsTargets.length === 0) {
    return { pbsConfigured: false, snapshots: [] };
  }
  const snapshots: LatestPbsSnapshotRef[] = [];
  for (const pbsTarget of pbsTargets) {
    const list = await collectPbsSnapshotsForSingleTarget({
      pbsTarget,
      clientPool: input.clientPool,
      kind: input.kind,
      vmid: input.vmid,
      nowMs: input.nowMs,
      tracker: input.tracker,
    });
    snapshots.push(...list);
  }
  return { pbsConfigured: true, snapshots };
}

export interface CollectLiveGuestBlueprintInput {
  readonly target: FleetTarget;
  readonly inventory: FleetInventory;
  readonly clientPool: TargetClientPool;
  readonly node: string;
  readonly kind: GuestBlueprintKind;
  readonly vmid: number;
  readonly nowMs?: number;
}

async function collectGuestFirewall(
  client: ProxmoxRestClient,
  guest: GuestLocator,
  tracker: SectionTracker
) {
  const [options, rules, aliases, ipsetRaw] = await Promise.all([
    safeGetObject(
      client,
      PVE_COLLECTOR_ENDPOINTS.guestFirewallOptions(guest.node, guest.kind, guest.vmid),
      'firewall_options',
      tracker
    ),
    safeGetArray(
      client,
      PVE_COLLECTOR_ENDPOINTS.guestFirewallRules(guest.node, guest.kind, guest.vmid),
      'firewall_rules',
      tracker
    ),
    safeGetArray(
      client,
      PVE_COLLECTOR_ENDPOINTS.guestFirewallAliases(guest.node, guest.kind, guest.vmid),
      'firewall_aliases',
      tracker
    ),
    safeGetArray(
      client,
      PVE_COLLECTOR_ENDPOINTS.guestFirewallIpset(guest.node, guest.kind, guest.vmid),
      'firewall_ipset',
      tracker
    ),
  ]);
  const ipset = await expandGuestIpsets(client, guest, ipsetRaw, tracker);
  return { options, rules, aliases, ipset };
}

async function collectClusterAndNodeDeps(
  client: ProxmoxRestClient,
  guest: GuestLocator,
  tracker: SectionTracker
) {
  const [pending, statusCurrent, snapshots, haAll, replAll, backupAll, poolsAll, aclsAll] =
    await Promise.all([
      safeGetArray(
        client,
        PVE_COLLECTOR_ENDPOINTS.guestPending(guest.node, guest.kind, guest.vmid),
        'pending',
        tracker
      ),
      safeGetObject(
        client,
        PVE_COLLECTOR_ENDPOINTS.guestStatusCurrent(guest.node, guest.kind, guest.vmid),
        'status_current',
        tracker
      ),
      safeGetArray(
        client,
        PVE_COLLECTOR_ENDPOINTS.guestSnapshot(guest.node, guest.kind, guest.vmid),
        'local_snapshots',
        tracker
      ),
      safeGetArray(client, PVE_COLLECTOR_ENDPOINTS.clusterHaResources, 'ha_resources', tracker),
      safeGetArray(client, PVE_COLLECTOR_ENDPOINTS.clusterReplication, 'replication', tracker),
      safeGetArray(client, PVE_COLLECTOR_ENDPOINTS.clusterBackup, 'backup_jobs', tracker),
      safeGetArray(client, PVE_COLLECTOR_ENDPOINTS.pools, 'pools', tracker),
      safeGetArray(client, PVE_COLLECTOR_ENDPOINTS.accessAcl, 'acls', tracker),
    ]);
  const matchingBackupJobs = backupAll.filter((j) => jobCoversVmid(j, guest.node, guest.vmid));
  return {
    statusCurrent,
    matchingBackupJobs,
    dependenciesPartial: {
      ha: matchHaResource(haAll, guest.kind, guest.vmid),
      replication: filterReplicationForGuest(replAll, guest.vmid),
      backup_jobs: matchingBackupJobs,
      pools: filterPoolsForGuest(poolsAll, guest.vmid),
      acls: filterAclsForGuest(aclsAll, guest.vmid),
      local_snapshots: snapshots,
      pending_changes: pending,
    },
  };
}

function formatBackupJobLabel(job: Record<string, unknown>): string {
  const id = asScalarText(job.id);
  if (id !== '') return id;
  const storage = asScalarText(job.storage);
  return storage !== '' ? storage : 'job';
}

export async function collectLiveGuestBlueprintData(
  input: CollectLiveGuestBlueprintInput
): Promise<LiveGuestCaptureBundle> {
  const client = input.clientPool.getClient(input.target);
  const nowMs = input.nowMs ?? Date.now();
  const tracker: SectionTracker = { captured: [], skipped: [], warnings: [] };
  const rawConfigRes = await client.getJson(
    PVE_COLLECTOR_ENDPOINTS.guestConfig(input.node, input.kind, input.vmid)
  );
  const rawConfig = asRecord(asRecord(rawConfigRes).data);
  tracker.captured.push('config');
  const guest: GuestLocator = { node: input.node, kind: input.kind, vmid: input.vmid };
  const [firewall, clusterDeps, vzdumpBackups, pbsResult] = await Promise.all([
    collectGuestFirewall(client, guest, tracker),
    collectClusterAndNodeDeps(client, guest, tracker),
    collectNodeVzdumpBackups({ client, node: input.node, vmid: input.vmid, nowMs, tracker }),
    collectCorrelatedPbsForGuest({
      inventory: input.inventory,
      clientPool: input.clientPool,
      kind: input.kind,
      vmid: input.vmid,
      nowMs,
      tracker,
    }),
  ]);
  const dependencies: GuestDependenciesSection = {
    firewall,
    ...clusterDeps.dependenciesPartial,
  };
  return {
    targetId: input.target.id,
    node: input.node,
    kind: input.kind,
    vmid: input.vmid,
    rawConfig,
    statusCurrent: clusterDeps.statusCurrent,
    dependencies,
    pbsConfigured: pbsResult.pbsConfigured,
    pbsSnapshots: pbsResult.snapshots,
    pveVzdumpBackups: vzdumpBackups,
    matchingBackupJobs: clusterDeps.matchingBackupJobs.map(formatBackupJobLabel),
    collectionStatus: { captured_sections: tracker.captured, skipped_sections: tracker.skipped },
    warnings: tracker.warnings,
  };
}

export async function collectLiveGuestDriftBaseline(
  client: ProxmoxRestClient,
  guest: GuestLocator
): Promise<GuestDriftBaseline> {
  const tracker: SectionTracker = { captured: [], skipped: [], warnings: [] };
  const rawConfig = asRecord(
    asRecord(
      await client.getJson(PVE_COLLECTOR_ENDPOINTS.guestConfig(guest.node, guest.kind, guest.vmid))
    ).data
  );
  const [fwOpts, fwRules, haAll] = await Promise.all([
    safeGetObject(
      client,
      PVE_COLLECTOR_ENDPOINTS.guestFirewallOptions(guest.node, guest.kind, guest.vmid),
      'firewall_options',
      tracker
    ),
    safeGetArray(
      client,
      PVE_COLLECTOR_ENDPOINTS.guestFirewallRules(guest.node, guest.kind, guest.vmid),
      'firewall_rules',
      tracker
    ),
    safeGetArray(client, PVE_COLLECTOR_ENDPOINTS.clusterHaResources, 'ha_resources', tracker),
  ]);
  return buildGuestDriftBaseline({
    kind: guest.kind,
    rawConfig,
    firewallOptions: fwOpts,
    firewallRules: fwRules,
    ha: matchHaResource(haAll, guest.kind, guest.vmid),
  });
}
