// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { FleetTarget } from '../config/inventory.js';
import { ProxmoxSecurityError } from '../security/errors.js';
import { CIS_30_DIRECTIVES, type CisEvaluationInput } from '../services/cisAudit.js';
import {
  isOpenIngressFirewallRuleForPort,
  type FirewallRuleSummary,
} from '../services/diagnostics.js';
import {
  asRecord,
  toNumber as toNum,
  toStringValue as toStr,
  unwrapDataArray as unwrapArray,
  unwrapDataObject as unwrapObject,
} from '../util/coerce.js';
import { PBS_COLLECTOR_ENDPOINTS, PVE_COLLECTOR_ENDPOINTS } from './collectorEndpoints.js';
import type { ProxmoxRestClient } from './restClient.js';

export interface SafeGetResult {
  readonly ok: boolean;
  readonly forbidden: boolean;
  readonly circuitOpen: boolean;
  readonly error?: unknown;
  readonly payload: unknown;
}

const DAY_MS = 86_400_000;
const SEVEN_DAYS_MS = 7 * DAY_MS;
const THIRTY_DAYS_MS = 30 * DAY_MS;
const MAX_GUEST_CONFIG_PROBES = 50;
const MAX_PBS_STORE_PROBES = 5;
const MAX_NODE_AUDIT_CONCURRENCY = 5;

const HEALTHY_SMART_STATES: ReadonlySet<string> = new Set(['PASSED', 'OK', 'UNKNOWN']);
const PBS_MANIFEST_SIGN_ONLY_FILES: ReadonlySet<string> = new Set([
  'index.json.blob',
  'client.log.blob',
]);
const PVE_NA_DIRECTIVES: readonly string[] = Object.freeze([
  'PBS-BAK-02',
  'PBS-BAK-03',
  'PBS-BAK-04',
  'PBS-BAK-05',
]);
const PBS_NA_DIRECTIVES: readonly string[] = Object.freeze(
  CIS_30_DIRECTIVES.filter((d) => d.domain !== 'PBS-BAK').map((d) => d.id)
);
const ALL_CIS_DIRECTIVES: readonly string[] = Object.freeze(CIS_30_DIRECTIVES.map((d) => d.id));

function classifyProbeError(err: unknown): SafeGetResult {
  if (err instanceof ProxmoxSecurityError && err.code === 'CIRCUIT_OPEN') {
    return { ok: false, forbidden: false, circuitOpen: true, error: err, payload: null };
  }
  const msg = err instanceof Error ? err.message : String(err);
  return {
    ok: false,
    forbidden: msg.includes('HTTP 403'),
    circuitOpen: false,
    error: err,
    payload: null,
  };
}

export async function safeProbeJson(
  client: ProxmoxRestClient,
  apiPath: string
): Promise<SafeGetResult> {
  try {
    return {
      ok: true,
      forbidden: false,
      circuitOpen: false,
      payload: await client.getJson(apiPath),
    };
  } catch (err) {
    return classifyProbeError(err);
  }
}

async function runBatched<T, R>(
  items: readonly T[],
  concurrency: number,
  fn: (item: T) => Promise<R>
): Promise<R[]> {
  const results: R[] = [];
  for (let i = 0; i < items.length; i += concurrency) {
    const chunk = items.slice(i, i + concurrency);
    results.push(...(await Promise.all(chunk.map(fn))));
  }
  return results;
}

interface ProbeErrorSets {
  readonly forbidden: Set<string>;
  readonly circuitOpen: Set<string>;
}

function recordProbeIssue(res: SafeGetResult, key: string, sets: ProbeErrorSets): void {
  if (res.circuitOpen) {
    sets.circuitOpen.add(key);
  } else if (res.forbidden) {
    sets.forbidden.add(key);
  }
}

function recordListIssues(
  results: readonly SafeGetResult[],
  key: string,
  sets: ProbeErrorSets
): void {
  for (const res of results) {
    recordProbeIssue(res, key, sets);
  }
}

function setCheck(
  checks: Map<string, boolean>,
  id: string,
  res: SafeGetResult,
  evalFn: (payload: unknown) => boolean
): void {
  if (res.ok) {
    checks.set(id, evalFn(res.payload));
  }
}

function toFirewallRuleSummary(raw: Record<string, unknown>): FirewallRuleSummary {
  const actionRaw = toStr(raw.action, 'DROP').toUpperCase();
  const action = actionRaw === 'ACCEPT' || actionRaw === 'REJECT' ? actionRaw : 'DROP';
  const macro = toStr(raw.macro);
  return {
    scope: 'datacenter',
    enabled: raw.enable !== 0,
    direction: toStr(raw.type).toLowerCase() === 'out' ? 'out' : 'in',
    action,
    source: toStr(raw.source, '0.0.0.0/0'),
    dport: toStr(raw.dport),
    ...(macro !== '' ? { macro } : {}),
  };
}

function isRuleOpenPort(raw: Record<string, unknown>, port: number): boolean {
  return isOpenIngressFirewallRuleForPort(toFirewallRuleSummary(raw), port);
}

function evaluateTokenSecurity(
  users: readonly Record<string, unknown>[],
  nowMs: number
): { readonly noRootToken: boolean; readonly allPrivsep: boolean; readonly noExpiring: boolean } {
  const tokens = users.flatMap((u) => {
    const userid = toStr(u.userid);
    const list = Array.isArray(u.tokens) ? u.tokens.map(asRecord) : [];
    return list.map((t) => ({ userid, token: t }));
  });
  const noRootToken = !tokens.some((t) => t.userid === 'root@pam');
  const allPrivsep = tokens.every((t) => t.token.privsep !== 0);
  const noExpiring = tokens.every((t) => {
    const exp = toNum(t.token.expire, 0);
    return exp === 0 || exp * 1000 - nowMs > THIRTY_DAYS_MS;
  });
  return { noRootToken, allPrivsep, noExpiring };
}

function isActiveExpiredUser(user: Record<string, unknown>, nowMs: number): boolean {
  if (user.enable === 0) {
    return false;
  }
  const exp = toNum(user.expire, 0);
  return exp > 0 && exp * 1000 < nowMs;
}

function isTfaEntryEnabled(entry: Record<string, unknown>): boolean {
  return entry.enable !== false && entry.enable !== 0;
}

function userHasActiveTfa(rawUser: Record<string, unknown>): boolean {
  if (Array.isArray(rawUser.entries)) {
    return rawUser.entries.map(asRecord).some(isTfaEntryEnabled);
  }
  return isTfaEntryEnabled(rawUser);
}

function evaluateTfaCoverage(tfaPayload: unknown): boolean {
  const entries = unwrapArray(tfaPayload);
  const activeUsers = entries.filter(userHasActiveTfa);
  if (activeUsers.length === 0) {
    return false;
  }
  const hasRootEntry = entries.some((e) => toStr(e.userid) === 'root@pam');
  if (hasRootEntry) {
    return activeUsers.some((e) => toStr(e.userid) === 'root@pam');
  }
  return true;
}

function isExternalNotificationTarget(target: Record<string, unknown>): boolean {
  if (target.disable === true || target.disable === 1) {
    return false;
  }
  const name = toStr(target.name).trim().toLowerCase();
  const origin = toStr(target.origin).trim().toLowerCase();
  return name !== 'mail-to-root' && origin !== 'builtin';
}

function hasClusterAuditOption(optsRes: SafeGetResult): boolean {
  const o = unwrapObject(optsRes.payload);
  return toStr(o.syslog) !== '' || toStr(o.email_from) !== '';
}

function hasActiveNotificationOrSyslog(
  optsRes: SafeGetResult,
  notifRes: SafeGetResult
): boolean | undefined {
  if (notifRes.ok && unwrapArray(notifRes.payload).some(isExternalNotificationTarget)) {
    return true;
  }
  return optsRes.ok || notifRes.ok ? hasClusterAuditOption(optsRes) : undefined;
}

function evaluateSecurityDirectives(
  checks: Map<string, boolean>,
  res: Readonly<Record<string, SafeGetResult>>,
  nowMs: number
): void {
  const users = res.users!;
  if (users.ok) {
    const list = unwrapArray(users.payload);
    const tok = evaluateTokenSecurity(list, nowMs);
    checks.set('PVE-SEC-01', tok.noRootToken);
    checks.set('PVE-SEC-02', tok.allPrivsep);
    checks.set('PVE-SEC-11', tok.noExpiring);
    checks.set('PVE-SEC-12', !list.some((u) => isActiveExpiredUser(u, nowMs)));
  }
  setCheck(checks, 'PVE-SEC-03', res.tfa!, evaluateTfaCoverage);
  setCheck(checks, 'PVE-SEC-04', res.fwOpt!, (p) => {
    const o = unwrapObject(p);
    return o.enable === 1 && toStr(o.policy_in, 'DROP').toUpperCase() === 'DROP';
  });
  setCheck(checks, 'PVE-SEC-05', res.fwRules!, (p) =>
    unwrapArray(p).every((r) => !isRuleOpenPort(r, 8006))
  );
  setCheck(checks, 'PVE-SEC-06', res.fwRules!, (p) =>
    unwrapArray(p).every((r) => !isRuleOpenPort(r, 22))
  );
  setCheck(checks, 'PVE-SEC-10', res.acl!, (p) =>
    unwrapArray(p).every((a) => !(toStr(a.path) === '/' && toStr(a.roleid) === 'Administrator'))
  );
  const sec15 = hasActiveNotificationOrSyslog(res.opts!, res.notif!);
  if (sec15 !== undefined) {
    checks.set('PVE-SEC-15', sec15);
  }
}

interface GuestRef {
  readonly node: string;
  readonly kind: 'qemu' | 'lxc';
  readonly vmid: number;
}

function isTemplateResource(r: Record<string, unknown>): boolean {
  return r.template === 1 || r.template === '1';
}

function extractAllGuestRefs(resources: readonly Record<string, unknown>[]): readonly GuestRef[] {
  return resources
    .filter(
      (r) =>
        (r.type === 'qemu' || r.type === 'lxc') && !isTemplateResource(r) && toNum(r.vmid, 0) > 0
    )
    .map((r) => ({
      node: toStr(r.node),
      kind: r.type === 'lxc' ? ('lxc' as const) : ('qemu' as const),
      vmid: toNum(r.vmid, 0),
    }))
    .filter((g) => g.node !== '');
}

interface GuestProbesResult {
  readonly totalGuests: number;
  readonly sampledGuests: number;
  readonly lxcConfigs: readonly SafeGetResult[];
  readonly guestFwOptions: readonly SafeGetResult[];
  readonly guestSnapshots: readonly SafeGetResult[];
}

async function probeGuestSecurityConfigs(
  client: ProxmoxRestClient,
  resourcesRes: SafeGetResult
): Promise<GuestProbesResult> {
  if (!resourcesRes.ok) {
    return {
      totalGuests: 0,
      sampledGuests: 0,
      lxcConfigs: [],
      guestFwOptions: [],
      guestSnapshots: [],
    };
  }
  const allGuests = extractAllGuestRefs(unwrapArray(resourcesRes.payload));
  const guests = allGuests.slice(0, MAX_GUEST_CONFIG_PROBES);
  const lxcs = guests.filter((g) => g.kind === 'lxc');
  const [lxcConfigs, guestFwOptions, guestSnapshots] = await Promise.all([
    runBatched(lxcs, MAX_NODE_AUDIT_CONCURRENCY, (g) =>
      safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.guestConfig(g.node, 'lxc', g.vmid))
    ),
    runBatched(guests, MAX_NODE_AUDIT_CONCURRENCY, (g) =>
      safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.guestFirewallOptions(g.node, g.kind, g.vmid))
    ),
    runBatched(guests, MAX_NODE_AUDIT_CONCURRENCY, (g) =>
      safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.guestSnapshot(g.node, g.kind, g.vmid))
    ),
  ]);
  return {
    totalGuests: allGuests.length,
    sampledGuests: guests.length,
    lxcConfigs,
    guestFwOptions,
    guestSnapshots,
  };
}

function evaluateLxcChecks(
  checks: Map<string, boolean>,
  lxcConfigs: readonly SafeGetResult[],
  sets: ProbeErrorSets
): void {
  recordListIssues(lxcConfigs, 'workloads_lxc', sets);
  if (lxcConfigs.some((r) => r.forbidden || r.circuitOpen)) {
    return;
  }
  const okLxcs = lxcConfigs.filter((r) => r.ok).map((r) => unwrapObject(r.payload));
  if (lxcConfigs.length > 0 && okLxcs.length === 0) {
    return;
  }
  checks.set(
    'PVE-SEC-08',
    okLxcs.every((cfg) => cfg.unprivileged === 1 || cfg.unprivileged === '1')
  );
  checks.set(
    'PVE-SEC-09',
    okLxcs.every((cfg) => !toStr(cfg.features).includes('nesting=1'))
  );
}

function evaluateGuestFirewallCheck(
  checks: Map<string, boolean>,
  guestFwOptions: readonly SafeGetResult[],
  sets: ProbeErrorSets
): void {
  recordListIssues(guestFwOptions, 'firewall_rules', sets);
  if (guestFwOptions.some((r) => r.forbidden || r.circuitOpen)) {
    return;
  }
  const okFws = guestFwOptions.filter((r) => r.ok).map((r) => unwrapObject(r.payload));
  if (guestFwOptions.length > 0 && okFws.length === 0) {
    return;
  }
  checks.set(
    'PVE-SEC-13',
    okFws.every((fw) => fw.enable === 1)
  );
}

function evaluateGuestSecurityDirectives(
  checks: Map<string, boolean>,
  resourcesRes: SafeGetResult,
  guestProbes: GuestProbesResult,
  sets: ProbeErrorSets
): void {
  if (!resourcesRes.ok) {
    return;
  }
  evaluateLxcChecks(checks, guestProbes.lxcConfigs, sets);
  evaluateGuestFirewallCheck(checks, guestProbes.guestFwOptions, sets);
}

interface PerNodeAuditBundle {
  readonly certs: readonly SafeGetResult[];
  readonly apt: readonly SafeGetResult[];
  readonly net: readonly SafeGetResult[];
  readonly ceph: readonly SafeGetResult[];
  readonly zfs: readonly SafeGetResult[];
  readonly disks: readonly SafeGetResult[];
}

function resolveOnlineNodes(nodesRes: SafeGetResult): readonly string[] {
  const nodes = unwrapArray(nodesRes.payload);
  const online = nodes
    .filter((n) => n.status === 'online')
    .map((n) => toStr(n.node))
    .filter((n) => n !== '');
  if (online.length > 0) {
    return online;
  }
  const fallback = toStr(nodes[0]?.node, 'pve1');
  return [fallback];
}

async function probeAllNodes(
  client: ProxmoxRestClient,
  nodeNames: readonly string[]
): Promise<PerNodeAuditBundle> {
  const perNode = await runBatched(nodeNames, MAX_NODE_AUDIT_CONCURRENCY, async (node) => {
    const [certs, apt, net, ceph, zfs, disks] = await Promise.all([
      safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.nodeCertificatesInfo(node)),
      safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.nodeAptUpdate(node)),
      safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.nodeNetwork(node)),
      safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.nodeCephStatus(node)),
      safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.nodeDisksZfs(node)),
      safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.nodeDisksList(node)),
    ]);
    return { certs, apt, net, ceph, zfs, disks };
  });
  return {
    certs: perNode.map((n) => n.certs),
    apt: perNode.map((n) => n.apt),
    net: perNode.map((n) => n.net),
    ceph: perNode.map((n) => n.ceph),
    zfs: perNode.map((n) => n.zfs),
    disks: perNode.map((n) => n.disks),
  };
}

function evaluateNodeSecurityDirectives(
  checks: Map<string, boolean>,
  nodeBundle: PerNodeAuditBundle,
  nowMs: number
): void {
  const okCerts = nodeBundle.certs.filter((r) => r.ok);
  if (okCerts.length > 0 && okCerts.length === nodeBundle.certs.length) {
    checks.set(
      'PVE-SEC-07',
      okCerts.every((r) => {
        const certs = unwrapArray(r.payload);
        return (
          certs.length > 0 &&
          certs.every((c) => toNum(c.notafter, 0) * 1000 - nowMs > THIRTY_DAYS_MS)
        );
      })
    );
  }
  const okApt = nodeBundle.apt.filter((r) => r.ok);
  if (okApt.length > 0 && okApt.length === nodeBundle.apt.length) {
    checks.set(
      'PVE-SEC-14',
      okApt.every((r) => unwrapArray(r.payload).length === 0)
    );
  }
}

function hasRedundantCorosyncRings(
  clusterNodesRes: SafeGetResult,
  netResults: readonly SafeGetResult[]
): boolean | undefined {
  if (clusterNodesRes.ok) {
    const corosyncNodes = unwrapArray(clusterNodesRes.payload);
    if (corosyncNodes.length > 0) {
      return corosyncNodes.every(
        (n) => toStr(n.ring0_addr).trim() !== '' && toStr(n.ring1_addr).trim() !== ''
      );
    }
  }
  const okNet = netResults.filter((r) => r.ok);
  if (okNet.length > 0) {
    return okNet.every((r) => unwrapArray(r.payload).length >= 2);
  }
  return undefined;
}

function evaluateHaDirectives(
  checks: Map<string, boolean>,
  res: Readonly<Record<string, SafeGetResult>>,
  nodeBundle: PerNodeAuditBundle
): void {
  const cluster = res.cluster!;
  if (cluster.ok) {
    const entries = unwrapArray(cluster.payload);
    const meta = entries.find((e) => e.type === 'cluster');
    const nodes = entries.filter((e) => e.type === 'node');
    checks.set('PVE-HA-01', meta ? meta.quorate === 1 : nodes.length > 0);
    checks.set('PVE-HA-02', nodes.length === 0 || nodes.length % 2 === 1);
  }
  setCheck(checks, 'PVE-HA-03', res.nodes!, (p) => {
    const online = unwrapArray(p).filter((n) => n.status === 'online');
    const total = online.reduce((s, n) => s + toNum(n.maxmem, 0), 0);
    const used = online.reduce((s, n) => s + toNum(n.mem, 0), 0);
    const maxNode = online.reduce((m, n) => Math.max(m, toNum(n.maxmem, 0)), 0);
    return online.length >= 2 && total - maxNode >= used;
  });
  const ha04 = hasRedundantCorosyncRings(res.clusterNodes!, nodeBundle.net);
  if (ha04 !== undefined) {
    checks.set('PVE-HA-04', ha04);
  }
  setCheck(checks, 'PVE-HA-05', res.ha!, (p) =>
    unwrapArray(p).every((r) => !['error', 'fence'].includes(toStr(r.state).toLowerCase()))
  );
}

function evaluateCephDirective(
  checks: Map<string, boolean>,
  cephResults: readonly SafeGetResult[],
  naList: string[]
): void {
  if (cephResults.some((r) => r.forbidden || r.circuitOpen)) {
    return;
  }
  const statuses = cephResults
    .filter((r) => r.ok)
    .map((r) => toStr(asRecord(unwrapObject(r.payload).health).status).trim())
    .filter((s) => s !== '');
  if (statuses.length === 0) {
    naList.push('PVE-STOR-01');
    return;
  }
  checks.set(
    'PVE-STOR-01',
    statuses.every((s) => s === 'HEALTH_OK')
  );
}

function hasStaleGuestSnapshot(snapResults: readonly SafeGetResult[], nowMs: number): boolean {
  for (const res of snapResults) {
    if (!res.ok) continue;
    const stale = unwrapArray(res.payload).some((s) => {
      const name = toStr(s.name);
      const snapMs = toNum(s.snaptime, 0) * 1000;
      return name !== '' && name !== 'current' && snapMs > 0 && nowMs - snapMs > SEVEN_DAYS_MS;
    });
    if (stale) return true;
  }
  return false;
}

function hasOrphanDisks(diskResults: readonly SafeGetResult[]): boolean {
  return diskResults
    .filter((r) => r.ok)
    .flatMap((r) => unwrapArray(r.payload))
    .some((d) => {
      const used = toStr(d.used).trim().toLowerCase();
      return used === '' || used === 'unused';
    });
}

function isStorageSnapshotTelemetryComplete(
  guestSnapshots: readonly SafeGetResult[],
  disks: readonly SafeGetResult[]
): boolean {
  return guestSnapshots.every((r) => r.ok) && disks.every((r) => r.ok);
}

function evaluateStorageSnapshotsDirective(
  checks: Map<string, boolean>,
  input: {
    readonly resourcesRes: SafeGetResult;
    readonly nodeBundle: PerNodeAuditBundle;
    readonly guestProbes: GuestProbesResult;
    readonly nowMs: number;
  }
): void {
  if (
    !input.resourcesRes.ok ||
    !isStorageSnapshotTelemetryComplete(input.guestProbes.guestSnapshots, input.nodeBundle.disks)
  ) {
    return;
  }
  setCheck(checks, 'PVE-STOR-05', input.resourcesRes, (p) => {
    const noLocks = unwrapArray(p).every((r) => toStr(r.lock) === '');
    const noStaleSnaps = !hasStaleGuestSnapshot(input.guestProbes.guestSnapshots, input.nowMs);
    const noOrphans = !hasOrphanDisks(input.nodeBundle.disks);
    return noLocks && noStaleSnaps && noOrphans;
  });
}

function evaluateNodeDiskDirectives(
  checks: Map<string, boolean>,
  nodeBundle: PerNodeAuditBundle
): void {
  const okZfs = nodeBundle.zfs.filter((r) => r.ok);
  if (okZfs.length > 0 && okZfs.length === nodeBundle.zfs.length) {
    checks.set(
      'PVE-STOR-02',
      okZfs.every((r) =>
        unwrapArray(r.payload).every((z) => toStr(z.health, 'ONLINE').toUpperCase() === 'ONLINE')
      )
    );
  }
  const okDisks = nodeBundle.disks.filter((r) => r.ok);
  if (okDisks.length > 0 && okDisks.length === nodeBundle.disks.length) {
    checks.set(
      'PVE-STOR-03',
      okDisks.every((r) =>
        unwrapArray(r.payload).every((d) =>
          HEALTHY_SMART_STATES.has(toStr(d.health, 'PASSED').toUpperCase())
        )
      )
    );
  }
}

function evaluateStorageDirectives(
  checks: Map<string, boolean>,
  res: Readonly<Record<string, SafeGetResult>>,
  nodeBundle: PerNodeAuditBundle,
  extras: {
    readonly guestProbes: GuestProbesResult;
    readonly nowMs: number;
    readonly naList: string[];
  }
): void {
  evaluateCephDirective(checks, nodeBundle.ceph, extras.naList);
  evaluateNodeDiskDirectives(checks, nodeBundle);
  setCheck(checks, 'PVE-STOR-04', res.resources!, (p) =>
    unwrapArray(p)
      .filter((r) => r.type === 'storage')
      .every((s) => toNum(s.disk, 0) / Math.max(1, toNum(s.maxdisk, 1)) < 0.85)
  );
  evaluateStorageSnapshotsDirective(checks, {
    resourcesRes: res.resources!,
    nodeBundle,
    guestProbes: extras.guestProbes,
    nowMs: extras.nowMs,
  });
  setCheck(checks, 'PBS-BAK-01', res.notBackedUp!, (p) => unwrapArray(p).length === 0);
}

function recordPveIssues(
  res: Readonly<Record<string, SafeGetResult>>,
  nodeBundle: PerNodeAuditBundle,
  sets: ProbeErrorSets
): void {
  const scalarPairs: readonly [string, string][] = [
    ['users', 'access_tokens'],
    ['users', 'access_users'],
    ['tfa', 'access_tfa'],
    ['acl', 'access_acl'],
    ['fwOpt', 'firewall_options'],
    ['fwRules', 'firewall_rules'],
    ['opts', 'cluster_options'],
    ['notif', 'cluster_options'],
    ['cluster', 'cluster_status'],
    ['nodes', 'cluster_nodes'],
    ['ha', 'ha_status'],
    ['clusterNodes', 'cluster_network'],
    ['resources', 'workloads_lxc'],
    ['resources', 'storage_usage'],
    ['resources', 'storage_snapshots'],
    ['notBackedUp', 'pbs_coverage'],
  ];
  for (const [resKey, endpointKey] of scalarPairs) {
    recordProbeIssue(res[resKey]!, endpointKey, sets);
  }
  recordListIssues(nodeBundle.net, 'cluster_network', sets);
  recordListIssues(nodeBundle.certs, 'node_certs', sets);
  recordListIssues(nodeBundle.apt, 'node_apt', sets);
  recordListIssues(nodeBundle.ceph, 'storage_ceph', sets);
  recordListIssues(nodeBundle.zfs, 'storage_zfs', sets);
  recordListIssues(nodeBundle.disks, 'storage_smart', sets);
  recordListIssues(nodeBundle.disks, 'storage_snapshots', sets);
}

function buildSamplingMetadata(
  guestProbes: GuestProbesResult
): Record<string, unknown> | undefined {
  if (guestProbes.totalGuests <= MAX_GUEST_CONFIG_PROBES) {
    return undefined;
  }
  return {
    truncated: true,
    sampledCount: guestProbes.sampledGuests,
    totalCount: guestProbes.totalGuests,
  };
}

export async function collectPveCisFull(
  client: ProxmoxRestClient,
  nowMs = Date.now()
): Promise<CisEvaluationInput> {
  const [
    users,
    tfa,
    acl,
    fwOpt,
    fwRules,
    opts,
    cluster,
    nodes,
    ha,
    resources,
    clusterNodes,
    notBackedUp,
    notif,
  ] = await Promise.all([
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.accessUsersFull),
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.accessTfa),
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.accessAcl),
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.clusterFirewallOptions),
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.clusterFirewallRules),
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.clusterOptions),
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.clusterStatus),
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.nodes),
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.clusterHaCurrent),
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.clusterResources),
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.clusterConfigNodes),
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.clusterNotBackedUp),
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.clusterNotificationTargets),
  ]);
  const nodeNames = resolveOnlineNodes(nodes);
  const [nodeBundle, guestProbes] = await Promise.all([
    probeAllNodes(client, nodeNames),
    probeGuestSecurityConfigs(client, resources),
  ]);
  const all = {
    users,
    tfa,
    acl,
    fwOpt,
    fwRules,
    opts,
    cluster,
    nodes,
    ha,
    resources,
    clusterNodes,
    notBackedUp,
    notif,
  };
  const checks = new Map<string, boolean>();
  const sets: ProbeErrorSets = { forbidden: new Set<string>(), circuitOpen: new Set<string>() };
  const naList = [...PVE_NA_DIRECTIVES];
  recordPveIssues(all, nodeBundle, sets);
  recordListIssues(guestProbes.guestSnapshots, 'storage_snapshots', sets);
  evaluateSecurityDirectives(checks, all, nowMs);
  evaluateGuestSecurityDirectives(checks, resources, guestProbes, sets);
  evaluateNodeSecurityDirectives(checks, nodeBundle, nowMs);
  evaluateHaDirectives(checks, all, nodeBundle);
  evaluateStorageDirectives(checks, all, nodeBundle, { guestProbes, nowMs, naList });
  const metadata = buildSamplingMetadata(guestProbes);
  return {
    checks: Object.fromEntries(checks),
    forbiddenEndpoints: [...sets.forbidden],
    ...(sets.circuitOpen.size > 0 ? { circuitOpenEndpoints: [...sets.circuitOpen] } : {}),
    notApplicableDirectives: naList,
    ...(metadata !== undefined ? { metadata } : {}),
  };
}

function isVerifyJobHealthy(job: Record<string, unknown>, nowMs: number): boolean {
  const state = toStr(job['last-run-state']).toUpperCase();
  if (state !== '' && state !== 'OK' && !state.startsWith('WARNINGS')) {
    return false;
  }
  const lastEnd = toNum(job['last-run-endtime'], 0);
  return lastEnd > 0 && nowMs - lastEnd * 1000 <= SEVEN_DAYS_MS;
}

function isSnapshotDataFileEncrypted(file: Record<string, unknown>): boolean {
  const mode = toStr(file['crypt-mode']).toLowerCase();
  const filename = toStr(file.filename).toLowerCase();
  if (mode === 'sign-only' && PBS_MANIFEST_SIGN_ONLY_FILES.has(filename)) {
    return true;
  }
  return mode === 'encrypt';
}

function isSnapshotEncrypted(snap: Record<string, unknown>): boolean {
  const files = Array.isArray(snap.files) ? snap.files.map(asRecord) : [];
  if (files.length > 0) {
    const hasEncryptedPayload = files.some(
      (f) => toStr(f['crypt-mode']).toLowerCase() === 'encrypt'
    );
    return hasEncryptedPayload && files.every(isSnapshotDataFileEncrypted);
  }
  return toStr(snap['crypt-mode']).toLowerCase() === 'encrypt';
}

function extractPbsStoreNames(dsPayload: unknown): readonly string[] {
  return unwrapArray(dsPayload)
    .map((entry) => toStr(entry.store, toStr(entry.name)))
    .filter((name) => name !== '')
    .slice(0, MAX_PBS_STORE_PROBES);
}

function pickBestProbe(primary: SafeGetResult, fallback: SafeGetResult): SafeGetResult {
  return primary.ok ? primary : fallback;
}

async function probeStoreSnapshotsAcrossNamespaces(
  client: ProxmoxRestClient,
  store: string
): Promise<readonly SafeGetResult[]> {
  const rootPath = PBS_COLLECTOR_ENDPOINTS.datastoreSnapshots(store);
  const nsPath = PBS_COLLECTOR_ENDPOINTS.datastoreNamespace(store);
  const [rootRes, nsRes] = await Promise.all([
    safeProbeJson(client, rootPath),
    safeProbeJson(client, nsPath),
  ]);
  const namespaces = nsRes.ok
    ? unwrapArray(nsRes.payload)
        .map((n) => toStr(n.ns).trim())
        .filter((ns) => ns !== '')
        .slice(0, 10)
    : [];
  const nsSnaps = await Promise.all(
    namespaces.map((ns) => safeProbeJson(client, `${rootPath}?ns=${encodeURIComponent(ns)}`))
  );
  return nsRes.forbidden || nsRes.circuitOpen
    ? [rootRes, nsRes, ...nsSnaps]
    : [rootRes, ...nsSnaps];
}

function evaluatePbsEncryption(
  checks: Map<string, boolean>,
  snapResults: readonly SafeGetResult[],
  sets: ProbeErrorSets
): void {
  recordListIssues(snapResults, 'pbs_encryption', sets);
  if (snapResults.some((r) => r.forbidden || r.circuitOpen)) {
    return;
  }
  const okSnaps = snapResults.filter((r) => r.ok);
  if (okSnaps.length === 0) {
    return;
  }
  const allSnapshots = okSnaps.flatMap((r) => unwrapArray(r.payload));
  checks.set('PBS-BAK-04', allSnapshots.length > 0 && allSnapshots.every(isSnapshotEncrypted));
}

export async function collectPbsCisFull(
  client: ProxmoxRestClient,
  nowMs = Date.now()
): Promise<CisEvaluationInput> {
  const [ds, adminVerify, cfgVerify, adminPrune, cfgPrune, sync] = await Promise.all([
    safeProbeJson(client, PBS_COLLECTOR_ENDPOINTS.adminDatastore),
    safeProbeJson(client, PBS_COLLECTOR_ENDPOINTS.adminVerify),
    safeProbeJson(client, PBS_COLLECTOR_ENDPOINTS.configVerify),
    safeProbeJson(client, PBS_COLLECTOR_ENDPOINTS.adminPrune),
    safeProbeJson(client, PBS_COLLECTOR_ENDPOINTS.configPrune),
    safeProbeJson(client, PBS_COLLECTOR_ENDPOINTS.configSync),
  ]);
  const storeNames = ds.ok ? extractPbsStoreNames(ds.payload) : [];
  const snapBatches = await Promise.all(
    storeNames.map((store) => probeStoreSnapshotsAcrossNamespaces(client, store))
  );
  const snapResults = snapBatches.flat();
  const verify = pickBestProbe(adminVerify, cfgVerify);
  const prune = pickBestProbe(adminPrune, cfgPrune);
  const checks = new Map<string, boolean>();
  const sets: ProbeErrorSets = { forbidden: new Set<string>(), circuitOpen: new Set<string>() };
  recordProbeIssue(ds, 'pbs_coverage', sets);
  recordProbeIssue(verify, 'pbs_verify', sets);
  recordProbeIssue(prune, 'pbs_prune', sets);
  recordProbeIssue(sync, 'pbs_sync', sets);
  setCheck(checks, 'PBS-BAK-01', ds, (p) => unwrapArray(p).length > 0);
  setCheck(checks, 'PBS-BAK-02', verify, (p) => {
    const jobs = unwrapArray(p);
    return jobs.length > 0 && jobs.every((j) => isVerifyJobHealthy(j, nowMs));
  });
  setCheck(checks, 'PBS-BAK-03', prune, (p) => unwrapArray(p).length > 0);
  evaluatePbsEncryption(checks, snapResults, sets);
  setCheck(checks, 'PBS-BAK-05', sync, (p) => unwrapArray(p).length > 0);
  return {
    checks: Object.fromEntries(checks),
    forbiddenEndpoints: [...sets.forbidden],
    ...(sets.circuitOpen.size > 0 ? { circuitOpenEndpoints: [...sets.circuitOpen] } : {}),
    notApplicableDirectives: PBS_NA_DIRECTIVES,
  };
}

export async function collectLiveCisForTarget(
  client: ProxmoxRestClient,
  target: FleetTarget,
  nowMs = Date.now()
): Promise<CisEvaluationInput> {
  if (target.kind === 'pdm') {
    return {
      checks: {},
      notApplicableDirectives: ALL_CIS_DIRECTIVES,
    };
  }
  return target.kind === 'pbs'
    ? collectPbsCisFull(client, nowMs)
    : collectPveCisFull(client, nowMs);
}
