// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { FleetTarget } from '../config/inventory.js';
import { ProxmoxSecurityError } from '../security/errors.js';
import { CIS_30_DIRECTIVES, type CisEvaluationInput } from '../services/cisAudit.js';
import {
  isOpenIngressFirewallRuleForPort,
  type FirewallRuleSummary,
} from '../services/diagnostics.js';
import { PBS_COLLECTOR_ENDPOINTS, PVE_COLLECTOR_ENDPOINTS } from './collectorEndpoints.js';
import type { ProxmoxRestClient } from './restClient.js';

export interface SafeGetResult {
  readonly ok: boolean;
  readonly forbidden: boolean;
  readonly circuitOpen?: boolean;
  readonly payload: unknown;
}

const DAY_MS = 86_400_000;
const SEVEN_DAYS_MS = 7 * DAY_MS;
const THIRTY_DAYS_MS = 30 * DAY_MS;
const MAX_GUEST_CONFIG_PROBES = 20;
const MAX_PBS_STORE_PROBES = 5;

const HEALTHY_SMART_STATES: ReadonlySet<string> = new Set(['PASSED', 'OK', 'UNKNOWN']);
const PVE_NA_DIRECTIVES: readonly string[] = Object.freeze([
  'PBS-BAK-02',
  'PBS-BAK-03',
  'PBS-BAK-04',
  'PBS-BAK-05',
]);
const PBS_NA_DIRECTIVES: readonly string[] = Object.freeze(
  CIS_30_DIRECTIVES.filter((d) => d.domain !== 'PBS-BAK').map((d) => d.id)
);

function asRecord(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' ? (value as Record<string, unknown>) : {};
}

function unwrapArray(payload: unknown): readonly Record<string, unknown>[] {
  const data = asRecord(payload).data;
  return Array.isArray(data) ? data.map(asRecord) : [];
}

function unwrapObject(payload: unknown): Record<string, unknown> {
  return asRecord(asRecord(payload).data);
}

function toNum(value: unknown, fallback = 0): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback;
}

function toStr(value: unknown, fallback = ''): string {
  return typeof value === 'string' ? value : fallback;
}

function classifyProbeError(err: unknown): SafeGetResult {
  if (err instanceof ProxmoxSecurityError && err.code === 'CIRCUIT_OPEN') {
    return { ok: false, forbidden: true, circuitOpen: true, payload: null };
  }
  const msg = err instanceof Error ? err.message : String(err);
  return { ok: false, forbidden: msg.includes('HTTP 403'), payload: null };
}

export async function safeProbeJson(
  client: ProxmoxRestClient,
  apiPath: string
): Promise<SafeGetResult> {
  try {
    return { ok: true, forbidden: false, payload: await client.getJson(apiPath) };
  } catch (err) {
    return classifyProbeError(err);
  }
}

function markForbidden(res: SafeGetResult, key: string, forbidden: Set<string>): void {
  if (res.forbidden) {
    forbidden.add(key);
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

function hasClusterAuditOption(optsRes: SafeGetResult): boolean {
  const o = unwrapObject(optsRes.payload);
  return toStr(o.syslog) !== '' || toStr(o.email_from) !== '';
}

function hasActiveNotificationOrSyslog(
  optsRes: SafeGetResult,
  notifRes: SafeGetResult
): boolean | undefined {
  if (notifRes.ok && unwrapArray(notifRes.payload).some((target) => target.disable !== true)) {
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
  setCheck(checks, 'PVE-SEC-03', res.tfa!, (p) => unwrapArray(p).length > 0);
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

function extractGuestRefs(resources: readonly Record<string, unknown>[]): readonly GuestRef[] {
  return resources
    .filter((r) => (r.type === 'qemu' || r.type === 'lxc') && toNum(r.vmid, 0) > 0)
    .map((r) => ({
      node: toStr(r.node),
      kind: r.type === 'lxc' ? ('lxc' as const) : ('qemu' as const),
      vmid: toNum(r.vmid, 0),
    }))
    .filter((g) => g.node !== '')
    .slice(0, MAX_GUEST_CONFIG_PROBES);
}

interface GuestProbesResult {
  readonly lxcConfigs: readonly SafeGetResult[];
  readonly guestFwOptions: readonly SafeGetResult[];
}

async function probeGuestSecurityConfigs(
  client: ProxmoxRestClient,
  resourcesRes: SafeGetResult
): Promise<GuestProbesResult> {
  if (!resourcesRes.ok) {
    return { lxcConfigs: [], guestFwOptions: [] };
  }
  const guests = extractGuestRefs(unwrapArray(resourcesRes.payload));
  const lxcs = guests.filter((g) => g.kind === 'lxc');
  const [lxcConfigs, guestFwOptions] = await Promise.all([
    Promise.all(
      lxcs.map((g) =>
        safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.guestConfig(g.node, 'lxc', g.vmid))
      )
    ),
    Promise.all(
      guests.map((g) =>
        safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.guestFirewallOptions(g.node, g.kind, g.vmid))
      )
    ),
  ]);
  return { lxcConfigs, guestFwOptions };
}

function evaluateGuestSecurityDirectives(
  checks: Map<string, boolean>,
  res: Readonly<Record<string, SafeGetResult>>,
  guestProbes: GuestProbesResult,
  forbidden: Set<string>
): void {
  if (!res.resources!.ok) {
    return;
  }
  const anyLxcForbidden = guestProbes.lxcConfigs.some((r) => r.forbidden);
  if (anyLxcForbidden) {
    forbidden.add('workloads_lxc');
  } else {
    const okLxcs = guestProbes.lxcConfigs.filter((r) => r.ok).map((r) => unwrapObject(r.payload));
    checks.set(
      'PVE-SEC-08',
      okLxcs.every((cfg) => cfg.unprivileged !== 0)
    );
    checks.set(
      'PVE-SEC-09',
      okLxcs.every((cfg) => !toStr(cfg.features).includes('nesting=1'))
    );
  }
  const anyFwForbidden = guestProbes.guestFwOptions.some((r) => r.forbidden);
  if (anyFwForbidden) {
    forbidden.add('firewall_rules');
  } else {
    const okFws = guestProbes.guestFwOptions
      .filter((r) => r.ok)
      .map((r) => unwrapObject(r.payload));
    checks.set(
      'PVE-SEC-13',
      okFws.every((fw) => fw.enable === 1)
    );
  }
}

function evaluateNodeSecurityDirectives(
  checks: Map<string, boolean>,
  res: Readonly<Record<string, SafeGetResult>>,
  nowMs: number
): void {
  setCheck(checks, 'PVE-SEC-07', res.certs!, (p) => {
    const certs = unwrapArray(p);
    return (
      certs.length > 0 && certs.every((c) => toNum(c.notafter, 0) * 1000 - nowMs > THIRTY_DAYS_MS)
    );
  });
  setCheck(checks, 'PVE-SEC-14', res.apt!, (p) => unwrapArray(p).length === 0);
}

function hasRedundantCorosyncRings(
  clusterNodesRes: SafeGetResult,
  netRes: SafeGetResult
): boolean | undefined {
  if (clusterNodesRes.ok) {
    const corosyncNodes = unwrapArray(clusterNodesRes.payload);
    if (corosyncNodes.length > 0) {
      return corosyncNodes.every(
        (n) => toStr(n.ring0_addr).trim() !== '' && toStr(n.ring1_addr).trim() !== ''
      );
    }
  }
  return netRes.ok ? unwrapArray(netRes.payload).length >= 2 : undefined;
}

function evaluateHaDirectives(
  checks: Map<string, boolean>,
  res: Readonly<Record<string, SafeGetResult>>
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
  const ha04 = hasRedundantCorosyncRings(res.clusterNodes!, res.net!);
  if (ha04 !== undefined) {
    checks.set('PVE-HA-04', ha04);
  }
  setCheck(checks, 'PVE-HA-05', res.ha!, (p) =>
    unwrapArray(p).every((r) => !['error', 'fence'].includes(toStr(r.state).toLowerCase()))
  );
}

function evaluateStorageDirectives(
  checks: Map<string, boolean>,
  res: Readonly<Record<string, SafeGetResult>>
): void {
  setCheck(checks, 'PVE-STOR-01', res.ceph!, (p) => {
    const status = toStr(asRecord(unwrapObject(p).health).status, 'HEALTH_OK');
    return status === 'HEALTH_OK';
  });
  setCheck(checks, 'PVE-STOR-02', res.zfs!, (p) =>
    unwrapArray(p).every((z) => toStr(z.health, 'ONLINE').toUpperCase() === 'ONLINE')
  );
  setCheck(checks, 'PVE-STOR-03', res.disks!, (p) =>
    unwrapArray(p).every((d) => HEALTHY_SMART_STATES.has(toStr(d.health, 'PASSED').toUpperCase()))
  );
  setCheck(checks, 'PVE-STOR-04', res.resources!, (p) =>
    unwrapArray(p)
      .filter((r) => r.type === 'storage')
      .every((s) => toNum(s.disk, 0) / Math.max(1, toNum(s.maxdisk, 1)) < 0.85)
  );
  setCheck(checks, 'PVE-STOR-05', res.resources!, (p) =>
    unwrapArray(p).every((r) => toStr(r.lock) === '')
  );
  setCheck(checks, 'PBS-BAK-01', res.notBackedUp!, (p) => unwrapArray(p).length === 0);
}

function resolveFirstOnlineNode(nodesRes: SafeGetResult): string {
  const nodes = unwrapArray(nodesRes.payload);
  const online = nodes.find((n) => n.status === 'online') ?? nodes[0];
  return toStr(online?.node, 'pve1');
}

function recordPveForbidden(
  res: Readonly<Record<string, SafeGetResult>>,
  forbidden: Set<string>
): void {
  const pairs: readonly [string, string][] = [
    ['users', 'access_tokens'],
    ['users', 'access_users'],
    ['tfa', 'access_tfa'],
    ['acl', 'access_acl'],
    ['fwOpt', 'firewall_options'],
    ['fwRules', 'firewall_rules'],
    ['opts', 'cluster_options'],
    ['cluster', 'cluster_status'],
    ['ha', 'ha_status'],
    ['net', 'cluster_network'],
    ['clusterNodes', 'cluster_network'],
    ['certs', 'node_certs'],
    ['apt', 'node_apt'],
    ['resources', 'workloads_lxc'],
    ['resources', 'storage_usage'],
    ['resources', 'storage_snapshots'],
    ['ceph', 'storage_ceph'],
    ['zfs', 'storage_zfs'],
    ['disks', 'storage_smart'],
    ['notBackedUp', 'pbs_coverage'],
  ];
  for (const [resKey, endpointKey] of pairs) {
    markForbidden(res[resKey]!, endpointKey, forbidden);
  }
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
  const nodeName = resolveFirstOnlineNode(nodes);
  const [certs, apt, net, ceph, zfs, disks, guestProbes] = await Promise.all([
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.nodeCertificatesInfo(nodeName)),
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.nodeAptUpdate(nodeName)),
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.nodeNetwork(nodeName)),
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.nodeCephStatus(nodeName)),
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.nodeDisksZfs(nodeName)),
    safeProbeJson(client, PVE_COLLECTOR_ENDPOINTS.nodeDisksList(nodeName)),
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
    certs,
    apt,
    net,
    ceph,
    zfs,
    disks,
  };
  const checks = new Map<string, boolean>();
  const forbidden = new Set<string>();
  recordPveForbidden(all, forbidden);
  evaluateSecurityDirectives(checks, all, nowMs);
  evaluateGuestSecurityDirectives(checks, all, guestProbes, forbidden);
  evaluateNodeSecurityDirectives(checks, all, nowMs);
  evaluateHaDirectives(checks, all);
  evaluateStorageDirectives(checks, all);
  return {
    checks: Object.fromEntries(checks),
    forbiddenEndpoints: [...forbidden],
    notApplicableDirectives: PVE_NA_DIRECTIVES,
  };
}

function isVerifyJobHealthy(job: Record<string, unknown>, nowMs: number): boolean {
  const state = toStr(job['last-run-state']).toUpperCase();
  if (state !== '' && state !== 'OK' && !state.startsWith('WARNINGS')) {
    return false;
  }
  const lastEnd = toNum(job['last-run-endtime'], 0);
  return lastEnd === 0 || nowMs - lastEnd * 1000 <= SEVEN_DAYS_MS;
}

function isSnapshotEncrypted(snap: Record<string, unknown>): boolean {
  const files = Array.isArray(snap.files) ? snap.files.map(asRecord) : [];
  if (files.length > 0) {
    return files.every((f) => toStr(f['crypt-mode']).toLowerCase() === 'encrypt');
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

function evaluatePbsEncryption(
  checks: Map<string, boolean>,
  snapResults: readonly SafeGetResult[],
  forbidden: Set<string>
): void {
  if (snapResults.some((r) => r.forbidden)) {
    forbidden.add('pbs_encryption');
    return;
  }
  const okSnaps = snapResults.filter((r) => r.ok);
  if (okSnaps.length === 0) {
    return;
  }
  const allSnapshots = okSnaps.flatMap((r) => unwrapArray(r.payload));
  checks.set('PBS-BAK-04', allSnapshots.every(isSnapshotEncrypted));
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
  const snapResults = await Promise.all(
    storeNames.map((store) =>
      safeProbeJson(client, PBS_COLLECTOR_ENDPOINTS.datastoreSnapshots(store))
    )
  );
  const verify = pickBestProbe(adminVerify, cfgVerify);
  const prune = pickBestProbe(adminPrune, cfgPrune);
  const checks = new Map<string, boolean>();
  const forbidden = new Set<string>();
  markForbidden(ds, 'pbs_coverage', forbidden);
  markForbidden(verify, 'pbs_verify', forbidden);
  markForbidden(prune, 'pbs_prune', forbidden);
  markForbidden(sync, 'pbs_sync', forbidden);
  setCheck(checks, 'PBS-BAK-01', ds, (p) => unwrapArray(p).length > 0);
  setCheck(checks, 'PBS-BAK-02', verify, (p) => {
    const jobs = unwrapArray(p);
    return jobs.length > 0 && jobs.every((j) => isVerifyJobHealthy(j, nowMs));
  });
  setCheck(checks, 'PBS-BAK-03', prune, (p) => unwrapArray(p).length > 0);
  evaluatePbsEncryption(checks, snapResults, forbidden);
  setCheck(checks, 'PBS-BAK-05', sync, (p) => unwrapArray(p).length > 0);
  return {
    checks: Object.fromEntries(checks),
    forbiddenEndpoints: [...forbidden],
    notApplicableDirectives: PBS_NA_DIRECTIVES,
  };
}

export async function collectLiveCisForTarget(
  client: ProxmoxRestClient,
  target: FleetTarget,
  nowMs = Date.now()
): Promise<CisEvaluationInput> {
  return target.kind === 'pbs'
    ? collectPbsCisFull(client, nowMs)
    : collectPveCisFull(client, nowMs);
}
