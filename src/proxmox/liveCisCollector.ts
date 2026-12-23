// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { FleetTarget } from '../config/inventory.js';
import { ProxmoxSecurityError } from '../security/errors.js';
import type { CisEvaluationInput } from '../services/cisAudit.js';
import type { ProxmoxRestClient } from './restClient.js';

export interface SafeGetResult {
  readonly ok: boolean;
  readonly forbidden: boolean;
  readonly circuitOpen?: boolean;
  readonly payload: unknown;
}

const DAY_MS = 86_400_000;
const THIRTY_DAYS_MS = 30 * DAY_MS;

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

function isRuleOpenPort(rule: Record<string, unknown>, port: string): boolean {
  const enabled = rule.enable !== 0;
  const action = toStr(rule.action).toUpperCase();
  const src = toStr(rule.source, '0.0.0.0/0');
  const dport = toStr(rule.dport);
  return enabled && action === 'ACCEPT' && (src === '0.0.0.0/0' || src === '') && dport === port;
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
    checks.set('PVE-SEC-12', !list.some((u) => u.enable === 0));
  }
  setCheck(checks, 'PVE-SEC-03', res.tfa!, (p) => unwrapArray(p).length > 0);
  setCheck(checks, 'PVE-SEC-04', res.fwOpt!, (p) => unwrapObject(p).enable === 1);
  setCheck(checks, 'PVE-SEC-05', res.fwRules!, (p) =>
    unwrapArray(p).every((r) => !isRuleOpenPort(r, '8006'))
  );
  setCheck(checks, 'PVE-SEC-06', res.fwRules!, (p) =>
    unwrapArray(p).every((r) => !isRuleOpenPort(r, '22'))
  );
  setCheck(checks, 'PVE-SEC-10', res.acl!, (p) =>
    unwrapArray(p).every((a) => !(toStr(a.path) === '/' && toStr(a.roleid) === 'Administrator'))
  );
  setCheck(checks, 'PVE-SEC-13', res.fwRules!, (p) => unwrapArray(p).length > 0);
  setCheck(checks, 'PVE-SEC-15', res.opts!, (p) => {
    const o = unwrapObject(p);
    return toStr(o.syslog) !== '' || toStr(o.email_from) !== '';
  });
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
  setCheck(checks, 'PVE-SEC-08', res.resources!, (p) =>
    unwrapArray(p)
      .filter((r) => r.type === 'lxc')
      .every((r) => r.unprivileged !== 0)
  );
  setCheck(checks, 'PVE-SEC-09', res.resources!, (p) =>
    unwrapArray(p)
      .filter((r) => r.type === 'lxc')
      .every((r) => !toStr(r.features).includes('nesting=1'))
  );
  setCheck(checks, 'PVE-SEC-14', res.apt!, (p) => unwrapArray(p).length === 0);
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
  setCheck(checks, 'PVE-HA-04', res.net!, (p) => unwrapArray(p).length >= 2);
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
    unwrapArray(p).every((d) => toStr(d.health, 'PASSED').toUpperCase() === 'PASSED')
  );
  setCheck(checks, 'PVE-STOR-04', res.resources!, (p) =>
    unwrapArray(p)
      .filter((r) => r.type === 'storage')
      .every((s) => toNum(s.disk, 0) / Math.max(1, toNum(s.maxdisk, 1)) < 0.85)
  );
  setCheck(checks, 'PVE-STOR-05', res.resources!, (p) =>
    unwrapArray(p).every((r) => toStr(r.lock) === '')
  );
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
    ['certs', 'node_certs'],
    ['apt', 'node_apt'],
    ['resources', 'workloads_lxc'],
    ['resources', 'storage_usage'],
    ['resources', 'storage_snapshots'],
    ['ceph', 'storage_ceph'],
    ['zfs', 'storage_zfs'],
    ['disks', 'storage_smart'],
  ];
  for (const [resKey, endpointKey] of pairs) {
    markForbidden(res[resKey]!, endpointKey, forbidden);
  }
}

export async function collectPveCisFull(
  client: ProxmoxRestClient,
  nowMs = Date.now()
): Promise<CisEvaluationInput> {
  const [users, tfa, acl, fwOpt, fwRules, opts, cluster, nodes, ha, resources] = await Promise.all([
    safeProbeJson(client, '/api2/json/access/users'),
    safeProbeJson(client, '/api2/json/access/tfa'),
    safeProbeJson(client, '/api2/json/access/acl'),
    safeProbeJson(client, '/api2/json/cluster/firewall/options'),
    safeProbeJson(client, '/api2/json/cluster/firewall/rules'),
    safeProbeJson(client, '/api2/json/cluster/options'),
    safeProbeJson(client, '/api2/json/cluster/status'),
    safeProbeJson(client, '/api2/json/nodes'),
    safeProbeJson(client, '/api2/json/cluster/ha/status/current'),
    safeProbeJson(client, '/api2/json/cluster/resources'),
  ]);
  const node = encodeURIComponent(resolveFirstOnlineNode(nodes));
  const [certs, apt, net, ceph, zfs, disks] = await Promise.all([
    safeProbeJson(client, `/api2/json/nodes/${node}/certificates/info`),
    safeProbeJson(client, `/api2/json/nodes/${node}/apt/update`),
    safeProbeJson(client, `/api2/json/nodes/${node}/network`),
    safeProbeJson(client, `/api2/json/nodes/${node}/ceph/status`),
    safeProbeJson(client, `/api2/json/nodes/${node}/disks/zfs`),
    safeProbeJson(client, `/api2/json/nodes/${node}/disks/list`),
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
  evaluateNodeSecurityDirectives(checks, all, nowMs);
  evaluateHaDirectives(checks, all);
  evaluateStorageDirectives(checks, all);
  return { checks: Object.fromEntries(checks), forbiddenEndpoints: [...forbidden] };
}

export async function collectPbsCisFull(client: ProxmoxRestClient): Promise<CisEvaluationInput> {
  const [ds, verify, prune, sync, usage] = await Promise.all([
    safeProbeJson(client, '/api2/json/admin/datastore'),
    safeProbeJson(client, '/api2/json/config/verify'),
    safeProbeJson(client, '/api2/json/config/prune'),
    safeProbeJson(client, '/api2/json/config/sync'),
    safeProbeJson(client, '/api2/json/status/datastore-usage'),
  ]);
  const checks = new Map<string, boolean>();
  const forbidden = new Set<string>();
  markForbidden(ds, 'pbs_coverage', forbidden);
  markForbidden(verify, 'pbs_verify', forbidden);
  markForbidden(prune, 'pbs_prune', forbidden);
  markForbidden(usage, 'pbs_encryption', forbidden);
  markForbidden(sync, 'pbs_sync', forbidden);
  setCheck(checks, 'PBS-BAK-01', ds, (p) => unwrapArray(p).length > 0);
  setCheck(checks, 'PBS-BAK-02', verify, (p) => unwrapArray(p).length > 0);
  setCheck(checks, 'PBS-BAK-03', prune, (p) => unwrapArray(p).length > 0);
  setCheck(checks, 'PBS-BAK-04', usage, (p) => unwrapArray(p).every((u) => u.encrypted !== false));
  setCheck(checks, 'PBS-BAK-05', sync, (p) => unwrapArray(p).length > 0);
  return { checks: Object.fromEntries(checks), forbiddenEndpoints: [...forbidden] };
}

export async function collectLiveCisForTarget(
  client: ProxmoxRestClient,
  target: FleetTarget,
  nowMs = Date.now()
): Promise<CisEvaluationInput> {
  if (target.kind === 'pbs') {
    return collectPbsCisFull(client);
  }
  return collectPveCisFull(client, nowMs);
}
