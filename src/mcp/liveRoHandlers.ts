// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { FleetTarget } from '../config/inventory.js';
import { collectLiveGuestDriftBaseline } from '../proxmox/guestBlueprintCollector.js';
import {
  collectLiveCisInput,
  collectLiveComponents,
  collectLiveFleetSnapshot,
  collectLiveTaskLogs,
  correlateInventoryPbsSnapshots,
  type FleetSnapshotScope,
  type TargetClientPool,
} from '../proxmox/liveCollector.js';
import { MAX_PAGINATION_LIMIT, assertReadonlyApiQuery } from '../proxmox/readonlyGuard.js';
import { EXIT_CONFIG, EXIT_GUARDRAIL, ProxmoxSecurityError } from '../security/errors.js';
import type { DnsLookupAllFn } from '../security/externalFetch.js';
import { paginateList } from '../security/pagination.js';
import { redactUnknown } from '../security/redactor.js';
import type { ProxmoxServerContext, ToolHandlerFn } from '../server.js';
import { asRecord } from '../util/coerce.js';
import { evaluateChangeBlastRadius, type BlastRadiusInput } from '../services/blastRadius.js';
import { evaluateCisAudit, type CisEvaluationInput } from '../services/cisAudit.js';
import {
  diffVerifiedBaselineObject,
  readVerifiedBaselineDocument,
  resolveBaselineFileLocation,
  type BaselineSource,
  type ConfigDiffOptions,
} from '../services/configDiff.js';
import type { GuestBlueprintKind } from '../services/guestBlueprint.js';
import {
  checkFleetCves,
  type CveCheckOptions,
  type DetectedComponent,
} from '../services/cveMatcher.js';
import {
  analyzeClusterHealth,
  analyzeNetworkAndFirewall,
  analyzePbsAndBackupCoverage,
  analyzeSnapshots,
  analyzeStorageAndCeph,
  analyzeWorkloads,
  run360Diagnostics,
  type FleetDiagnosticInput,
} from '../services/diagnostics.js';
import { auditVmwareMigration, type VmwareMigrationInput } from '../services/vmwareMigration.js';
import {
  ProxmoxDocsCache,
  getProxmoxDocTopic,
  searchProxmoxDocs,
  type DocsGroundingDeps,
  type ProxmoxDocKindFilter,
  type ProxmoxDocProduct,
  type ProxmoxDocProductFilter,
} from '../services/docsGrounding.js';
import type { ToolOutputEnvelope } from './outputEnvelope.js';

export interface LiveRoHandlersDeps {
  readonly clientPool: TargetClientPool;
  readonly cveOptions?: CveCheckOptions;
  readonly diffOptions?: ConfigDiffOptions;
  readonly docsCache?: ProxmoxDocsCache;
  readonly docsFetchFn?: typeof fetch;
  readonly docsDnsLookupFn?: DnsLookupAllFn;
  readonly docsOffline?: boolean;
  readonly nowMs?: () => number;
}

function okEnvelope(
  tool: string,
  summary: string,
  data: Record<string, unknown>,
  warnings: readonly string[] = []
): ToolOutputEnvelope {
  return { ok: true, tool, status: 'OK', summary, data, warnings: [...warnings] };
}

function asParams(args: Record<string, unknown>): Record<string, unknown> {
  return (args.params as Record<string, unknown> | undefined) ?? {};
}

function asString(value: unknown, fallback = ''): string {
  return typeof value === 'string' ? value : fallback;
}

function asOptionalNumber(value: unknown): number | undefined {
  return typeof value === 'number' ? value : undefined;
}

export function resolveContextTarget(
  ctx: ProxmoxServerContext,
  args: Record<string, unknown>
): FleetTarget {
  const requestedId = asString(args.target_id, '').trim();
  const matched =
    requestedId !== ''
      ? ctx.inventory.targets.find((t) => t.id === requestedId)
      : ctx.inventory.targets[0];
  if (matched === undefined) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `Proxmox target '${requestedId || 'default'}' was not found in inventory.`,
      EXIT_CONFIG
    );
  }
  return matched;
}

function applyDiagnosticParamOverrides(
  snap: FleetDiagnosticInput,
  params: Record<string, unknown>
): FleetDiagnosticInput {
  const rpoHours = asOptionalNumber(params.rpo_hours);
  const staleDays = asOptionalNumber(params.snapshot_max_age_days);
  if (rpoHours === undefined && staleDays === undefined) {
    return snap;
  }
  return {
    ...snap,
    ...(rpoHours !== undefined ? { rpoHours } : {}),
    ...(staleDays !== undefined ? { staleSnapshotDays: staleDays } : {}),
  };
}

function shouldCorrelatePbs(target: FleetTarget, scope: FleetSnapshotScope): boolean {
  return target.kind === 'pve' && (scope === 'full' || scope === 'backup');
}

async function fetchLiveDiagnosticSnapshot(
  args: Record<string, unknown>,
  ctx: ProxmoxServerContext,
  deps: LiveRoHandlersDeps,
  scope: FleetSnapshotScope
): Promise<FleetDiagnosticInput> {
  const target = resolveContextTarget(ctx, args);
  const nowMs = deps.nowMs?.();
  const snap = await collectLiveFleetSnapshot(
    deps.clientPool.getClient(target),
    target,
    nowMs,
    scope
  );
  return shouldCorrelatePbs(target, scope)
    ? correlateInventoryPbsSnapshots(snap, ctx.inventory, deps.clientPool, nowMs)
    : snap;
}

async function resolveDiagnosticSnapshot(
  args: Record<string, unknown>,
  ctx: ProxmoxServerContext,
  deps: LiveRoHandlersDeps,
  scope: FleetSnapshotScope = 'full'
): Promise<FleetDiagnosticInput> {
  const params = asParams(args);
  const provided = params.snapshot as FleetDiagnosticInput | undefined;
  const baseSnap = provided ?? (await fetchLiveDiagnosticSnapshot(args, ctx, deps, scope));
  return applyDiagnosticParamOverrides(baseSnap, params);
}

function analyzeHaAndReplication(snapshot: FleetDiagnosticInput): Record<string, unknown> {
  const onlineNodes = snapshot.nodes.filter((n) => n.online);
  const totalRamGb = onlineNodes.reduce((sum, n) => sum + n.ramTotalGb, 0);
  const usedRamGb = onlineNodes.reduce((sum, n) => sum + n.ramUsedGb, 0);
  const maxNodeRam = onlineNodes.reduce((m, n) => Math.max(m, n.ramTotalGb), 0);
  const nPlusOneSafe = onlineNodes.length >= 2 && totalRamGb - maxNodeRam >= usedRamGb;
  return {
    quorate: snapshot.quorate,
    online_nodes: onlineNodes.length,
    total_nodes: snapshot.nodes.length,
    n_plus_one_failover_safe: nPlusOneSafe,
    total_ram_gb: Math.round(totalRamGb * 10) / 10,
    used_ram_gb: Math.round(usedRamGb * 10) / 10,
  };
}

function paginateOptionalField(
  data: Record<string, unknown>,
  field: string,
  args: Record<string, unknown>
): Record<string, unknown> {
  const limit = asOptionalNumber(args.limit);
  const offset = asOptionalNumber(args.offset);
  if (limit === undefined && offset === undefined) {
    return data;
  }
  const list = Array.isArray(data[field]) ? (data[field] as unknown[]) : [];
  return { ...data, page: paginateList(list, limit, offset) };
}

function buildDiagnosticRoHandlers(deps: LiveRoHandlersDeps): Record<string, ToolHandlerFn> {
  return {
    proxmox_get_cluster_health: async (args, ctx) => {
      const snap = await resolveDiagnosticSnapshot(args, ctx, deps, 'cluster');
      return okEnvelope(
        'proxmox_get_cluster_health',
        'Collected cluster health and quorum telemetry.',
        analyzeClusterHealth(snap.quorate, snap.nodes, snap.failedTaskCount, snap.nowMs),
        snap.warnings
      );
    },
    proxmox_inspect_storage_and_ceph: async (args, ctx) => {
      const snap = await resolveDiagnosticSnapshot(args, ctx, deps, 'storage');
      const data = analyzeStorageAndCeph(snap.storagePools, snap.disks, snap.cephHealth);
      return okEnvelope(
        'proxmox_inspect_storage_and_ceph',
        'Inspected storage pools, Ceph health, SMART status, and orphan disks.',
        paginateOptionalField(data, 'storages', args),
        snap.warnings
      );
    },
    proxmox_inspect_workloads: async (args, ctx) => {
      const snap = await resolveDiagnosticSnapshot(args, ctx, deps, 'workloads');
      return okEnvelope(
        'proxmox_inspect_workloads',
        'Inspected QEMU VMs and LXC workloads.',
        analyzeWorkloads(
          snap.workloads,
          asOptionalNumber(args.limit),
          asOptionalNumber(args.offset)
        ),
        snap.warnings
      );
    },
    proxmox_inspect_network_and_firewall: async (args, ctx) => {
      const snap = await resolveDiagnosticSnapshot(args, ctx, deps, 'network');
      const data = analyzeNetworkAndFirewall(
        snap.datacenterFirewallEnabled,
        snap.firewallRules,
        snap.bridges
      );
      return okEnvelope(
        'proxmox_inspect_network_and_firewall',
        'Inspected datacenter/node bridges, firewall posture, and admin port exposure.',
        paginateOptionalField(data, 'bridges', args),
        snap.warnings
      );
    },
    proxmox_inspect_ha_and_replication: async (args, ctx) => {
      const snap = await resolveDiagnosticSnapshot(args, ctx, deps, 'ha');
      return okEnvelope(
        'proxmox_inspect_ha_and_replication',
        'Audited HA quorum and N+1 failover headroom.',
        analyzeHaAndReplication(snap),
        snap.warnings
      );
    },
    proxmox_run_360_diagnostics: async (args, ctx) => {
      const snap = await resolveDiagnosticSnapshot(args, ctx, deps, 'full');
      const report = run360Diagnostics(
        snap,
        asOptionalNumber(args.limit),
        asOptionalNumber(args.offset)
      );
      return okEnvelope(
        'proxmox_run_360_diagnostics',
        'Completed 360 fleet diagnostics.',
        report,
        snap.warnings
      );
    },
  };
}

const READONLY_ALLOWED_QUERY_KEYS: ReadonlySet<string> = new Set([
  'full',
  'type',
  'limit',
  'start',
  'source',
  'history',
  'scope',
  'node',
  'vmid',
  'running',
  'since',
  'until',
  'errors',
  'userfilter',
  'typefilter',
  'statusfilter',
  'content',
  'timeframe',
  'cf',
  'target',
]);

function clampQueryLimit(rawVal: unknown): string {
  const num = Number(rawVal);
  if (!Number.isFinite(num) || num < 1) {
    return '1';
  }
  return String(Math.min(Math.floor(num), MAX_PAGINATION_LIMIT));
}

function buildAllowlistedSearchParams(record: Record<string, unknown>): string {
  const search = new URLSearchParams();
  for (const [key, val] of Object.entries(record)) {
    if (!READONLY_ALLOWED_QUERY_KEYS.has(key)) {
      throw new ProxmoxSecurityError(
        'PERMISSION_DENIED',
        `Query parameter '${key}' is not in the read-only query allowlist.`,
        EXIT_GUARDRAIL
      );
    }
    search.set(key, key === 'limit' ? clampQueryLimit(val) : String(val));
  }
  return search.toString();
}

function appendAllowlistedQuery(apiPath: string, rawQuery: unknown): string {
  if (rawQuery === undefined || rawQuery === null || typeof rawQuery !== 'object') {
    return apiPath;
  }
  const qs = buildAllowlistedSearchParams(rawQuery as Record<string, unknown>);
  return qs === '' ? apiPath : `${apiPath}?${qs}`;
}

function buildPbsAndQueryHandlers(deps: LiveRoHandlersDeps): Record<string, ToolHandlerFn> {
  return {
    proxmox_query_readonly: async (args, ctx) => {
      const params = asParams(args);
      const plan = assertReadonlyApiQuery(
        asString(params.method, 'GET'),
        asString(params.path, ''),
        asOptionalNumber(args.limit),
        asOptionalNumber(args.offset)
      );
      const fullApiPath = appendAllowlistedQuery(plan.apiPath, params.query);
      const target = resolveContextTarget(ctx, args);
      const rawPayload = await deps.clientPool.getClient(target).getJson(fullApiPath);
      const payload = redactUnknown(rawPayload);
      const paged = Array.isArray((payload as Record<string, unknown>)?.data)
        ? paginateList(
            (payload as Record<string, unknown>).data as unknown[],
            plan.limit,
            plan.offset
          )
        : undefined;
      return okEnvelope('proxmox_query_readonly', `Executed RO GET ${fullApiPath}.`, {
        target_id: target.id,
        plan: { ...plan, apiPath: fullApiPath },
        payload,
        ...(paged !== undefined ? { page: paged } : {}),
      });
    },
    proxmox_inspect_pbs_datastores: async (args, ctx) => {
      const snap = await resolveDiagnosticSnapshot(args, ctx, deps, 'backup');
      const pbs = analyzePbsAndBackupCoverage(
        snap.pbsDatastores,
        snap.workloads,
        snap.backups,
        snap.rpoHours
      );
      return okEnvelope(
        'proxmox_inspect_pbs_datastores',
        'Inspected PBS datastore health.',
        pbs,
        snap.warnings
      );
    },
    proxmox_audit_backup_coverage: async (args, ctx) => {
      const snap = await resolveDiagnosticSnapshot(args, ctx, deps, 'backup');
      const coverage = analyzePbsAndBackupCoverage(
        snap.pbsDatastores,
        snap.workloads,
        snap.backups,
        snap.rpoHours
      );
      return okEnvelope(
        'proxmox_audit_backup_coverage',
        'Correlated PVE workloads against PBS backup RPO and verification.',
        coverage,
        snap.warnings
      );
    },
    proxmox_inspect_snapshots_and_orphans: async (args, ctx) => {
      const snap = await resolveDiagnosticSnapshot(args, ctx, deps, 'snapshots');
      const snapshots = analyzeSnapshots(snap.snapshots, snap.staleSnapshotDays);
      const storage = analyzeStorageAndCeph(snap.storagePools, snap.disks, snap.cephHealth);
      return okEnvelope(
        'proxmox_inspect_snapshots_and_orphans',
        'Inspected stale snapshots, locked guests, and orphan disks.',
        { ...snapshots, orphanDisks: storage.orphanDisks },
        snap.warnings
      );
    },
    proxmox_get_task_logs: async (args, ctx) => {
      const params = asParams(args);
      const target = resolveContextTarget(ctx, args);
      const node = asString(params.node, '');
      const limit = asOptionalNumber(args.limit);
      const offset = asOptionalNumber(args.offset);
      const upid = asString(params.upid, '');
      const result = await collectLiveTaskLogs(deps.clientPool.getClient(target), target, {
        ...(node !== '' ? { node } : {}),
        ...(limit !== undefined ? { limit } : {}),
        ...(offset !== undefined ? { offset } : {}),
        ...(upid !== '' ? { upid } : {}),
      });
      return okEnvelope(
        'proxmox_get_task_logs',
        `Fetched ${result.tasks.length} task(s) from node '${result.node}'.`,
        result as unknown as Record<string, unknown>
      );
    },
  };
}

const NODE_REMOVAL_ACTIONS: ReadonlySet<string> = new Set(['evacuate_node', 'upgrade_node']);

function findTargetNodeRamGb(
  onlineNodes: readonly FleetDiagnosticInput['nodes'][number][],
  targetNodeName: string,
  isNodeRemoval: boolean
): number {
  if (targetNodeName !== '') {
    return onlineNodes.find((n) => n.node === targetNodeName)?.ramTotalGb ?? 0;
  }
  if (!isNodeRemoval) {
    return 0;
  }
  return onlineNodes.reduce((max, n) => Math.max(max, n.ramTotalGb), 0);
}

function isCephDegradedHealth(health: FleetDiagnosticInput['cephHealth']): boolean {
  return health !== undefined && health !== 'HEALTH_OK';
}

function deriveClusterBlastDefaults(
  snap: FleetDiagnosticInput,
  targetNodeName: string,
  action: string
): Partial<BlastRadiusInput> {
  const totalVotingNodes = snap.nodes.length;
  const onlineNodes = snap.nodes.filter((n) => n.online);
  const clusterRamTotalGb = onlineNodes.reduce((sum, n) => sum + n.ramTotalGb, 0);
  const clusterRamUsedGb = onlineNodes.reduce((sum, n) => sum + n.ramUsedGb, 0);
  const isNodeRemoval = NODE_REMOVAL_ACTIONS.has(action);
  return {
    totalVotingNodes,
    onlineVotingNodes: onlineNodes.length,
    nodesRemovedByAction: isNodeRemoval ? 1 : 0,
    clusterRamTotalGb: Number(clusterRamTotalGb.toFixed(2)),
    clusterRamUsedGb: Number(clusterRamUsedGb.toFixed(2)),
    targetNodeRamTotalGb: findTargetNodeRamGb(onlineNodes, targetNodeName, isNodeRemoval),
    cephDegraded: isCephDegradedHealth(snap.cephHealth),
  };
}

const REQUIRED_BLAST_METRIC_KEYS = [
  'totalVotingNodes',
  'onlineVotingNodes',
  'nodesRemovedByAction',
  'clusterRamTotalGb',
  'clusterRamUsedGb',
  'targetNodeRamTotalGb',
] as const;

function hasExplicitBlastMetrics(params: Record<string, unknown>): boolean {
  return REQUIRED_BLAST_METRIC_KEYS.every((k) => params[k] !== undefined);
}

async function resolveLiveBlastRadiusInput(
  args: Record<string, unknown>,
  params: Record<string, unknown>,
  ctx: ProxmoxServerContext,
  deps: LiveRoHandlersDeps
): Promise<BlastRadiusInput> {
  const requestedTarget = asString(args.target_id, '').trim();
  if (requestedTarget === '' || hasExplicitBlastMetrics(params)) {
    return params as unknown as BlastRadiusInput;
  }
  const snap = await resolveDiagnosticSnapshot(args, ctx, deps, 'blast');
  const defaults = deriveClusterBlastDefaults(
    snap,
    asString(params.target_node, '').trim(),
    asString(params.action, '').trim()
  );
  return { ...defaults, ...params } as unknown as BlastRadiusInput;
}

function parseBaselineSource(raw: unknown): BaselineSource | undefined {
  return raw === 'baseline' || raw === 'manifest' ? raw : undefined;
}

function parseGuestKindValue(raw: unknown): GuestBlueprintKind | undefined {
  return raw === 'qemu' || raw === 'lxc' ? raw : undefined;
}

function parseIntegerVmid(raw: unknown): number | undefined {
  return typeof raw === 'number' && Number.isInteger(raw) ? raw : undefined;
}

function buildGuestTuple(
  node: string,
  kind?: GuestBlueprintKind,
  vmid?: number
): { readonly node: string; readonly kind: GuestBlueprintKind; readonly vmid: number } | undefined {
  if (node === '' || kind === undefined || vmid === undefined) {
    return undefined;
  }
  return { node, kind, vmid };
}

function parseOptionalGuest(
  raw: unknown
): { readonly node: string; readonly kind: GuestBlueprintKind; readonly vmid: number } | undefined {
  if (raw === null || typeof raw !== 'object') {
    return undefined;
  }
  const rec = asRecord(raw);
  return buildGuestTuple(
    asString(rec.node, '').trim(),
    parseGuestKindValue(rec.kind),
    parseIntegerVmid(rec.vmid)
  );
}

function readConfiguredBaselineDir(deps: LiveRoHandlersDeps): string | undefined {
  return deps.diffOptions?.fileOptions?.allowedBaseDir;
}

function buildBaselineLocationDirs(deps: LiveRoHandlersDeps, params: Record<string, unknown>) {
  const dirs: {
    baselineDir?: string;
    manifestDir?: string;
    baselineSource?: BaselineSource;
  } = {};
  const baselineDir = readConfiguredBaselineDir(deps);
  const manifestDir = deps.diffOptions?.allowedManifestDir;
  const baselineSource = parseBaselineSource(params.baseline_source);
  if (baselineDir !== undefined) dirs.baselineDir = baselineDir;
  if (manifestDir !== undefined) dirs.manifestDir = manifestDir;
  if (baselineSource !== undefined) dirs.baselineSource = baselineSource;
  return dirs;
}

function buildConfigDiffOptions(
  params: Record<string, unknown>,
  allowedBaseDir: string,
  base?: ConfigDiffOptions
): ConfigDiffOptions {
  const expectedSha256 = asString(params.expected_sha256, '').trim();
  const signatureFilePath = asString(params.signature_file_path, '').trim();
  const ed25519PublicKeyPath = asString(params.ed25519_public_key_path, '').trim();
  return {
    ...base,
    fileOptions: { ...base?.fileOptions, allowedBaseDir },
    ...(expectedSha256 !== '' ? { expectedSha256 } : {}),
    ...(signatureFilePath !== '' ? { signatureFilePath } : {}),
    ...(ed25519PublicKeyPath !== '' ? { ed25519PublicKeyPath } : {}),
  };
}

async function resolveDiffLiveConfig(input: {
  readonly args: Record<string, unknown>;
  readonly params: Record<string, unknown>;
  readonly ctx: ProxmoxServerContext;
  readonly deps: LiveRoHandlersDeps;
  readonly verified: ReturnType<typeof readVerifiedBaselineDocument>;
}): Promise<Record<string, unknown>> {
  const provided = input.params.live_config as Record<string, unknown> | undefined;
  if (provided !== undefined) {
    return provided;
  }
  if (input.verified.isGuestManifest) {
    const explicitGuest = parseOptionalGuest(input.params.guest);
    const guest = explicitGuest ?? parseOptionalGuest(input.verified.raw.identity);
    if (guest !== undefined) {
      const target = resolveContextTarget(input.ctx, input.args);
      const client = input.deps.clientPool.getClient(target);
      return (await collectLiveGuestDriftBaseline(client, guest)) as unknown as Record<
        string,
        unknown
      >;
    }
  }
  return (await resolveDiagnosticSnapshot(input.args, input.ctx, input.deps)) as unknown as Record<
    string,
    unknown
  >;
}

function buildAuditAndMigrationHandlers(deps: LiveRoHandlersDeps): Record<string, ToolHandlerFn> {
  return {
    proxmox_run_cis_audit: async (args, ctx) => {
      const params = asParams(args);
      let cisInput: CisEvaluationInput;
      if (params.checks !== undefined) {
        cisInput = params as unknown as CisEvaluationInput;
      } else {
        const target = resolveContextTarget(ctx, args);
        cisInput = await collectLiveCisInput(deps.clientPool.getClient(target), target);
      }
      const report = evaluateCisAudit(cisInput);
      return okEnvelope(
        'proxmox_run_cis_audit',
        `Evaluated ${report.totalDirectives} CIS directives (score ${report.scorePercent}%).`,
        report as unknown as Record<string, unknown>
      );
    },
    proxmox_check_fleet_cves: async (args, ctx) => {
      const params = asParams(args);
      let components = params.components as readonly DetectedComponent[] | undefined;
      if (components === undefined) {
        const target = resolveContextTarget(ctx, args);
        components = await collectLiveComponents(deps.clientPool.getClient(target), target);
      }
      const report = await checkFleetCves(components, deps.cveOptions);
      return okEnvelope(
        'proxmox_check_fleet_cves',
        `Matched ${report.matches.length} CVE(s) across ${report.checkedComponents} component(s).`,
        report as unknown as Record<string, unknown>
      );
    },
    proxmox_diff_config: async (args, ctx) => {
      const params = asParams(args);
      const loc = resolveBaselineFileLocation(
        asString(params.baseline_path, ''),
        buildBaselineLocationDirs(deps, params)
      );
      const verified = readVerifiedBaselineDocument(
        loc.resolvedPath,
        buildConfigDiffOptions(params, loc.allowedBaseDir, deps.diffOptions)
      );
      const liveConfig = await resolveDiffLiveConfig({ args, params, ctx, deps, verified });
      const report = diffVerifiedBaselineObject(liveConfig, verified);
      return okEnvelope(
        'proxmox_diff_config',
        report.drifted
          ? `Detected ${report.changes.length} config drift item(s).`
          : 'No config drift.',
        report as unknown as Record<string, unknown>
      );
    },
    proxmox_evaluate_change_blast_radius: async (args, ctx) => {
      const params = asParams(args);
      const input = await resolveLiveBlastRadiusInput(args, params, ctx, deps);
      const report = evaluateChangeBlastRadius(input);
      return okEnvelope(
        'proxmox_evaluate_change_blast_radius',
        `Classified blast radius as ${report.riskLevel}.`,
        report as unknown as Record<string, unknown>
      );
    },
    proxmox_audit_vmware_migration: (args) => {
      const report = auditVmwareMigration(asParams(args) as unknown as VmwareMigrationInput);
      return okEnvelope(
        'proxmox_audit_vmware_migration',
        `VMware migration (${report.phase}) ready=${String(report.ready)}.`,
        report as unknown as Record<string, unknown>
      );
    },
  };
}

function asDocArgString(
  args: Record<string, unknown>,
  params: Record<string, unknown>,
  key: string
): string {
  const top = asString(args[key], '').trim();
  return top !== '' ? top : asString(params[key], '').trim();
}

function asDocArgNumber(
  args: Record<string, unknown>,
  params: Record<string, unknown>,
  key: string
): number | undefined {
  return asOptionalNumber(args[key]) ?? asOptionalNumber(params[key]);
}

function findPveDocsTarget(
  ctx: ProxmoxServerContext,
  requestedId: string
): FleetTarget | undefined {
  if (requestedId !== '') {
    const exact = ctx.inventory.targets.find((t) => t.id === requestedId);
    return exact?.kind === 'pve' ? exact : undefined;
  }
  return ctx.inventory.targets.find((t) => t.kind === 'pve');
}

function resolveLocalPveSchemaFetcher(
  args: Record<string, unknown>,
  ctx: ProxmoxServerContext,
  deps: LiveRoHandlersDeps
): (() => Promise<string>) | undefined {
  const requestedId = asString(args.target_id, '').trim();
  if (requestedId === '' && deps.docsOffline !== true) {
    return undefined;
  }
  const pveTarget = findPveDocsTarget(ctx, requestedId);
  if (pveTarget === undefined) {
    return undefined;
  }
  return () => deps.clientPool.getClient(pveTarget).getText('/pve-docs/api-viewer/apidoc.js');
}

function buildDocsGroundingDeps(
  args: Record<string, unknown>,
  ctx: ProxmoxServerContext,
  deps: LiveRoHandlersDeps
): DocsGroundingDeps {
  const localSchemaFetcher = resolveLocalPveSchemaFetcher(args, ctx, deps);
  return {
    ...(deps.docsFetchFn ? { fetchFn: deps.docsFetchFn } : {}),
    ...(deps.docsDnsLookupFn ? { dnsLookupFn: deps.docsDnsLookupFn } : {}),
    ...(localSchemaFetcher ? { localSchemaFetcher } : {}),
    ...(deps.nowMs ? { nowMs: deps.nowMs } : {}),
  };
}

function parseProductFilter(raw: string): ProxmoxDocProductFilter | undefined {
  return raw === 'all' || raw === 'pve' || raw === 'pbs' ? raw : undefined;
}

function parseSingleProduct(raw: string): ProxmoxDocProduct | undefined {
  return raw === 'pve' || raw === 'pbs' ? raw : undefined;
}

function parseKindFilter(raw: string): ProxmoxDocKindFilter | undefined {
  return raw === 'all' || raw === 'api' || raw === 'guide' ? raw : undefined;
}

function extractCommonDocsFields(
  args: Record<string, unknown>,
  params: Record<string, unknown>,
  offline: boolean
): { readonly method?: string; readonly targetId?: string; readonly offline?: boolean } {
  const method = asDocArgString(args, params, 'method');
  const targetId = asString(args.target_id, '').trim();
  return {
    ...(method !== '' ? { method } : {}),
    ...(targetId !== '' ? { targetId } : {}),
    ...(offline ? { offline: true } : {}),
  };
}

function buildDocsSearchParams(
  args: Record<string, unknown>,
  offline: boolean
): Parameters<typeof searchProxmoxDocs>[1] {
  const params = asParams(args);
  const product = parseProductFilter(asDocArgString(args, params, 'product'));
  const kind = parseKindFilter(asDocArgString(args, params, 'kind'));
  const maxResults = asDocArgNumber(args, params, 'max_results');
  return {
    query: asDocArgString(args, params, 'query'),
    ...(product ? { product } : {}),
    ...(kind ? { kind } : {}),
    ...(maxResults !== undefined ? { maxResults } : {}),
    ...extractCommonDocsFields(args, params, offline),
  };
}

function buildDocsTopicParams(
  args: Record<string, unknown>,
  offline: boolean
): Parameters<typeof getProxmoxDocTopic>[1] {
  const params = asParams(args);
  const product = parseSingleProduct(asDocArgString(args, params, 'product'));
  const maxCharacters = asDocArgNumber(args, params, 'max_characters');
  return {
    docPathOrUrl: asDocArgString(args, params, 'doc_path_or_url'),
    ...(product ? { product } : {}),
    ...(maxCharacters !== undefined ? { maxCharacters } : {}),
    ...extractCommonDocsFields(args, params, offline),
  };
}

function buildDocsGroundingHandlers(deps: LiveRoHandlersDeps): Record<string, ToolHandlerFn> {
  const cache = deps.docsCache ?? new ProxmoxDocsCache();
  const offline = deps.docsOffline === true;
  return {
    proxmox_search_docs: async (args, ctx) => {
      const data = await searchProxmoxDocs(
        cache,
        buildDocsSearchParams(args, offline),
        buildDocsGroundingDeps(args, ctx, deps)
      );
      return okEnvelope(
        'proxmox_search_docs',
        `Returned ${String(data.total_returned)} Proxmox doc match(es) (${String(data.source)}).`,
        data
      );
    },
    proxmox_get_doc_topic: async (args, ctx) => {
      const data = await getProxmoxDocTopic(
        cache,
        buildDocsTopicParams(args, offline),
        buildDocsGroundingDeps(args, ctx, deps)
      );
      return okEnvelope(
        'proxmox_get_doc_topic',
        `Fetched Proxmox ${String(data.kind)} documentation topic.`,
        data
      );
    },
  };
}

export function createLiveRoHandlers(deps: LiveRoHandlersDeps): Record<string, ToolHandlerFn> {
  return {
    ...buildDiagnosticRoHandlers(deps),
    ...buildPbsAndQueryHandlers(deps),
    ...buildAuditAndMigrationHandlers(deps),
    ...buildDocsGroundingHandlers(deps),
  };
}
