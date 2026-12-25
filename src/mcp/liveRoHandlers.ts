// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { FleetTarget } from '../config/inventory.js';
import {
  collectLiveCisInput,
  collectLiveComponents,
  collectLiveFleetSnapshot,
  collectLiveTaskLogs,
  correlateInventoryPbsSnapshots,
  type TargetClientPool,
} from '../proxmox/liveCollector.js';
import { assertReadonlyApiQuery } from '../proxmox/readonlyGuard.js';
import { EXIT_CONFIG, EXIT_GUARDRAIL, ProxmoxSecurityError } from '../security/errors.js';
import type { DnsLookupAllFn } from '../security/externalFetch.js';
import { redactUnknown } from '../security/redactor.js';
import type { ProxmoxServerContext, ToolHandlerFn } from '../server.js';
import { evaluateChangeBlastRadius, type BlastRadiusInput } from '../services/blastRadius.js';
import { evaluateCisAudit, type CisEvaluationInput } from '../services/cisAudit.js';
import { diffConfigAgainstBaseline, type ConfigDiffOptions } from '../services/configDiff.js';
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

async function resolveDiagnosticSnapshot(
  args: Record<string, unknown>,
  ctx: ProxmoxServerContext,
  deps: LiveRoHandlersDeps
): Promise<FleetDiagnosticInput> {
  const provided = asParams(args).snapshot as FleetDiagnosticInput | undefined;
  if (provided !== undefined) {
    return provided;
  }
  const target = resolveContextTarget(ctx, args);
  const client = deps.clientPool.getClient(target);
  const snap = await collectLiveFleetSnapshot(client, target, deps.nowMs?.());
  return target.kind === 'pve'
    ? correlateInventoryPbsSnapshots(snap, ctx.inventory, deps.clientPool, deps.nowMs?.())
    : snap;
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

function buildDiagnosticRoHandlers(deps: LiveRoHandlersDeps): Record<string, ToolHandlerFn> {
  return {
    proxmox_get_cluster_health: async (args, ctx) => {
      const snap = await resolveDiagnosticSnapshot(args, ctx, deps);
      return okEnvelope(
        'proxmox_get_cluster_health',
        'Collected cluster health and quorum telemetry.',
        analyzeClusterHealth(snap.quorate, snap.nodes, snap.failedTaskCount, snap.nowMs)
      );
    },
    proxmox_inspect_storage_and_ceph: async (args, ctx) => {
      const snap = await resolveDiagnosticSnapshot(args, ctx, deps);
      return okEnvelope(
        'proxmox_inspect_storage_and_ceph',
        'Inspected storage pools, Ceph health, SMART status, and orphan disks.',
        analyzeStorageAndCeph(snap.storagePools, snap.disks, snap.cephHealth)
      );
    },
    proxmox_inspect_workloads: async (args, ctx) => {
      const snap = await resolveDiagnosticSnapshot(args, ctx, deps);
      return okEnvelope(
        'proxmox_inspect_workloads',
        'Inspected QEMU VMs and LXC workloads.',
        analyzeWorkloads(
          snap.workloads,
          asOptionalNumber(args.limit),
          asOptionalNumber(args.offset)
        )
      );
    },
    proxmox_inspect_network_and_firewall: async (args, ctx) => {
      const snap = await resolveDiagnosticSnapshot(args, ctx, deps);
      return okEnvelope(
        'proxmox_inspect_network_and_firewall',
        'Inspected datacenter/node bridges, firewall posture, and admin port exposure.',
        analyzeNetworkAndFirewall(snap.datacenterFirewallEnabled, snap.firewallRules, snap.bridges)
      );
    },
    proxmox_inspect_ha_and_replication: async (args, ctx) => {
      const snap = await resolveDiagnosticSnapshot(args, ctx, deps);
      return okEnvelope(
        'proxmox_inspect_ha_and_replication',
        'Audited HA quorum and N+1 failover headroom.',
        analyzeHaAndReplication(snap)
      );
    },
    proxmox_run_360_diagnostics: async (args, ctx) => {
      const snap = await resolveDiagnosticSnapshot(args, ctx, deps);
      const report = run360Diagnostics(
        snap,
        asOptionalNumber(args.limit),
        asOptionalNumber(args.offset)
      );
      return okEnvelope('proxmox_run_360_diagnostics', 'Completed 360 fleet diagnostics.', report);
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
    search.set(key, String(val));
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
      const payload = redactUnknown(await deps.clientPool.getClient(target).getJson(fullApiPath));
      return okEnvelope('proxmox_query_readonly', `Executed RO GET ${fullApiPath}.`, {
        target_id: target.id,
        plan: { ...plan, apiPath: fullApiPath },
        payload,
      });
    },
    proxmox_inspect_pbs_datastores: async (args, ctx) => {
      const snap = await resolveDiagnosticSnapshot(args, ctx, deps);
      const pbs = analyzePbsAndBackupCoverage(
        snap.pbsDatastores,
        snap.workloads,
        snap.backups,
        snap.rpoHours
      );
      return okEnvelope('proxmox_inspect_pbs_datastores', 'Inspected PBS datastore health.', pbs);
    },
    proxmox_audit_backup_coverage: async (args, ctx) => {
      const snap = await resolveDiagnosticSnapshot(args, ctx, deps);
      const coverage = analyzePbsAndBackupCoverage(
        snap.pbsDatastores,
        snap.workloads,
        snap.backups,
        snap.rpoHours
      );
      return okEnvelope(
        'proxmox_audit_backup_coverage',
        'Correlated PVE workloads against PBS backup RPO and verification.',
        coverage
      );
    },
    proxmox_inspect_snapshots_and_orphans: async (args, ctx) => {
      const snap = await resolveDiagnosticSnapshot(args, ctx, deps);
      const snapshots = analyzeSnapshots(snap.snapshots, snap.staleSnapshotDays);
      const storage = analyzeStorageAndCeph(snap.storagePools, snap.disks, snap.cephHealth);
      return okEnvelope(
        'proxmox_inspect_snapshots_and_orphans',
        'Inspected stale snapshots, locked guests, and orphan disks.',
        { ...snapshots, orphanDisks: storage.orphanDisks }
      );
    },
    proxmox_get_task_logs: async (args, ctx) => {
      const params = asParams(args);
      const target = resolveContextTarget(ctx, args);
      const node = asString(params.node, '');
      const limit = asOptionalNumber(args.limit);
      const upid = asString(params.upid, '');
      const result = await collectLiveTaskLogs(deps.clientPool.getClient(target), target, {
        ...(node !== '' ? { node } : {}),
        ...(limit !== undefined ? { limit } : {}),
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
      let liveConfig = params.live_config as Record<string, unknown> | undefined;
      if (liveConfig === undefined) {
        liveConfig = (await resolveDiagnosticSnapshot(args, ctx, deps)) as unknown as Record<
          string,
          unknown
        >;
      }
      const report = diffConfigAgainstBaseline(
        liveConfig,
        asString(params.baseline_path, ''),
        deps.diffOptions
      );
      return okEnvelope(
        'proxmox_diff_config',
        report.drifted
          ? `Detected ${report.changes.length} config drift item(s).`
          : 'No config drift.',
        report as unknown as Record<string, unknown>
      );
    },
    proxmox_evaluate_change_blast_radius: (args) => {
      const report = evaluateChangeBlastRadius(asParams(args) as unknown as BlastRadiusInput);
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
