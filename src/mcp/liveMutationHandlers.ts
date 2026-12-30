// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { FleetTarget } from '../config/inventory.js';
import { collectLiveFleetSnapshot, type TargetClientPool } from '../proxmox/liveCollector.js';
import { assertTripleLockWriteGate } from '../proxmox/safeMode.js';
import { pollUpidTask, type UpidPollOptions } from '../proxmox/upidPoller.js';
import { EXIT_CONFIG, EXIT_GUARDRAIL, ProxmoxSecurityError } from '../security/errors.js';
import { assertNotProtectedTags, parseProxmoxTagsString } from '../security/policy.js';
import type { ProxmoxServerContext, ToolHandlerFn } from '../server.js';
import { evaluateChangeBlastRadius, type BlastRadiusInput } from '../services/blastRadius.js';
import { asRecord } from '../util/coerce.js';
import { resolveContextTarget } from './liveRoHandlers.js';
import type { ToolOutputEnvelope } from './outputEnvelope.js';

export interface LiveMutationHandlersDeps {
  readonly clientPool: TargetClientPool;
  readonly pollOptions?: UpidPollOptions;
}

function asParams(args: Record<string, unknown>): Record<string, unknown> {
  return (args.params as Record<string, unknown> | undefined) ?? {};
}

function asString(value: unknown, fallback = ''): string {
  return typeof value === 'string' ? value : fallback;
}

function okEnvelope(
  tool: string,
  summary: string,
  data: Record<string, unknown>,
  warnings: readonly string[] = []
): ToolOutputEnvelope {
  return { ok: true, tool, status: 'OK', summary, data, warnings: [...warnings] };
}

function assertRequiredString(value: unknown, field: string): string {
  const str = asString(value, '').trim();
  if (str === '') {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `Missing required parameter '${field}'.`,
      EXIT_CONFIG
    );
  }
  return str;
}

function assertRequiredVmid(value: unknown): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 100) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      "Missing or invalid required parameter 'vmid' (expected integer >= 100).",
      EXIT_CONFIG
    );
  }
  return value;
}

function requirePrincipal(ctx: ProxmoxServerContext) {
  if (ctx.principal === undefined) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      'WRITES_DISABLED: Live mutation requires an authenticated principal with proxmox:mutate scope.',
      EXIT_GUARDRAIL
    );
  }
  return ctx.principal;
}

function resolveMutationTarget(
  args: Record<string, unknown>,
  ctx: ProxmoxServerContext,
  isDryRun: boolean
): FleetTarget {
  const target = resolveContextTarget(ctx, args);
  if (isDryRun) {
    return target;
  }
  assertTripleLockWriteGate({
    globalAllowWrites: ctx.allowWrites,
    target,
    principal: requirePrincipal(ctx),
    requiredScope: 'proxmox:mutate',
  });
  return target;
}

function extractUpid(payload: unknown): string {
  const data = asRecord(payload).data;
  return typeof data === 'string' ? data : '';
}

interface WorkloadLocator {
  readonly target: FleetTarget;
  readonly node: string;
  readonly kind: 'qemu' | 'lxc';
  readonly vmid: number;
}

async function fetchAuthoritativeWorkloadConfig(
  deps: LiveMutationHandlersDeps,
  loc: WorkloadLocator
): Promise<Record<string, unknown>> {
  const client = deps.clientPool.getClient(loc.target);
  const cfgPath = `/api2/json/nodes/${encodeURIComponent(loc.node)}/${loc.kind}/${loc.vmid}/config`;
  const payload = await client.getJson(cfgPath);
  return asRecord(asRecord(payload).data);
}

function asStringArray(value: unknown): readonly string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : [];
}

async function assertLiveWorkloadTagsAllowed(
  deps: LiveMutationHandlersDeps,
  loc: WorkloadLocator,
  params: Record<string, unknown>
): Promise<Record<string, unknown>> {
  const cfg = await fetchAuthoritativeWorkloadConfig(deps, loc);
  const liveTags = parseProxmoxTagsString(cfg.tags);
  const mergedTags = [...liveTags, ...asStringArray(params.tags)];
  assertNotProtectedTags(mergedTags, params.override_protected_tags === true);
  return cfg;
}

interface SnapshotSpec {
  readonly action: string;
  readonly node: string;
  readonly kind: 'qemu' | 'lxc';
  readonly vmid: number;
  readonly snapname: string;
}

interface UpidPostSpec {
  readonly target: FleetTarget;
  readonly node: string;
  readonly endpoint: string;
  readonly body?: Readonly<Record<string, unknown>>;
}

function buildSnapshotEndpoint(spec: SnapshotSpec): string {
  const base = `/api2/json/nodes/${encodeURIComponent(spec.node)}/${spec.kind}/${spec.vmid}/snapshot`;
  if (spec.action === 'rollback') {
    return `${base}/${encodeURIComponent(spec.snapname)}/rollback`;
  }
  if (spec.action === 'delete') {
    return `${base}/${encodeURIComponent(spec.snapname)}`;
  }
  return base;
}

async function runUpidTrackedPost(
  deps: LiveMutationHandlersDeps,
  spec: UpidPostSpec
): Promise<Record<string, unknown>> {
  const client = deps.clientPool.getClient(spec.target);
  const response = await client.postJson(spec.endpoint, spec.body);
  const upid = extractUpid(response);
  if (upid === '') {
    return { executed: true, endpoint: spec.endpoint, upid: null };
  }
  const polled = await pollUpidTask(client, spec.node, upid, deps.pollOptions);
  return { executed: true, endpoint: spec.endpoint, upid, task: polled };
}

async function executeSnapshotDelete(
  deps: LiveMutationHandlersDeps,
  target: FleetTarget,
  node: string,
  endpoint: string
): Promise<Record<string, unknown>> {
  const client = deps.clientPool.getClient(target);
  const upid = extractUpid(await client.deleteJson(endpoint));
  if (upid === '') {
    return { executed: true, endpoint, upid: null };
  }
  const task = await pollUpidTask(client, node, upid, deps.pollOptions);
  return { executed: true, endpoint, upid, task };
}

async function executeSnapshotAction(
  deps: LiveMutationHandlersDeps,
  target: FleetTarget,
  spec: SnapshotSpec,
  endpoint: string
): Promise<Record<string, unknown>> {
  if (spec.action === 'delete') {
    return executeSnapshotDelete(deps, target, spec.node, endpoint);
  }
  const body = spec.action === 'create' ? { snapname: spec.snapname } : undefined;
  return runUpidTrackedPost(deps, {
    target,
    node: spec.node,
    endpoint,
    ...(body ? { body } : {}),
  });
}

function assertTargetKindForMutation(
  target: FleetTarget,
  expected: 'pve' | 'pbs',
  operation: string
): void {
  if (target.kind !== expected) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `Operation '${operation}' requires target kind '${expected}'; target '${target.id}' is '${target.kind}'.`,
      EXIT_GUARDRAIL
    );
  }
}

async function handleManageSnapshot(
  args: Record<string, unknown>,
  ctx: ProxmoxServerContext,
  deps: LiveMutationHandlersDeps
): Promise<ToolOutputEnvelope> {
  const isDryRun = args.dry_run !== false;
  const target = resolveMutationTarget(args, ctx, isDryRun);
  assertTargetKindForMutation(target, 'pve', 'proxmox_manage_snapshot');
  const params = asParams(args);
  const spec: SnapshotSpec = {
    action: asString(params.action, 'create'),
    node: assertRequiredString(params.node, 'node'),
    kind: params.kind === 'lxc' ? 'lxc' : 'qemu',
    vmid: assertRequiredVmid(params.vmid),
    snapname: assertRequiredString(params.snapname, 'snapname'),
  };
  await assertLiveWorkloadTagsAllowed(
    deps,
    { target, node: spec.node, kind: spec.kind, vmid: spec.vmid },
    params
  );
  const endpoint = buildSnapshotEndpoint(spec);
  if (isDryRun) {
    return okEnvelope(
      'proxmox_manage_snapshot',
      `Dry-run snapshot '${spec.action}' planned for ${spec.kind}/${spec.vmid}@${spec.node}.`,
      {
        dry_run: true,
        target_id: target.id,
        action: spec.action,
        endpoint,
        snapname: spec.snapname,
      }
    );
  }
  const data = await executeSnapshotAction(deps, target, spec, endpoint);
  return okEnvelope(
    'proxmox_manage_snapshot',
    `Executed snapshot '${spec.action}' on ${spec.kind}/${spec.vmid}@${spec.node}.`,
    data
  );
}

interface BackupJobSpec {
  readonly mode: 'vzdump' | 'pbs_verify';
  readonly endpoint: string;
  readonly pollNode: string;
  readonly body?: Readonly<Record<string, unknown>>;
}

function resolveBackupJobSpec(params: Record<string, unknown>): BackupJobSpec {
  if (params.mode === 'pbs_verify') {
    const datastore = assertRequiredString(params.datastore, 'datastore');
    return {
      mode: 'pbs_verify',
      endpoint: `/api2/json/admin/datastore/${encodeURIComponent(datastore)}/verify`,
      pollNode: 'localhost',
    };
  }
  const node = assertRequiredString(params.node, 'node');
  const vmid = assertRequiredVmid(params.vmid);
  return {
    mode: 'vzdump',
    endpoint: `/api2/json/nodes/${encodeURIComponent(node)}/vzdump`,
    pollNode: node,
    body: { vmid, storage: asString(params.storage, 'pbs'), mode: 'snapshot' },
  };
}

async function handleTriggerBackupOrVerify(
  args: Record<string, unknown>,
  ctx: ProxmoxServerContext,
  deps: LiveMutationHandlersDeps
): Promise<ToolOutputEnvelope> {
  const isDryRun = args.dry_run !== false;
  const target = resolveMutationTarget(args, ctx, isDryRun);
  const spec = resolveBackupJobSpec(asParams(args));
  assertTargetKindForMutation(
    target,
    spec.mode === 'pbs_verify' ? 'pbs' : 'pve',
    `proxmox_trigger_backup_or_verify(${spec.mode})`
  );
  if (isDryRun) {
    return okEnvelope(
      'proxmox_trigger_backup_or_verify',
      `Dry-run ${spec.mode} planned for target '${target.id}'.`,
      { dry_run: true, target_id: target.id, mode: spec.mode, endpoint: spec.endpoint }
    );
  }
  const data = await runUpidTrackedPost(deps, {
    target,
    node: spec.pollNode,
    endpoint: spec.endpoint,
    ...(spec.body ? { body: spec.body } : {}),
  });
  return okEnvelope(
    'proxmox_trigger_backup_or_verify',
    `Triggered ${spec.mode} on target '${target.id}'.`,
    data
  );
}

const DEFAULT_BLAST_BASE: BlastRadiusInput = Object.freeze({
  action: 'live_migrate',
  totalVotingNodes: 3,
  onlineVotingNodes: 3,
  nodesRemovedByAction: 0,
  clusterRamTotalGb: 128,
  clusterRamUsedGb: 32,
  targetNodeRamTotalGb: 0,
  cephDegraded: false,
});

function isWorkloadLocked(cfg: Record<string, unknown>): boolean {
  return typeof cfg.lock === 'string' && cfg.lock.trim() !== '';
}

function buildAuthoritativeBlastInput(
  cfg: Record<string, unknown>,
  callerBlast?: BlastRadiusInput
): BlastRadiusInput {
  const base = callerBlast ?? DEFAULT_BLAST_BASE;
  const hasLock = isWorkloadLocked(cfg);
  return {
    ...base,
    action: 'live_migrate',
    onlineVotingNodes: hasLock ? Math.min(1, base.totalVotingNodes) : base.onlineVotingNodes,
    nodesRemovedByAction: hasLock
      ? Math.max(1, base.nodesRemovedByAction)
      : base.nodesRemovedByAction,
    cephDegraded: base.cephDegraded === true || cfg.ceph_degraded === true,
    workloadTags: parseProxmoxTagsString(cfg.tags),
  };
}

function buildBlastBaseFromClusterSnap(
  snap: Awaited<ReturnType<typeof collectLiveFleetSnapshot>>,
  node: string
): BlastRadiusInput {
  const onlineNodes = snap.nodes.filter((n) => n.online);
  const totalRamGb = onlineNodes.reduce((sum, n) => sum + n.ramTotalGb, 0);
  const usedRamGb = onlineNodes.reduce((sum, n) => sum + n.ramUsedGb, 0);
  const sourceNode = snap.nodes.find((n) => n.node === node);
  return {
    action: 'live_migrate',
    totalVotingNodes: snap.nodes.length,
    onlineVotingNodes: onlineNodes.length,
    nodesRemovedByAction: 0,
    clusterRamTotalGb: Math.max(1, totalRamGb),
    clusterRamUsedGb: usedRamGb,
    targetNodeRamTotalGb: sourceNode?.ramTotalGb ?? 0,
    cephDegraded: snap.cephHealth === 'HEALTH_WARN' || snap.cephHealth === 'HEALTH_ERR',
  };
}

function rethrowBlastTelemetryFailure(err: unknown): never {
  const detail = err instanceof Error ? err.message : 'telemetry error';
  throw new ProxmoxSecurityError(
    'PERMISSION_DENIED',
    `Live migration blocked: unable to verify authoritative cluster blast radius (${detail}).`,
    EXIT_GUARDRAIL
  );
}

async function resolveLiveClusterBlastBase(
  deps: LiveMutationHandlersDeps,
  target: FleetTarget,
  node: string,
  failClosedOnError: boolean
): Promise<BlastRadiusInput | null> {
  try {
    const snap = await collectLiveFleetSnapshot(
      deps.clientPool.getClient(target),
      target,
      undefined,
      'blast'
    );
    return snap.nodes.length === 0 ? null : buildBlastBaseFromClusterSnap(snap, node);
  } catch (err) {
    if (failClosedOnError) {
      rethrowBlastTelemetryFailure(err);
    }
    return null;
  }
}

function mergeWorstCaseBlast(live: BlastRadiusInput, caller: BlastRadiusInput): BlastRadiusInput {
  const action = caller.action ?? live.action;
  return {
    ...(action !== undefined ? { action } : {}),
    totalVotingNodes: Math.min(live.totalVotingNodes, caller.totalVotingNodes),
    onlineVotingNodes: Math.min(live.onlineVotingNodes, caller.onlineVotingNodes),
    nodesRemovedByAction: Math.max(live.nodesRemovedByAction, caller.nodesRemovedByAction),
    clusterRamTotalGb: Math.min(live.clusterRamTotalGb, caller.clusterRamTotalGb),
    clusterRamUsedGb: Math.max(live.clusterRamUsedGb, caller.clusterRamUsedGb),
    targetNodeRamTotalGb: Math.max(live.targetNodeRamTotalGb, caller.targetNodeRamTotalGb),
    cephDegraded: live.cephDegraded === true || caller.cephDegraded === true,
  };
}

function selectEffectiveBlastBase(
  liveBase: BlastRadiusInput | null,
  callerBlast?: BlastRadiusInput
): BlastRadiusInput {
  if (liveBase !== null && callerBlast !== undefined) {
    return mergeWorstCaseBlast(liveBase, callerBlast);
  }
  return liveBase ?? callerBlast ?? DEFAULT_BLAST_BASE;
}

interface BlastCheckContext {
  readonly loc: WorkloadLocator;
  readonly cfg: Record<string, unknown>;
  readonly params: Record<string, unknown>;
  readonly isDryRun: boolean;
}

async function assertAuthoritativeBlastRadius(
  deps: LiveMutationHandlersDeps,
  check: BlastCheckContext
): Promise<Record<string, unknown>> {
  const callerBlast = check.params.blast_radius as BlastRadiusInput | undefined;
  const liveBase = await resolveLiveClusterBlastBase(
    deps,
    check.loc.target,
    check.loc.node,
    !check.isDryRun
  );
  const base = selectEffectiveBlastBase(liveBase, callerBlast);
  const blast = evaluateChangeBlastRadius(buildAuthoritativeBlastInput(check.cfg, base));
  const isBlockedRisk = blast.riskLevel === 'DESTRUCTIVE' || blast.riskLevel === 'HIGH';
  if (isBlockedRisk && check.params.override_destructive !== true) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `Live migration blocked: authoritative blast radius classified as ${blast.riskLevel}.`,
      EXIT_GUARDRAIL
    );
  }
  return blast as unknown as Record<string, unknown>;
}

async function handleLiveMigrateWorkload(
  args: Record<string, unknown>,
  ctx: ProxmoxServerContext,
  deps: LiveMutationHandlersDeps
): Promise<ToolOutputEnvelope> {
  const isDryRun = args.dry_run !== false;
  const target = resolveMutationTarget(args, ctx, isDryRun);
  assertTargetKindForMutation(target, 'pve', 'proxmox_live_migrate_workload');
  const params = asParams(args);
  const node = assertRequiredString(params.node, 'node');
  const targetNode = assertRequiredString(params.target_node, 'target_node');
  const vmid = assertRequiredVmid(params.vmid);
  const kind = params.kind === 'lxc' ? 'lxc' : 'qemu';
  const loc: WorkloadLocator = { target, node, kind, vmid };
  const cfg = await assertLiveWorkloadTagsAllowed(deps, loc, params);
  const blast = await assertAuthoritativeBlastRadius(deps, { loc, cfg, params, isDryRun });
  const endpoint = `/api2/json/nodes/${encodeURIComponent(node)}/${kind}/${vmid}/migrate`;
  const migrateBody =
    kind === 'lxc' ? { target: targetNode, restart: 1 } : { target: targetNode, online: 1 };
  if (isDryRun) {
    return okEnvelope(
      'proxmox_live_migrate_workload',
      `Dry-run migration planned for ${kind}/${vmid} (${node} -> ${targetNode}).`,
      {
        dry_run: true,
        target_id: target.id,
        endpoint,
        target_node: targetNode,
        body: migrateBody,
        blast,
      }
    );
  }
  const data = await runUpidTrackedPost(deps, {
    target,
    node,
    endpoint,
    body: migrateBody,
  });
  return okEnvelope(
    'proxmox_live_migrate_workload',
    `Completed live migration of ${kind}/${vmid} (${node} -> ${targetNode}).`,
    { ...data, blast }
  );
}

export function createLiveMutationHandlers(
  deps: LiveMutationHandlersDeps
): Record<string, ToolHandlerFn> {
  return {
    proxmox_manage_snapshot: (args, ctx) => handleManageSnapshot(args, ctx, deps),
    proxmox_trigger_backup_or_verify: (args, ctx) => handleTriggerBackupOrVerify(args, ctx, deps),
    proxmox_live_migrate_workload: (args, ctx) => handleLiveMigrateWorkload(args, ctx, deps),
  };
}
