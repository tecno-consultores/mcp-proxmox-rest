// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { FleetTarget } from '../config/inventory.js';
import type { TargetClientPool } from '../proxmox/liveCollector.js';
import { assertTripleLockWriteGate } from '../proxmox/safeMode.js';
import { pollUpidTask, type UpidPollOptions } from '../proxmox/upidPoller.js';
import { EXIT_CONFIG, EXIT_GUARDRAIL, ProxmoxSecurityError } from '../security/errors.js';
import type { ProxmoxServerContext, ToolHandlerFn } from '../server.js';
import { evaluateChangeBlastRadius, type BlastRadiusInput } from '../services/blastRadius.js';
import { resolveContextTarget } from './liveRoHandlers.js';
import type { ToolOutputEnvelope } from './outputEnvelope.js';

export interface LiveMutationHandlersDeps {
  readonly clientPool: TargetClientPool;
  readonly pollOptions?: UpidPollOptions;
}

const PROTECTED_TAGS: ReadonlySet<string> = new Set(['prod', 'protected', 'quorum', 'pinned']);

function asParams(args: Record<string, unknown>): Record<string, unknown> {
  return (args.params as Record<string, unknown> | undefined) ?? {};
}

function asString(value: unknown, fallback = ''): string {
  return typeof value === 'string' ? value : fallback;
}

function asStringArray(value: unknown): readonly string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : [];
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

function assertNotProtectedTags(tags: readonly string[], override: boolean): void {
  const hasProtected = tags.some((t) => PROTECTED_TAGS.has(t.trim().toLowerCase()));
  if (hasProtected && !override) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      'Target workload carries a protected tag; explicit override_protected_tags=true required.',
      EXIT_GUARDRAIL
    );
  }
}

function guardLiveMutation(args: Record<string, unknown>, ctx: ProxmoxServerContext): FleetTarget {
  const target = resolveContextTarget(ctx, args);
  assertTripleLockWriteGate({
    globalAllowWrites: ctx.allowWrites,
    target,
    ...(ctx.principal ? { principal: ctx.principal } : {}),
    requiredScope: 'proxmox:mutate',
  });
  return target;
}

function extractUpid(payload: unknown): string {
  if (payload !== null && typeof payload === 'object') {
    const data = (payload as Record<string, unknown>).data;
    return typeof data === 'string' ? data : '';
  }
  return '';
}

interface SnapshotSpec {
  readonly action: string;
  readonly node: string;
  readonly kind: string;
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

async function handleManageSnapshot(
  args: Record<string, unknown>,
  ctx: ProxmoxServerContext,
  deps: LiveMutationHandlersDeps
): Promise<ToolOutputEnvelope> {
  const target = guardLiveMutation(args, ctx);
  const params = asParams(args);
  const spec: SnapshotSpec = {
    action: asString(params.action, 'create'),
    node: assertRequiredString(params.node, 'node'),
    kind: params.kind === 'lxc' ? 'lxc' : 'qemu',
    vmid: typeof params.vmid === 'number' ? params.vmid : 0,
    snapname: assertRequiredString(params.snapname, 'snapname'),
  };
  if (spec.action !== 'create') {
    assertNotProtectedTags(asStringArray(params.tags), params.override_protected_tags === true);
  }
  const endpoint = buildSnapshotEndpoint(spec);
  if (args.dry_run !== false) {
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
  return {
    mode: 'vzdump',
    endpoint: `/api2/json/nodes/${encodeURIComponent(node)}/vzdump`,
    pollNode: node,
    body: { vmid: params.vmid, storage: asString(params.storage, 'pbs'), mode: 'snapshot' },
  };
}

async function handleTriggerBackupOrVerify(
  args: Record<string, unknown>,
  ctx: ProxmoxServerContext,
  deps: LiveMutationHandlersDeps
): Promise<ToolOutputEnvelope> {
  const target = guardLiveMutation(args, ctx);
  const spec = resolveBackupJobSpec(asParams(args));
  if (args.dry_run !== false) {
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

function assertSafeBlastRadius(params: Record<string, unknown>): Record<string, unknown> {
  const blastInput = params.blast_radius as BlastRadiusInput | undefined;
  if (blastInput === undefined) {
    return { riskLevel: 'LOW', reasons: [] };
  }
  const blast = evaluateChangeBlastRadius(blastInput);
  if (blast.riskLevel === 'DESTRUCTIVE' && params.override_destructive !== true) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      'Live migration blocked: blast radius classified as DESTRUCTIVE.',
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
  const target = guardLiveMutation(args, ctx);
  const params = asParams(args);
  const node = assertRequiredString(params.node, 'node');
  const targetNode = assertRequiredString(params.target_node, 'target_node');
  const vmid = typeof params.vmid === 'number' ? params.vmid : 0;
  const kind = params.kind === 'lxc' ? 'lxc' : 'qemu';
  assertNotProtectedTags(asStringArray(params.tags), params.override_protected_tags === true);
  const blast = assertSafeBlastRadius(params);
  const endpoint = `/api2/json/nodes/${encodeURIComponent(node)}/${kind}/${vmid}/migrate`;
  if (args.dry_run !== false) {
    return okEnvelope(
      'proxmox_live_migrate_workload',
      `Dry-run migration planned for ${kind}/${vmid} (${node} -> ${targetNode}).`,
      { dry_run: true, target_id: target.id, endpoint, target_node: targetNode, blast }
    );
  }
  const data = await runUpidTrackedPost(deps, {
    target,
    node,
    endpoint,
    body: { target: targetNode, online: 1 },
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
