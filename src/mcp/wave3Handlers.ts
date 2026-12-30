// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { FleetTarget } from '../config/inventory.js';
import { collectLiveCisInput, type TargetClientPool } from '../proxmox/liveCollector.js';
import { PlanStore } from '../proxmox/planStore.js';
import {
  assertTripleLockWriteGate,
  createSignedRemediationPlan,
  executeSafeModePlan,
  type ApprovalMode,
  type NonceConsumer,
  type SafeModeCallbacks,
  type SafeModePlanInput,
  type SignedGuestTarget,
  type SignedRemediationPlan,
} from '../proxmox/safeMode.js';
import { EXIT_CONFIG, EXIT_GUARDRAIL, ProxmoxSecurityError } from '../security/errors.js';
import type { ScopedPrincipal } from '../security/rbac.js';
import type { SemaphoreDispatchRequest, SemaphoreRestClient } from '../semaphore/client.js';
import type { ProxmoxServerContext, ToolHandlerFn } from '../server.js';
import { evaluateCisAudit, type CisAuditReport } from '../services/cisAudit.js';
import {
  DEFAULT_EXPORT_DIR,
  assertConfinedExportDir,
  writeComplianceArtifacts0600,
} from '../services/complianceExport.js';
import { generateRemediationBundle } from '../services/remediationExport.js';
import type { ToolOutputEnvelope } from './outputEnvelope.js';

export type SafeModeCallbacksFactory = (
  target: FleetTarget,
  plan: SignedRemediationPlan,
  params: Readonly<Record<string, unknown>>,
  plannedBody?: Readonly<Record<string, unknown>>
) => SafeModeCallbacks;

export type ApprovalCodeNotifierFn = (info: {
  readonly planId: string;
  readonly targetId: string;
  readonly action: string;
  readonly approvalCode: string;
  readonly expiresAtMs: number;
}) => void;

export interface Wave3HandlersDeps {
  readonly planSigningSecret: string;
  readonly approvalMode?: ApprovalMode;
  readonly planStore?: PlanStore;
  readonly nonceStore?: NonceConsumer;
  readonly clientPool?: TargetClientPool;
  readonly exportDir?: string;
  readonly approvalCodeNotifier?: ApprovalCodeNotifierFn;
  readonly safeModeCallbacks?: SafeModeCallbacks;
  readonly safeModeCallbacksFactory?: SafeModeCallbacksFactory;
  readonly semaphoreClient?: SemaphoreRestClient;
  readonly nowMs?: () => number;
}

const DEFAULT_APPROVAL_NOTIFIER: ApprovalCodeNotifierFn = (info) => {
  process.stderr.write(
    `[mcp-proxmox-safe-mode] Plan ${info.planId} (${info.action} on ${info.targetId}) approval code: ${info.approvalCode}\n`
  );
};

function asParams(args: Record<string, unknown>): Record<string, unknown> {
  return (args.params as Record<string, unknown> | undefined) ?? {};
}

function okEnvelope(
  tool: string,
  summary: string,
  data: Record<string, unknown>,
  warnings: readonly string[] = []
): ToolOutputEnvelope {
  return { ok: true, tool, status: 'OK', summary, data, warnings: [...warnings] };
}

function failEnvelope(
  tool: string,
  status: 'WRITES_DISABLED' | 'NOT_CONFIGURED' | 'ERROR',
  summary: string
): ToolOutputEnvelope {
  return { ok: false, tool, status, summary, data: {}, warnings: [] };
}

function findTarget(ctx: ProxmoxServerContext, targetId?: string): FleetTarget | undefined {
  if (targetId === undefined || targetId === '') {
    return ctx.inventory.targets[0];
  }
  return ctx.inventory.targets.find((t) => t.id === targetId);
}

interface CallbackResolveInput {
  readonly target: FleetTarget;
  readonly plan: SignedRemediationPlan;
  readonly params: Record<string, unknown>;
  readonly plannedBody?: Readonly<Record<string, unknown>>;
}

function resolveCallbacksForApply(
  input: CallbackResolveInput,
  deps: Wave3HandlersDeps
): SafeModeCallbacks | undefined {
  if (deps.safeModeCallbacks !== undefined) {
    return deps.safeModeCallbacks;
  }
  return deps.safeModeCallbacksFactory?.(input.target, input.plan, input.params, input.plannedBody);
}

function requirePrincipal(ctx: ProxmoxServerContext) {
  if (ctx.principal === undefined) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      'WRITES_DISABLED: Operation requires an authenticated principal.',
      EXIT_GUARDRAIL
    );
  }
  return ctx.principal;
}

function firstString(...values: readonly unknown[]): string {
  for (const v of values) {
    if (typeof v === 'string' && v.length > 0) {
      return v;
    }
  }
  return '';
}

function resolveStringArray(primary: unknown, secondary?: unknown): readonly string[] {
  if (Array.isArray(primary)) {
    return primary as string[];
  }
  return Array.isArray(secondary) ? (secondary as string[]) : [];
}

function isPlainBody(value: unknown): value is Readonly<Record<string, unknown>> {
  return value !== undefined && value !== null && typeof value === 'object';
}

function parseOptionalMethod(val: unknown): 'POST' | 'PUT' | undefined {
  return val === 'POST' || val === 'PUT' ? val : undefined;
}

function resolveOptionalVerifyFields(
  p: Record<string, unknown>
): Partial<Pick<SafeModePlanInput, 'verifyEndpoint' | 'verifyField' | 'verifyExpected'>> {
  const verifyEndpoint = firstString(p.verifyEndpoint, p.verify_endpoint);
  const verifyField = firstString(p.verifyField, p.verify_field);
  const verifyExpected = p.verifyExpected !== undefined ? p.verifyExpected : p.verify_expected;
  return {
    ...(verifyEndpoint !== '' ? { verifyEndpoint } : {}),
    ...(verifyField !== '' ? { verifyField } : {}),
    ...(verifyExpected !== undefined ? { verifyExpected } : {}),
  };
}

function resolveOptionalPlanFields(
  p: Record<string, unknown>
): Partial<
  Pick<
    SafeModePlanInput,
    | 'method'
    | 'endpoint'
    | 'body'
    | 'ttlSeconds'
    | 'verifyEndpoint'
    | 'verifyField'
    | 'verifyExpected'
  >
> {
  const out: {
    method?: 'POST' | 'PUT';
    endpoint?: string;
    body?: Readonly<Record<string, unknown>>;
    ttlSeconds?: number;
  } = {};
  const method = parseOptionalMethod(p.method);
  if (method !== undefined) out.method = method;
  if (typeof p.endpoint === 'string') out.endpoint = p.endpoint;
  if (isPlainBody(p.body)) out.body = p.body;
  if (typeof p.ttlSeconds === 'number') out.ttlSeconds = p.ttlSeconds;
  return { ...out, ...resolveOptionalVerifyFields(p) };
}

function resolvePlanInput(args: Record<string, unknown>): SafeModePlanInput {
  const p = asParams(args);
  return {
    targetId: firstString(p.targetId, p.target_id, args.target_id),
    action: firstString(p.action),
    resourceId: firstString(p.resourceId, p.resource_id) || 'cluster',
    findingIds: resolveStringArray(p.findingIds, p.finding_ids),
    tags: resolveStringArray(p.tags),
    guest: (p.guest as SignedGuestTarget | null | undefined) ?? null,
    ...resolveOptionalPlanFields(p),
  };
}

function toPublicPlanSummary(plan: SignedRemediationPlan): Record<string, unknown> {
  return {
    plan_id: plan.planId,
    target_id: plan.targetId,
    action: plan.action,
    resource_id: plan.resourceId,
    guest: plan.guest,
    method: plan.method,
    endpoint: plan.endpoint,
    finding_ids: [...plan.findingIds],
    tags: [...plan.tags],
    created_at_ms: plan.createdAtMs,
    expires_at_ms: plan.expiresAtMs,
    protected_tag_hit: plan.protectedTagHit,
    iac_managed: plan.iacManaged,
    ...(plan.iacHclSnippet ? { iac_hcl_snippet: plan.iacHclSnippet } : {}),
  };
}

function notifyRemediationCodeIfNeeded(
  deps: Wave3HandlersDeps,
  plan: SignedRemediationPlan,
  stored: ReturnType<PlanStore['put']>
): void {
  if ((deps.approvalMode ?? 'code-only') !== 'code-only') {
    return;
  }
  const notify = deps.approvalCodeNotifier ?? DEFAULT_APPROVAL_NOTIFIER;
  notify({
    planId: stored.planId,
    targetId: plan.targetId,
    action: plan.action,
    approvalCode: stored.approvalCode,
    expiresAtMs: plan.expiresAtMs,
  });
}

function handlePlanRemediation(
  args: Record<string, unknown>,
  ctx: ProxmoxServerContext,
  deps: Wave3HandlersDeps,
  planStore: PlanStore
): ToolOutputEnvelope {
  const principal = requirePrincipal(ctx);
  const nowMs = deps.nowMs ? deps.nowMs() : Date.now();
  const planInput = resolvePlanInput(args);
  const target = resolveRequiredTarget(ctx, planInput.targetId);
  if (target.kind === 'pdm') {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      "Safe Mode remediation planning is disabled for read-only 'pdm' targets.",
      EXIT_GUARDRAIL
    );
  }
  const boundInput: SafeModePlanInput = { ...planInput, targetId: target.id };
  const plan = createSignedRemediationPlan(boundInput, deps.planSigningSecret, nowMs);
  const stored = planStore.put(plan, deps.planSigningSecret, nowMs, {
    ...(boundInput.body !== undefined ? { plannedBody: boundInput.body } : {}),
    domain: 'remediation',
    principalId: principal.principalId,
  });
  notifyRemediationCodeIfNeeded(deps, plan, stored);
  return okEnvelope(
    'proxmox_plan_remediation',
    `Created server-stored signed plan ${plan.planId} (TTL <= 300s). Approval code emitted out-of-band.`,
    toPublicPlanSummary(plan)
  );
}

function resolveRequiredTarget(ctx: ProxmoxServerContext, targetId: string): FleetTarget {
  if (targetId === '') {
    const first = ctx.inventory.targets[0];
    if (first === undefined) {
      throw new ProxmoxSecurityError(
        'INVALID_CONFIG',
        'No inventory targets configured.',
        EXIT_CONFIG
      );
    }
    return first;
  }
  const found = ctx.inventory.targets.find((t) => t.id === targetId);
  if (found === undefined) {
    throw new ProxmoxSecurityError('INVALID_CONFIG', `Unknown target '${targetId}'.`, EXIT_CONFIG);
  }
  return found;
}

function formatSafeApplySummary(
  planId: string,
  receipt: Awaited<ReturnType<typeof executeSafeModePlan>>
): string {
  if (receipt.applied === true) {
    return `Applied plan ${planId} and verified post-fix (snapshot ${receipt.snapshotId}).`;
  }
  if (receipt.applied === 'unknown') {
    return `Plan ${planId} status UNKNOWN after UPID poll timeout (automatic rollback skipped; inspect manually).`;
  }
  return `Rolled back plan ${planId} to ${receipt.snapshotId}.`;
}

function formatSafeApplyEnvelope(
  planId: string,
  receipt: Awaited<ReturnType<typeof executeSafeModePlan>>
): ToolOutputEnvelope {
  const ok = receipt.applied === true;
  return {
    ok,
    tool: 'proxmox_apply_planned_change',
    status: ok ? 'OK' : 'ERROR',
    summary: formatSafeApplySummary(planId, receipt),
    data: receipt as unknown as Record<string, unknown>,
    warnings: [...receipt.warnings],
  };
}

function requirePlanId(params: Record<string, unknown>): string {
  const planId = typeof params.plan_id === 'string' ? params.plan_id.trim() : '';
  if (planId === '') {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      "Missing required parameter 'plan_id'.",
      EXIT_CONFIG
    );
  }
  return planId;
}

function peekRequiredPlan(
  planStore: PlanStore,
  planId: string,
  nowMs: number,
  principalId: string
): SignedRemediationPlan {
  const preview = planStore.peek(planId, nowMs, { domain: 'remediation', principalId });
  if (preview === null) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `Remediation plan '${planId}' was not found, expired, or not authorized for this principal/domain.`,
      EXIT_GUARDRAIL
    );
  }
  return preview;
}

function assertOptionalTargetIdMatchesPlan(
  args: Record<string, unknown>,
  planTargetId: string
): void {
  const requested = typeof args.target_id === 'string' ? args.target_id.trim() : '';
  if (requested !== '' && requested !== planTargetId) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `Requested target_id '${requested}' does not match signed plan target '${planTargetId}'.`,
      EXIT_GUARDRAIL
    );
  }
}

interface ApplyExecutionBundle {
  readonly plan: SignedRemediationPlan;
  readonly principalId: string;
  readonly params: Record<string, unknown>;
  readonly ctx: ProxmoxServerContext;
  readonly deps: Wave3HandlersDeps;
  readonly planStore: PlanStore;
  readonly callbacks: SafeModeCallbacks;
  readonly nowMs: number;
}

async function consumeAndExecutePlan(bundle: ApplyExecutionBundle): Promise<ToolOutputEnvelope> {
  const { plan, principalId, params, ctx, deps, planStore, callbacks, nowMs } = bundle;
  const approvalMode = deps.approvalMode ?? 'code-only';
  const approvalCode = typeof params.approval_code === 'string' ? params.approval_code : undefined;
  const receipt = await executeSafeModePlan(
    plan,
    deps.planSigningSecret,
    {
      approvalMode,
      approvalCodeVerified: approvalMode === 'code-only',
      overrideProtectedTags: params.override_protected_tags === true,
      ...(ctx.elicitApproval ? { elicitApproval: ctx.elicitApproval } : {}),
      ...(deps.nonceStore ? { nonceStore: deps.nonceStore } : {}),
      onApprovedConsume: () => {
        planStore.consume({
          planId: plan.planId,
          ...(approvalCode !== undefined ? { approvalCode } : {}),
          signingSecret: deps.planSigningSecret,
          nowMs,
          requireCode: approvalMode === 'code-only',
          domain: 'remediation',
          principalId,
        });
      },
      nowMs,
    },
    callbacks
  );
  return formatSafeApplyEnvelope(plan.planId, receipt);
}

function assertHasMutateScope(principal: ScopedPrincipal): void {
  if (!principal.scopes.has('proxmox:mutate')) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `WRITES_DISABLED: Principal '${principal.principalId}' lacks scope 'proxmox:mutate'.`,
      EXIT_GUARDRAIL
    );
  }
}

async function handleApplyPlannedChange(
  args: Record<string, unknown>,
  ctx: ProxmoxServerContext,
  deps: Wave3HandlersDeps,
  planStore: PlanStore
): Promise<ToolOutputEnvelope> {
  const principal = requirePrincipal(ctx);
  assertHasMutateScope(principal);
  const params = asParams(args);
  const planId = requirePlanId(params);
  const nowMs = deps.nowMs ? deps.nowMs() : Date.now();
  const preview = peekRequiredPlan(planStore, planId, nowMs, principal.principalId);
  assertOptionalTargetIdMatchesPlan(args, preview.targetId);
  const target = findTarget(ctx, preview.targetId);
  if (target === undefined) {
    return failEnvelope(
      'proxmox_apply_planned_change',
      'ERROR',
      `Unknown target '${preview.targetId}'.`
    );
  }
  assertTripleLockWriteGate({
    globalAllowWrites: ctx.allowWrites,
    target,
    principal,
    requiredScope: 'proxmox:mutate',
  });
  const plannedBody = planStore.peekBody(planId, nowMs, {
    domain: 'remediation',
    principalId: principal.principalId,
  });
  const callbacks = resolveCallbacksForApply(
    {
      target,
      plan: preview,
      params,
      ...(plannedBody !== undefined ? { plannedBody } : {}),
    },
    deps
  );
  if (callbacks === undefined) {
    return failEnvelope(
      'proxmox_apply_planned_change',
      'NOT_CONFIGURED',
      'Safe Mode callbacks not configured.'
    );
  }
  return consumeAndExecutePlan({
    plan: preview,
    principalId: principal.principalId,
    params,
    ctx,
    deps,
    planStore,
    callbacks,
    nowMs,
  });
}

function parseExplicitSemaphoreMode(mode: unknown): 'check' | 'apply' | undefined {
  return mode === 'apply' || mode === 'check' ? mode : undefined;
}

function assertNoSemaphoreModeConflict(
  dryRun: unknown,
  explicitMode: 'check' | 'apply' | undefined
): void {
  if (dryRun === false && explicitMode === 'check') {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      "Conflicting Semaphore flags: dry_run=false cannot override explicit params.mode='check'.",
      EXIT_CONFIG
    );
  }
}

function resolveSemaphoreMode(
  args: Record<string, unknown>,
  params: Record<string, unknown>
): 'check' | 'apply' {
  const explicitMode = parseExplicitSemaphoreMode(params.mode);
  assertNoSemaphoreModeConflict(args.dry_run, explicitMode);
  if (typeof args.dry_run === 'boolean') {
    return args.dry_run ? 'check' : 'apply';
  }
  return explicitMode ?? 'check';
}

function pickDryRunTaskId(
  args: Record<string, unknown>,
  p: Record<string, unknown>
): Pick<SemaphoreDispatchRequest, 'dryRunTaskId'> {
  const raw = args.dry_run_task_id ?? p.dry_run_task_id;
  return typeof raw === 'number' ? { dryRunTaskId: raw } : {};
}

function pickOptionalSemaphoreExtras(
  args: Record<string, unknown>,
  p: Record<string, unknown>
): Pick<SemaphoreDispatchRequest, 'dryRunTaskId' | 'message'> {
  return {
    ...pickDryRunTaskId(args, p),
    ...(typeof p.message === 'string' ? { message: p.message } : {}),
  };
}

function parseSemaphoreRequest(args: Record<string, unknown>): SemaphoreDispatchRequest {
  const p = asParams(args);
  const rawTemplateId = args.template_id ?? p.template_id;
  return {
    templateId: Number(rawTemplateId),
    mode: resolveSemaphoreMode(args, p),
    ...pickOptionalSemaphoreExtras(args, p),
  };
}

function resolveSemaphoreGateTarget(
  args: Record<string, unknown>,
  ctx: ProxmoxServerContext
): FleetTarget {
  const targetId = firstString(args.target_id, asParams(args).target_id).trim();
  if (targetId === '') {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      "WRITES_DISABLED: Semaphore apply mode requires an explicit 'target_id' configured with allow_writes=true.",
      EXIT_GUARDRAIL
    );
  }
  const found = ctx.inventory.targets.find((t) => t.id === targetId);
  if (found === undefined) {
    throw new ProxmoxSecurityError('INVALID_CONFIG', `Unknown target '${targetId}'.`, EXIT_CONFIG);
  }
  return found;
}

async function handleSemaphoreRun(
  args: Record<string, unknown>,
  ctx: ProxmoxServerContext,
  deps: Wave3HandlersDeps
): Promise<ToolOutputEnvelope> {
  if (deps.semaphoreClient === undefined) {
    return failEnvelope(
      'proxmox_semaphore_run_template',
      'NOT_CONFIGURED',
      'Semaphore REST connector is not configured.'
    );
  }
  const req = parseSemaphoreRequest(args);
  if (req.mode === 'apply') {
    assertTripleLockWriteGate({
      globalAllowWrites: ctx.allowWrites,
      target: resolveSemaphoreGateTarget(args, ctx),
      principal: requirePrincipal(ctx),
      requiredScope: 'proxmox:semaphore',
    });
  }
  const receipt = await deps.semaphoreClient.dispatchTemplate(req);
  return okEnvelope(
    'proxmox_semaphore_run_template',
    `Dispatched Semaphore template ${receipt.templateId} (${receipt.mode}) as task #${receipt.taskId}.`,
    receipt as unknown as Record<string, unknown>
  );
}

function resolveOptionalCisTarget(
  args: Record<string, unknown>,
  ctx: ProxmoxServerContext
): FleetTarget | undefined {
  const requestedId = typeof args.target_id === 'string' ? args.target_id.trim() : '';
  if (requestedId === '') {
    return ctx.inventory.targets[0];
  }
  const found = findTarget(ctx, requestedId);
  if (found === undefined) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `Unknown target '${requestedId}'.`,
      EXIT_CONFIG
    );
  }
  return found;
}

async function computeServerSideCisReport(
  args: Record<string, unknown>,
  ctx: ProxmoxServerContext,
  deps: Wave3HandlersDeps
): Promise<{ readonly targetId: string; readonly report: CisAuditReport }> {
  const target = resolveOptionalCisTarget(args, ctx);
  if (target === undefined || deps.clientPool === undefined) {
    return {
      targetId: target?.id ?? 'fleet',
      report: evaluateCisAudit({ checks: {} }),
    };
  }
  const cisInput = await collectLiveCisInput(deps.clientPool.getClient(target), target);
  return { targetId: target.id, report: evaluateCisAudit(cisInput) };
}

function selectBundleTargets(
  args: Record<string, unknown>,
  ctx: ProxmoxServerContext
): readonly FleetTarget[] {
  const requestedId = typeof args.target_id === 'string' ? args.target_id.trim() : '';
  if (requestedId === '') {
    return ctx.inventory.targets;
  }
  const target = ctx.inventory.targets.find((t) => t.id === requestedId);
  if (target === undefined) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `Unknown target '${requestedId}'.`,
      EXIT_CONFIG
    );
  }
  return [target];
}

async function handleExportComplianceSarif(
  args: Record<string, unknown>,
  ctx: ProxmoxServerContext,
  deps: Wave3HandlersDeps
): Promise<ToolOutputEnvelope> {
  const params = asParams(args);
  const requestedDir = typeof params.output_dir === 'string' ? params.output_dir : undefined;
  const safeDir = assertConfinedExportDir(requestedDir, deps.exportDir ?? DEFAULT_EXPORT_DIR);
  const { targetId, report } = await computeServerSideCisReport(args, ctx, deps);
  const hosts = Array.isArray(params.host_fqdns) ? (params.host_fqdns as string[]) : undefined;
  const exported = writeComplianceArtifacts0600(safeDir, targetId, report, hosts);
  return okEnvelope(
    'proxmox_export_compliance_sarif',
    `Exported 0600 SARIF 2.1.0 (${exported.findingCount} finding(s)) to ${exported.sarifPath}.`,
    exported as unknown as Record<string, unknown>
  );
}

export function createWave3Handlers(deps: Wave3HandlersDeps): Record<string, ToolHandlerFn> {
  const planStore = deps.planStore ?? new PlanStore();
  return {
    proxmox_plan_remediation: (args, ctx) => handlePlanRemediation(args, ctx, deps, planStore),
    proxmox_export_remediation_bundle: (args, ctx) => {
      const findingIds = (asParams(args).finding_ids as string[] | undefined) ?? [];
      const bundle = generateRemediationBundle(selectBundleTargets(args, ctx), findingIds);
      return okEnvelope(
        'proxmox_export_remediation_bundle',
        'Generated Ansible inventory, curated playbook, and bpg/proxmox HCL bundle.',
        bundle as unknown as Record<string, unknown>
      );
    },
    proxmox_export_compliance_sarif: (args, ctx) => handleExportComplianceSarif(args, ctx, deps),
    proxmox_apply_planned_change: (args, ctx) =>
      handleApplyPlannedChange(args, ctx, deps, planStore),
    proxmox_semaphore_list_templates: async () => {
      if (deps.semaphoreClient === undefined) {
        return failEnvelope(
          'proxmox_semaphore_list_templates',
          'NOT_CONFIGURED',
          'Semaphore REST connector is not configured.'
        );
      }
      const templates = await deps.semaphoreClient.listAllowlistedTemplates();
      return okEnvelope(
        'proxmox_semaphore_list_templates',
        `Listed ${templates.length} allowlisted Semaphore template(s).`,
        { templates }
      );
    },
    proxmox_semaphore_run_template: (args, ctx) => handleSemaphoreRun(args, ctx, deps),
  };
}
