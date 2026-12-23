// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { FleetTarget } from '../config/inventory.js';
import {
  assertTripleLockWriteGate,
  createSignedRemediationPlan,
  executeSafeModePlan,
  type ApprovalMode,
  type NonceConsumer,
  type SafeModeCallbacks,
  type SafeModePlanInput,
  type SignedRemediationPlan,
} from '../proxmox/safeMode.js';
import type { SemaphoreDispatchRequest, SemaphoreRestClient } from '../semaphore/client.js';
import type { ProxmoxServerContext, ToolHandlerFn } from '../server.js';
import type { CisAuditReport } from '../services/cisAudit.js';
import { writeComplianceArtifacts0600 } from '../services/complianceExport.js';
import { generateRemediationBundle } from '../services/remediationExport.js';
import type { ToolOutputEnvelope } from './outputEnvelope.js';

export type SafeModeCallbacksFactory = (
  target: FleetTarget,
  plan: SignedRemediationPlan,
  params: Record<string, unknown>
) => SafeModeCallbacks;

export interface Wave3HandlersDeps {
  readonly planSigningSecret: string;
  readonly approvalMode?: ApprovalMode;
  readonly semaphoreClient?: SemaphoreRestClient;
  readonly safeModeCallbacks?: SafeModeCallbacks;
  readonly safeModeCallbacksFactory?: SafeModeCallbacksFactory;
  readonly nonceStore?: NonceConsumer;
  readonly nowMs?: () => number;
}

function asParams(args: Record<string, unknown>): Record<string, unknown> {
  return (args.params as Record<string, unknown> | undefined) ?? {};
}

function findTarget(ctx: ProxmoxServerContext, targetId: string): FleetTarget | undefined {
  return ctx.inventory.targets.find((t) => t.id === targetId);
}

function failEnvelope(
  tool: string,
  status: ToolOutputEnvelope['status'],
  summary: string
): ToolOutputEnvelope {
  return { ok: false, tool, status, summary, data: {}, warnings: [] };
}

function okEnvelope(
  tool: string,
  summary: string,
  data: Record<string, unknown>,
  warnings: readonly string[] = []
): ToolOutputEnvelope {
  return { ok: true, tool, status: 'OK', summary, data, warnings: [...warnings] };
}

function resolveCallbacksForApply(
  target: FleetTarget,
  plan: SignedRemediationPlan,
  params: Record<string, unknown>,
  deps: Wave3HandlersDeps
): SafeModeCallbacks | undefined {
  if (deps.safeModeCallbacks !== undefined) {
    return deps.safeModeCallbacks;
  }
  return deps.safeModeCallbacksFactory?.(target, plan, params);
}

function handleApplyPlannedChange(
  args: Record<string, unknown>,
  ctx: ProxmoxServerContext,
  deps: Wave3HandlersDeps
): Promise<ToolOutputEnvelope> | ToolOutputEnvelope {
  const params = asParams(args);
  const plan = params.plan as SignedRemediationPlan;
  const target = findTarget(ctx, plan.targetId);
  if (target === undefined) {
    return failEnvelope(
      'proxmox_apply_planned_change',
      'ERROR',
      `Unknown target '${plan.targetId}'.`
    );
  }
  assertTripleLockWriteGate({
    globalAllowWrites: ctx.allowWrites,
    target,
    ...(ctx.principal ? { principal: ctx.principal } : {}),
    requiredScope: 'proxmox:mutate',
  });
  const callbacks = resolveCallbacksForApply(target, plan, params, deps);
  if (callbacks === undefined) {
    return failEnvelope(
      'proxmox_apply_planned_change',
      'NOT_CONFIGURED',
      'Safe Mode callbacks not configured.'
    );
  }
  return runSafeApply(plan, params, deps, callbacks);
}

function extractApprovalFlags(params: Record<string, unknown>) {
  return {
    explicitApproved: params.explicit_approved === true,
    overrideProtectedTags: params.override_protected_tags === true,
    ...(typeof params.approval_code === 'string' ? { approvalCode: params.approval_code } : {}),
  };
}

function buildSafeExecutionRequest(params: Record<string, unknown>, deps: Wave3HandlersDeps) {
  return {
    approvalMode: deps.approvalMode ?? 'code-only',
    ...extractApprovalFlags(params),
    ...(deps.nonceStore ? { nonceStore: deps.nonceStore } : {}),
    ...(deps.nowMs ? { nowMs: deps.nowMs() } : {}),
  };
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

async function runSafeApply(
  plan: SignedRemediationPlan,
  params: Record<string, unknown>,
  deps: Wave3HandlersDeps,
  callbacks: SafeModeCallbacks
): Promise<ToolOutputEnvelope> {
  const receipt = await executeSafeModePlan(
    plan,
    deps.planSigningSecret,
    buildSafeExecutionRequest(params, deps),
    callbacks
  );
  return formatSafeApplyEnvelope(plan.planId, receipt);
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
  if (!ctx.allowWrites) {
    return failEnvelope('proxmox_semaphore_run_template', 'WRITES_DISABLED', 'Writes disabled.');
  }
  const req = asParams(args) as unknown as SemaphoreDispatchRequest;
  const receipt = await deps.semaphoreClient.dispatchTemplate(req);
  return okEnvelope(
    'proxmox_semaphore_run_template',
    `Dispatched Semaphore template ${receipt.templateId} (${receipt.mode}) as task #${receipt.taskId}.`,
    receipt as unknown as Record<string, unknown>
  );
}

export function createWave3Handlers(deps: Wave3HandlersDeps): Record<string, ToolHandlerFn> {
  return {
    proxmox_plan_remediation: (args) => {
      const input = asParams(args) as unknown as SafeModePlanInput;
      const plan = createSignedRemediationPlan(
        input,
        deps.planSigningSecret,
        deps.nowMs ? deps.nowMs() : Date.now()
      );
      return okEnvelope(
        'proxmox_plan_remediation',
        `Created signed plan ${plan.planId} (TTL <= 300s).`,
        plan as unknown as Record<string, unknown>
      );
    },
    proxmox_export_remediation_bundle: (args, ctx) => {
      const findingIds = (asParams(args).finding_ids as string[] | undefined) ?? [];
      const bundle = generateRemediationBundle(ctx.inventory.targets, findingIds);
      return okEnvelope(
        'proxmox_export_remediation_bundle',
        'Generated Ansible inventory, curated playbook, and bpg/proxmox HCL bundle.',
        bundle as unknown as Record<string, unknown>
      );
    },
    proxmox_export_compliance_sarif: (args) => {
      const params = asParams(args);
      const outputDir =
        typeof params.output_dir === 'string' ? params.output_dir : '/tmp/mcp-proxmox-compliance';
      const targetId = typeof args.target_id === 'string' ? args.target_id : 'fleet';
      const cisReport = params.cis_report as CisAuditReport;
      const hosts = params.host_fqdns as string[] | undefined;
      const exported = writeComplianceArtifacts0600(outputDir, targetId, cisReport, hosts);
      return okEnvelope(
        'proxmox_export_compliance_sarif',
        `Exported 0600 SARIF 2.1.0 (${exported.findingCount} finding(s)) to ${exported.sarifPath}.`,
        exported as unknown as Record<string, unknown>
      );
    },
    proxmox_apply_planned_change: (args, ctx) => handleApplyPlannedChange(args, ctx, deps),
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
