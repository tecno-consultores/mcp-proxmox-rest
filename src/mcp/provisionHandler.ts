// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { FleetTarget } from '../config/inventory.js';
import {
  executeGuestProvision,
  needsManualDockerHandoff,
  runProvisionPreflight,
  type ProvisionExecutionOutcome,
  type ProvisionPreflightResult,
} from '../proxmox/guestProvisioner.js';
import type { TargetClientPool } from '../proxmox/liveCollector.js';
import { PlanStore } from '../proxmox/planStore.js';
import {
  buildLxcCloneConfigPayload,
  buildLxcClonePayload,
  buildLxcCreatePayload,
  buildManualDockerNextStep,
  buildProvisionPlanBody,
  buildQemuCloudInitConfigPayload,
  validateProvisionSpec,
  type GuestProvisionSpec,
} from '../proxmox/provisionValidator.js';
import {
  assertTripleLockWriteGate,
  computeBodySha256,
  createSignedRemediationPlan,
  type ApprovalMode,
  type NonceConsumer,
  type SignedRemediationPlan,
} from '../proxmox/safeMode.js';
import type { UpidPollOptions } from '../proxmox/upidPoller.js';
import { EXIT_CONFIG, EXIT_GUARDRAIL, ProxmoxSecurityError } from '../security/errors.js';
import { assertNotProtectedTags, parseProxmoxTagsString } from '../security/policy.js';
import type { ProxmoxServerContext, ToolHandlerFn } from '../server.js';
import { asRecord } from '../util/coerce.js';
import { resolveContextTarget } from './liveRoHandlers.js';
import type { ToolOutputEnvelope } from './outputEnvelope.js';
import type { ApprovalCodeNotifierFn } from './wave3Handlers.js';

export interface ProvisionHandlerDeps {
  readonly clientPool: TargetClientPool;
  readonly planSigningSecret: string;
  readonly approvalMode?: ApprovalMode;
  readonly planStore?: PlanStore;
  readonly nonceStore?: NonceConsumer;
  readonly approvalCodeNotifier?: ApprovalCodeNotifierFn;
  readonly pollOptions?: UpidPollOptions;
  readonly nowMs?: () => number;
}

interface ProvisionCallContext {
  readonly target: FleetTarget;
  readonly spec: GuestProvisionSpec;
  readonly params: Record<string, unknown>;
  readonly ctx: ProxmoxServerContext;
}

const DEFAULT_PROVISION_NOTIFIER: ApprovalCodeNotifierFn = (info) => {
  process.stderr.write(
    `[mcp-proxmox-safe-mode] Provision plan ${info.planId} (${info.action} on ${info.targetId}) approval code: ${info.approvalCode}\n`
  );
};

function assertPveTarget(target: FleetTarget): void {
  if (target.kind !== 'pve') {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `proxmox_provision_guest is forbidden on '${target.kind}' targets (PVE only).`,
      EXIT_GUARDRAIL
    );
  }
}

function requirePrincipal(ctx: ProxmoxServerContext) {
  if (ctx.principal === undefined) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      'WRITES_DISABLED: Live provisioning requires an authenticated principal with proxmox:mutate scope.',
      EXIT_GUARDRAIL
    );
  }
  return ctx.principal;
}

function buildProvisionEndpoint(spec: GuestProvisionSpec, vmid: number): string {
  const encodedNode = encodeURIComponent(spec.node);
  if (spec.kind === 'lxc') {
    return spec.templateVmid !== undefined
      ? `/api2/json/nodes/${encodedNode}/lxc/${spec.templateVmid}/clone`
      : `/api2/json/nodes/${encodedNode}/lxc`;
  }
  return spec.configureExistingVm
    ? `/api2/json/nodes/${encodedNode}/qemu/${vmid}/config`
    : `/api2/json/nodes/${encodedNode}/qemu/${spec.templateVmid!}/clone`;
}

function buildLxcPreviewPayload(spec: GuestProvisionSpec, vmid: number): Record<string, unknown> {
  if (spec.templateVmid === undefined) {
    return buildLxcCreatePayload(spec, vmid);
  }
  return {
    clone: buildLxcClonePayload(spec, vmid),
    config: buildLxcCloneConfigPayload(spec),
    ...(spec.diskGbExplicit ? { resize_disk: 'rootfs', target_disk_gb: spec.diskGb } : {}),
    start: spec.start,
  };
}

function buildPreviewPayload(spec: GuestProvisionSpec, vmid: number): Record<string, unknown> {
  if (spec.kind === 'lxc') {
    return buildLxcPreviewPayload(spec, vmid);
  }
  return {
    clone: spec.configureExistingVm
      ? null
      : {
          template_vmid: spec.templateVmid,
          newid: vmid,
          name: spec.hostname,
          full: 1,
          storage: spec.storage,
        },
    cloud_init_config: buildQemuCloudInitConfigPayload(spec),
    resize_disk: spec.resizeDisk,
    target_disk_gb: spec.diskGb,
    start: spec.start,
  };
}

function notifyIfCodeOnly(
  mode: ApprovalMode,
  deps: ProvisionHandlerDeps,
  plan: SignedRemediationPlan,
  approvalCode: string
): void {
  if (mode !== 'code-only') {
    return;
  }
  const notify = deps.approvalCodeNotifier ?? DEFAULT_PROVISION_NOTIFIER;
  notify({
    planId: plan.planId,
    targetId: plan.targetId,
    action: plan.action,
    approvalCode,
    expiresAtMs: plan.expiresAtMs,
  });
}

function resolvePlanMethod(spec: GuestProvisionSpec): 'POST' | 'PUT' {
  return spec.kind === 'qemu' && spec.configureExistingVm ? 'PUT' : 'POST';
}

function createAndStoreProvisionPlan(
  call: ProvisionCallContext,
  preflight: ProvisionPreflightResult,
  deps: ProvisionHandlerDeps,
  planStore: PlanStore
): {
  readonly plan: SignedRemediationPlan;
  readonly endpoint: string;
  readonly mode: ApprovalMode;
} {
  const nowMs = deps.nowMs ? deps.nowMs() : Date.now();
  const endpoint = buildProvisionEndpoint(call.spec, preflight.vmid);
  const plan = createSignedRemediationPlan(
    {
      targetId: call.target.id,
      action: `provision_${call.spec.kind}`,
      resourceId: `${call.spec.node}/${call.spec.kind}/${preflight.vmid}`,
      findingIds: [],
      tags: call.spec.tags,
      guest: { node: call.spec.node, kind: call.spec.kind, vmid: preflight.vmid },
      method: resolvePlanMethod(call.spec),
      endpoint,
      body: buildProvisionPlanBody(call.spec, preflight.vmid),
    },
    deps.planSigningSecret,
    nowMs
  );
  const principalId = call.ctx.principal?.principalId;
  const stored = planStore.put(plan, deps.planSigningSecret, nowMs, {
    domain: 'provision',
    ...(principalId !== undefined ? { principalId } : {}),
  });
  const mode = deps.approvalMode ?? 'code-only';
  notifyIfCodeOnly(mode, deps, plan, stored.approvalCode);
  return { plan, endpoint, mode };
}

function handleDryRunPreview(
  call: ProvisionCallContext,
  preflight: ProvisionPreflightResult,
  deps: ProvisionHandlerDeps,
  planStore: PlanStore
): ToolOutputEnvelope {
  const { plan, endpoint, mode } = createAndStoreProvisionPlan(call, preflight, deps, planStore);
  const manualNextStep = needsManualDockerHandoff(call.spec, preflight)
    ? buildManualDockerNextStep(call.spec.node, preflight.vmid)
    : undefined;
  return {
    ok: true,
    tool: 'proxmox_provision_guest',
    status: 'OK',
    summary: `Dry-run validated ${call.spec.kind} ${preflight.vmid} ('${call.spec.hostname}') on '${call.spec.node}'; signed plan ${plan.planId} stored.`,
    data: {
      dry_run: true,
      plan_id: plan.planId,
      expires_at_ms: plan.expiresAtMs,
      requires_approval: true,
      approval_mode: mode,
      preflight,
      execution_preview: {
        endpoint,
        payload: buildPreviewPayload(call.spec, preflight.vmid),
      },
      ...(manualNextStep ? { manual_next_step: manualNextStep } : {}),
    },
    warnings: [...preflight.warnings],
  };
}

function planGuestMatches(
  plan: SignedRemediationPlan,
  spec: GuestProvisionSpec,
  vmid: number
): boolean {
  const guest = plan.guest;
  return (
    guest !== null && guest.node === spec.node && guest.kind === spec.kind && guest.vmid === vmid
  );
}

function assertSignedPlanMatchesRequest(
  plan: SignedRemediationPlan,
  target: FleetTarget,
  spec: GuestProvisionSpec,
  vmid: number
): void {
  const expectedBodySha = computeBodySha256(buildProvisionPlanBody(spec, vmid));
  const ok =
    plan.targetId === target.id &&
    plan.action === `provision_${spec.kind}` &&
    planGuestMatches(plan, spec, vmid) &&
    plan.bodySha256 === expectedBodySha;
  if (!ok) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `Provisioning parameters do not match signed plan '${plan.planId}' (tampering blocked).`,
      EXIT_GUARDRAIL
    );
  }
}

async function assertElicitationIfRequired(
  plan: SignedRemediationPlan,
  ctx: ProxmoxServerContext,
  mode: ApprovalMode
): Promise<void> {
  if (mode !== 'elicitation-required') {
    return;
  }
  if (ctx.elicitApproval === undefined) {
    throw new ProxmoxSecurityError(
      'APPROVAL_UNAVAILABLE',
      'MCP client lacks elicitation capability under PROXMOX_APPROVAL_MODE=elicitation-required.',
      EXIT_GUARDRAIL
    );
  }
  const ok = await ctx.elicitApproval(
    `Approve provisioning plan ${plan.planId} (${plan.action} on ${plan.targetId}/${plan.resourceId})?`
  );
  if (!ok) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      'Operator declined human elicitation approval for guest provisioning.',
      EXIT_GUARDRAIL
    );
  }
}

function extractApprovalCodeParam(params: Record<string, unknown>): {
  readonly approvalCode?: string;
} {
  return typeof params.approval_code === 'string' ? { approvalCode: params.approval_code } : {};
}

function pickPrincipalFilter(ctx: ProxmoxServerContext): { readonly principalId?: string } {
  const principalId = ctx.principal?.principalId;
  return principalId !== undefined ? { principalId } : {};
}

async function verifyProvisionApproval(
  plan: SignedRemediationPlan,
  call: ProvisionCallContext,
  deps: ProvisionHandlerDeps,
  planStore: PlanStore
): Promise<void> {
  const nowMs = deps.nowMs ? deps.nowMs() : Date.now();
  const mode = deps.approvalMode ?? 'code-only';
  await assertElicitationIfRequired(plan, call.ctx, mode);
  planStore.consume({
    planId: plan.planId,
    ...extractApprovalCodeParam(call.params),
    signingSecret: deps.planSigningSecret,
    nowMs,
    requireCode: mode === 'code-only',
    domain: 'provision',
    ...pickPrincipalFilter(call.ctx),
  });
  deps.nonceStore?.consumeOnce({
    planId: plan.planId,
    nonce: plan.nonce,
    expiresAtMs: plan.expiresAtMs,
    nowMs,
  });
}

function formatLiveOutcomeEnvelope(outcome: ProvisionExecutionOutcome): ToolOutputEnvelope {
  if (outcome.applied === 'unknown') {
    return {
      ok: false,
      tool: 'proxmox_provision_guest',
      status: 'ERROR',
      summary: `Provisioning ${outcome.kind} ${outcome.vmid} on '${outcome.node}' hit UPID timeout (status UNKNOWN; no destructive rollback).`,
      data: { dry_run: false, ...outcome },
      warnings: [...outcome.warnings],
    };
  }
  if (outcome.applied === false) {
    return {
      ok: false,
      tool: 'proxmox_provision_guest',
      status: 'ERROR',
      summary: `Provisioning ${outcome.kind} ${outcome.vmid} on '${outcome.node}' stopped after partial step failure (created=${String(outcome.created)}; no destructive rollback).`,
      data: { dry_run: false, ...outcome },
      warnings: [...outcome.warnings],
    };
  }
  const suffix = outcome.manual_next_step ? ' (stopped pending manual Nesting+keyctl toggle)' : '';
  return {
    ok: true,
    tool: 'proxmox_provision_guest',
    status: 'OK',
    summary: `Provisioned ${outcome.kind} ${outcome.vmid} on '${outcome.node}'${suffix}.`,
    data: { dry_run: false, ...outcome },
    warnings: [...outcome.warnings],
  };
}

function requireSignedPlanFromStore(
  params: Record<string, unknown>,
  planStore: PlanStore,
  nowMs: number,
  principalId: string
): SignedRemediationPlan {
  const planId = typeof params.plan_id === 'string' ? params.plan_id.trim() : '';
  if (planId === '') {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      "Live provisioning (dry_run=false) requires 'plan_id' from a dry_run=true preview.",
      EXIT_CONFIG
    );
  }
  const plan = planStore.peek(planId, nowMs, { domain: 'provision', principalId });
  if (plan === null) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `Provisioning plan '${planId}' was not found, expired, or not authorized for this principal/domain.`,
      EXIT_GUARDRAIL
    );
  }
  return plan;
}

async function assertExistingVmNotProtected(
  client: ReturnType<TargetClientPool['getClient']>,
  spec: GuestProvisionSpec,
  override: boolean
): Promise<void> {
  if (!spec.configureExistingVm || spec.vmid === undefined) {
    return;
  }
  const cfgPath = `/api2/json/nodes/${encodeURIComponent(spec.node)}/${spec.kind}/${spec.vmid}/config`;
  const data = asRecord(asRecord(await client.getJson(cfgPath)).data);
  assertNotProtectedTags(parseProxmoxTagsString(data.tags), override);
}

async function handleLiveProvisionApply(
  call: ProvisionCallContext,
  deps: ProvisionHandlerDeps,
  planStore: PlanStore
): Promise<ToolOutputEnvelope> {
  const principal = requirePrincipal(call.ctx);
  assertTripleLockWriteGate({
    globalAllowWrites: call.ctx.allowWrites,
    target: call.target,
    principal,
    requiredScope: 'proxmox:mutate',
  });
  const nowMs = deps.nowMs ? deps.nowMs() : Date.now();
  const plan = requireSignedPlanFromStore(call.params, planStore, nowMs, principal.principalId);
  const pinnedVmid = call.spec.vmid ?? plan.guest?.vmid;
  if (pinnedVmid === undefined) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `Signed plan '${plan.planId}' is missing guest VMID.`,
      EXIT_GUARDRAIL
    );
  }
  assertSignedPlanMatchesRequest(plan, call.target, call.spec, pinnedVmid);
  const pinnedSpec: GuestProvisionSpec = { ...call.spec, vmid: pinnedVmid };
  const client = deps.clientPool.getClient(call.target);
  await assertExistingVmNotProtected(
    client,
    pinnedSpec,
    call.params.override_protected_tags === true
  );
  const preflight = await runProvisionPreflight(client, pinnedSpec);
  await verifyProvisionApproval(plan, call, deps, planStore);
  const outcome = await executeGuestProvision(client, pinnedSpec, preflight, deps.pollOptions);
  return formatLiveOutcomeEnvelope(outcome);
}

export function createProvisionGuestHandler(deps: ProvisionHandlerDeps): ToolHandlerFn {
  const planStore = deps.planStore ?? new PlanStore();
  return async (args, ctx) => {
    const target = resolveContextTarget(ctx, args);
    assertPveTarget(target);
    const params = asRecord(args.params);
    const spec = validateProvisionSpec(params);
    const call: ProvisionCallContext = { target, spec, params, ctx };
    if (args.dry_run !== false) {
      const preflight = await runProvisionPreflight(deps.clientPool.getClient(target), spec);
      return handleDryRunPreview(call, preflight, deps, planStore);
    }
    return handleLiveProvisionApply(call, deps, planStore);
  };
}
