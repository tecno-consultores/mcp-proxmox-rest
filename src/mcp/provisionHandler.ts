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
import { redactString } from '../security/redactor.js';
import type { ProxmoxServerContext, ToolHandlerFn } from '../server.js';
import {
  buildDefaultManifestFilename,
  buildManifestFromProvision,
  resolveDefaultManifestDir,
  validateManifestWriteTarget,
  writeGuestManifest0600,
  type ManifestLifecycleStage,
  type WorkloadMetadata,
} from '../services/guestBlueprint.js';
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
  readonly manifestDir?: string;
  readonly nowMs?: () => number;
}

interface ProvisionManifestRequest {
  readonly exportManifest: boolean;
  readonly manifestSubdir?: string;
  readonly filename?: string;
  readonly workloadMetadata?: WorkloadMetadata;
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

function parseOptStr(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  return trimmed !== '' ? trimmed : undefined;
}

const PROVISION_META_KEYS: readonly string[] = Object.freeze([
  'role',
  'stack',
  'hostgrid_profile',
  'notes',
]);

function parseProvisionWorkloadMetadata(value: unknown): WorkloadMetadata | undefined {
  if (value === null || typeof value !== 'object') {
    return undefined;
  }
  const rec = asRecord(value);
  const out: Record<string, string> = {};
  for (const key of PROVISION_META_KEYS) {
    const val = parseOptStr(rec[key]);
    if (val !== undefined) {
      out[key] = val;
    }
  }
  return out;
}

function assertExportManifestFlags(
  exportManifest: boolean,
  manifestSubdir?: string,
  filename?: string
): void {
  if (!exportManifest && (manifestSubdir !== undefined || filename !== undefined)) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      "'manifest_subdir' and 'filename' require export_manifest=true.",
      EXIT_CONFIG
    );
  }
}

function pickManifestReqExtras(
  manifestSubdir?: string,
  filename?: string,
  workloadMetadata?: WorkloadMetadata
): Omit<ProvisionManifestRequest, 'exportManifest'> {
  return {
    ...(manifestSubdir !== undefined ? { manifestSubdir } : {}),
    ...(filename !== undefined ? { filename } : {}),
    ...(workloadMetadata !== undefined ? { workloadMetadata } : {}),
  };
}

function parseProvisionManifestRequest(params: Record<string, unknown>): ProvisionManifestRequest {
  const exportManifest = params.export_manifest === true;
  const manifestSubdir = parseOptStr(params.manifest_subdir);
  const filename = parseOptStr(params.filename);
  assertExportManifestFlags(exportManifest, manifestSubdir, filename);
  return {
    exportManifest,
    ...pickManifestReqExtras(
      manifestSubdir,
      filename,
      parseProvisionWorkloadMetadata(params.workload_metadata)
    ),
  };
}

function buildPortableNetworkOpt(net: GuestProvisionSpec['network']): Record<string, unknown> {
  const out: Record<string, unknown> = {
    bridge: net.bridge,
    ip: net.ip,
    firewall: net.firewall,
    name: net.name,
  };
  if (net.gw) out.gw = net.gw;
  if (net.ip6) out.ip6 = net.ip6;
  if (net.gw6) out.gw6 = net.gw6;
  if (net.vlanTag !== undefined) out.vlan_tag = net.vlanTag;
  return out;
}

function buildPortableLxcFields(spec: GuestProvisionSpec): Record<string, unknown> {
  const out: Record<string, unknown> = {
    unprivileged: spec.unprivileged,
    approve_privileged_lxc: spec.approvePrivilegedLxc,
    require_docker_features: spec.requireDockerFeatures,
  };
  if (spec.swapMb !== undefined) out.swap_mb = spec.swapMb;
  if (spec.nameserver) out.nameserver = spec.nameserver;
  return out;
}

function buildPortableKindFields(spec: GuestProvisionSpec): Record<string, unknown> {
  if (spec.kind === 'lxc') {
    return buildPortableLxcFields(spec);
  }
  return {
    configure_existing_vm: spec.configureExistingVm,
    ciuser: spec.ciuser,
    resize_disk: spec.resizeDisk,
  };
}

function buildPortableIdentityScalars(spec: GuestProvisionSpec): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (spec.sshPublicKeys.length > 0) out.ssh_public_keys = [...spec.sshPublicKeys];
  if (spec.tags.length > 0) out.tags = [...spec.tags];
  if (spec.ostemplate) out.ostemplate = spec.ostemplate;
  return out;
}

function buildPortableExtraScalars(spec: GuestProvisionSpec): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (spec.templateVmid !== undefined) out.template_vmid = spec.templateVmid;
  if (spec.onboot !== undefined) out.onboot = spec.onboot;
  if (spec.description) out.description = spec.description;
  return out;
}

function buildPortableOptionalScalars(spec: GuestProvisionSpec): Record<string, unknown> {
  return {
    ...buildPortableIdentityScalars(spec),
    ...buildPortableExtraScalars(spec),
  };
}

function buildPortableProvisionParams(spec: GuestProvisionSpec): Record<string, unknown> {
  return {
    kind: spec.kind,
    node: spec.node,
    hostname: spec.hostname,
    cores: spec.cores,
    memory_mb: spec.memoryMb,
    disk_gb: spec.diskGb,
    storage: spec.storage,
    network: buildPortableNetworkOpt(spec.network),
    start: spec.start,
    ...buildPortableOptionalScalars(spec),
    ...buildPortableKindFields(spec),
  };
}

function preflightProvisionManifestPath(input: {
  readonly req: ProvisionManifestRequest;
  readonly baseDir: string;
  readonly targetId: string;
  readonly spec: GuestProvisionSpec;
  readonly vmid: number;
  readonly nowMs: number;
}): void {
  if (!input.req.exportManifest) {
    return;
  }
  const defaultFilename = buildDefaultManifestFilename({
    targetId: input.targetId,
    node: input.spec.node,
    kind: input.spec.kind,
    vmid: input.vmid,
    purpose: 'provision',
    nowMs: input.nowMs,
  });
  validateManifestWriteTarget({
    baseDir: input.baseDir,
    ...(input.req.manifestSubdir !== undefined ? { manifestSubdir: input.req.manifestSubdir } : {}),
    ...(input.req.filename !== undefined ? { filename: input.req.filename } : {}),
    defaultFilename,
  });
}

function resolveLiveLifecycleStage(outcome: ProvisionExecutionOutcome): ManifestLifecycleStage {
  if (outcome.applied === true) return 'provisioned';
  if (outcome.applied === 'unknown') return 'unknown_timeout';
  return 'partial_provision';
}

function buildWriteTargetOpts(req: ProvisionManifestRequest, baseDir: string, nowMs: number) {
  return {
    baseDir,
    ...(req.manifestSubdir !== undefined ? { manifestSubdir: req.manifestSubdir } : {}),
    ...(req.filename !== undefined ? { filename: req.filename } : {}),
    nowMs,
  };
}

function buildDegradedManifestResult(
  manifest: ReturnType<typeof buildManifestFromProvision>,
  err: unknown
): { readonly manifestData: Record<string, unknown>; readonly warning: string } {
  const raw = err instanceof Error ? err.message : String(err);
  const reason = redactString(raw).slice(0, 200);
  return {
    manifestData: {
      written: false,
      error: reason,
      lifecycle_stage: manifest.lifecycle_stage,
      inline_manifest: manifest,
    },
    warning: `MANIFEST_WRITE_FAILED: ${reason}`,
  };
}

function emitProvisionManifestSafe(input: {
  readonly req: ProvisionManifestRequest;
  readonly baseDir: string;
  readonly manifest: ReturnType<typeof buildManifestFromProvision>;
  readonly nowMs: number;
  readonly allowDegradeOnIoError: boolean;
}): { readonly manifestData?: Record<string, unknown>; readonly warning?: string } {
  if (!input.req.exportManifest) {
    return {};
  }
  try {
    const written = writeGuestManifest0600(
      input.manifest,
      buildWriteTargetOpts(input.req, input.baseDir, input.nowMs)
    );
    return {
      manifestData: {
        written: true,
        manifest_path: written.manifestPath,
        sha256_path: written.sha256Path,
        sha256: written.sha256,
        lifecycle_stage: input.manifest.lifecycle_stage,
      },
    };
  } catch (err) {
    if (!input.allowDegradeOnIoError) {
      throw err;
    }
    return buildDegradedManifestResult(input.manifest, err);
  }
}

function exportDryRunManifest(input: {
  readonly call: ProvisionCallContext;
  readonly preflight: ProvisionPreflightResult;
  readonly plan: SignedRemediationPlan;
  readonly manualNextStep?: Record<string, unknown>;
  readonly manifestReq: ProvisionManifestRequest;
  readonly baseDir: string;
  readonly nowMs: number;
}) {
  const principalId = input.call.ctx.principal?.principalId;
  const manifest = buildManifestFromProvision({
    targetId: input.call.target.id,
    node: input.call.spec.node,
    kind: input.call.spec.kind,
    vmid: input.preflight.vmid,
    hostname: input.call.spec.hostname,
    lifecycleStage: 'planned_dry_run',
    provisionParams: buildPortableProvisionParams(input.call.spec),
    sshPublicKeys: input.call.spec.sshPublicKeys,
    receipt: {
      plan_id: input.plan.planId,
      ...(principalId !== undefined ? { principal_id: principalId } : {}),
      upids: [],
      manual_next_step: input.manualNextStep ?? null,
    },
    ...(input.manifestReq.workloadMetadata
      ? { workloadMetadata: input.manifestReq.workloadMetadata }
      : {}),
    nowMs: input.nowMs,
  });
  return emitProvisionManifestSafe({
    req: input.manifestReq,
    baseDir: input.baseDir,
    manifest,
    nowMs: input.nowMs,
    allowDegradeOnIoError: false,
  });
}

function formatDryRunPreviewEnvelope(input: {
  readonly call: ProvisionCallContext;
  readonly preflight: ProvisionPreflightResult;
  readonly plan: SignedRemediationPlan;
  readonly endpoint: string;
  readonly mode: ApprovalMode;
  readonly manualNextStep?: Record<string, unknown>;
  readonly manifestData?: Record<string, unknown>;
}): ToolOutputEnvelope {
  const { call, preflight, plan, endpoint, mode, manualNextStep, manifestData } = input;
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
      ...(manifestData ? { manifest: manifestData } : {}),
    },
    warnings: [...preflight.warnings],
  };
}

function buildDryRunOptionalFields(
  manualNextStep?: Record<string, unknown>,
  manifestData?: Record<string, unknown>
): {
  readonly manualNextStep?: Record<string, unknown>;
  readonly manifestData?: Record<string, unknown>;
} {
  const out: { manualNextStep?: Record<string, unknown>; manifestData?: Record<string, unknown> } =
    {};
  if (manualNextStep !== undefined) out.manualNextStep = manualNextStep;
  if (manifestData !== undefined) out.manifestData = manifestData;
  return out;
}

function resolveOptionalManualNextStep(
  spec: GuestProvisionSpec,
  preflight: ProvisionPreflightResult
): Record<string, unknown> | undefined {
  return needsManualDockerHandoff(spec, preflight)
    ? { ...buildManualDockerNextStep(spec.node, preflight.vmid) }
    : undefined;
}

function handleDryRunPreview(
  call: ProvisionCallContext,
  preflight: ProvisionPreflightResult,
  deps: ProvisionHandlerDeps,
  planStore: PlanStore
): ToolOutputEnvelope {
  const manifestReq = parseProvisionManifestRequest(call.params);
  const manifestBaseDir = deps.manifestDir ?? resolveDefaultManifestDir();
  const nowMs = (deps.nowMs ?? Date.now)();
  preflightProvisionManifestPath({
    req: manifestReq,
    baseDir: manifestBaseDir,
    targetId: call.target.id,
    spec: call.spec,
    vmid: preflight.vmid,
    nowMs,
  });
  const { plan, endpoint, mode } = createAndStoreProvisionPlan(call, preflight, deps, planStore);
  const manualNextStep = resolveOptionalManualNextStep(call.spec, preflight);
  const exported = exportDryRunManifest({
    call,
    preflight,
    plan,
    ...buildDryRunOptionalFields(manualNextStep),
    manifestReq,
    baseDir: manifestBaseDir,
    nowMs,
  });
  return formatDryRunPreviewEnvelope({
    call,
    preflight,
    plan,
    endpoint,
    mode,
    ...buildDryRunOptionalFields(manualNextStep, exported.manifestData),
  });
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

function attachLiveManifest(
  envelope: ToolOutputEnvelope,
  manifestData?: Record<string, unknown>,
  warning?: string
): ToolOutputEnvelope {
  if (manifestData === undefined && warning === undefined) {
    return envelope;
  }
  return {
    ...envelope,
    data: { ...envelope.data, ...(manifestData ? { manifest: manifestData } : {}) },
    warnings: [...envelope.warnings, ...(warning ? [warning] : [])],
  };
}

function buildLiveReceipt(planId: string, principalId: string, outcome: ProvisionExecutionOutcome) {
  return {
    plan_id: planId,
    principal_id: principalId,
    applied: outcome.applied,
    ...(outcome.created !== undefined ? { created: outcome.created } : {}),
    upids: [...outcome.upids],
    manual_next_step: outcome.manual_next_step ? { ...outcome.manual_next_step } : null,
  };
}

function buildLiveOutcomeManifest(input: {
  readonly targetId: string;
  readonly spec: GuestProvisionSpec;
  readonly vmid: number;
  readonly planId: string;
  readonly principalId: string;
  readonly outcome: ProvisionExecutionOutcome;
  readonly workloadMetadata?: WorkloadMetadata;
  readonly nowMs: number;
}) {
  const { outcome } = input;
  return buildManifestFromProvision({
    targetId: input.targetId,
    node: input.spec.node,
    kind: input.spec.kind,
    vmid: input.vmid,
    hostname: input.spec.hostname,
    lifecycleStage: resolveLiveLifecycleStage(outcome),
    provisionParams: buildPortableProvisionParams(input.spec),
    sshPublicKeys: input.spec.sshPublicKeys,
    ...(outcome.guest_config ? { guestConfig: outcome.guest_config } : {}),
    ...(outcome.pbs_backup_coverage ? { pbsBackupCoverage: outcome.pbs_backup_coverage } : {}),
    receipt: buildLiveReceipt(input.planId, input.principalId, outcome),
    ...(input.workloadMetadata ? { workloadMetadata: input.workloadMetadata } : {}),
    nowMs: input.nowMs,
  });
}

function resolvePinnedVmid(spec: GuestProvisionSpec, plan: SignedRemediationPlan): number {
  const pinnedVmid = spec.vmid ?? plan.guest?.vmid;
  if (pinnedVmid === undefined) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `Signed plan '${plan.planId}' is missing guest VMID.`,
      EXIT_GUARDRAIL
    );
  }
  return pinnedVmid;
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
  const manifestReq = parseProvisionManifestRequest(call.params);
  const manifestBaseDir = deps.manifestDir ?? resolveDefaultManifestDir();
  const nowMs = deps.nowMs ? deps.nowMs() : Date.now();
  const plan = requireSignedPlanFromStore(call.params, planStore, nowMs, principal.principalId);
  const pinnedVmid = resolvePinnedVmid(call.spec, plan);
  assertSignedPlanMatchesRequest(plan, call.target, call.spec, pinnedVmid);
  const pinnedSpec: GuestProvisionSpec = { ...call.spec, vmid: pinnedVmid };
  preflightProvisionManifestPath({
    req: manifestReq,
    baseDir: manifestBaseDir,
    targetId: call.target.id,
    spec: pinnedSpec,
    vmid: pinnedVmid,
    nowMs,
  });
  const client = deps.clientPool.getClient(call.target);
  await assertExistingVmNotProtected(
    client,
    pinnedSpec,
    call.params.override_protected_tags === true
  );
  const preflight = await runProvisionPreflight(client, pinnedSpec);
  await verifyProvisionApproval(plan, call, deps, planStore);
  const outcome = await executeGuestProvision(client, pinnedSpec, preflight, deps.pollOptions);
  const manifest = buildLiveOutcomeManifest({
    targetId: call.target.id,
    spec: pinnedSpec,
    vmid: pinnedVmid,
    planId: plan.planId,
    principalId: principal.principalId,
    outcome,
    ...(manifestReq.workloadMetadata ? { workloadMetadata: manifestReq.workloadMetadata } : {}),
    nowMs,
  });
  const exported = emitProvisionManifestSafe({
    req: manifestReq,
    baseDir: manifestBaseDir,
    manifest,
    nowMs,
    allowDegradeOnIoError: true,
  });
  return attachLiveManifest(
    formatLiveOutcomeEnvelope(outcome),
    exported.manifestData,
    exported.warning
  );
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
