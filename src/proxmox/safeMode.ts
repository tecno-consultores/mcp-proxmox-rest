// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import type { FleetTarget } from '../config/inventory.js';
import { EXIT_GUARDRAIL, ProxmoxSecurityError } from '../security/errors.js';
import { hasProtectedTags, isIacManagedTags } from '../security/policy.js';
import { principalHasScope, type McpScope, type ScopedPrincipal } from '../security/rbac.js';

export type ApprovalMode = 'auto' | 'elicitation-required' | 'code-only';

export interface SafeModePlanInput {
  readonly targetId: string;
  readonly action: string;
  readonly resourceId: string;
  readonly findingIds: readonly string[];
  readonly tags: readonly string[];
  readonly method?: 'POST' | 'PUT';
  readonly endpoint?: string;
  readonly body?: Readonly<Record<string, unknown>>;
  readonly ttlSeconds?: number;
}

export interface SignedRemediationPlan {
  readonly planId: string;
  readonly nonce: string;
  readonly targetId: string;
  readonly action: string;
  readonly resourceId: string;
  readonly method: 'POST' | 'PUT';
  readonly endpoint: string;
  readonly bodySha256: string;
  readonly findingIds: readonly string[];
  readonly tags: readonly string[];
  readonly createdAtMs: number;
  readonly expiresAtMs: number;
  readonly approvalCode: string;
  readonly signatureHex: string;
  readonly protectedTagHit: boolean;
  readonly iacManaged: boolean;
  readonly iacHclSnippet?: string;
}

export interface TripleLockGateInput {
  readonly globalAllowWrites: boolean;
  readonly target: FleetTarget;
  readonly principal?: ScopedPrincipal;
  readonly requiredScope: McpScope;
}

export interface NonceConsumer {
  consumeOnce(input: {
    readonly planId: string;
    readonly nonce: string;
    readonly expiresAtMs: number;
    readonly nowMs: number;
  }): void;
}

export interface SafeModeExecutionRequest {
  readonly approvalMode: ApprovalMode;
  readonly approvalCode?: string;
  readonly explicitApproved?: boolean;
  readonly overrideProtectedTags?: boolean;
  readonly nonceStore?: NonceConsumer;
  readonly nowMs?: number;
}

export interface SafeModeCallbacks {
  readonly takePreSnapshot: () => Promise<string>;
  readonly applyMutation: () => Promise<Record<string, unknown>>;
  readonly verifyPostFix: () => Promise<boolean>;
  readonly rollback: (snapshotId: string) => Promise<boolean | void>;
}

export interface SafeModeExecutionReceipt {
  readonly applied: boolean | 'unknown';
  readonly rolledBack: boolean;
  readonly snapshotId: string;
  readonly verified: boolean;
  readonly warnings: readonly string[];
  readonly result: Record<string, unknown>;
}

const MAX_PLAN_TTL_SECONDS = 300;
export const MIN_PLAN_SIGNING_SECRET_LENGTH = 32;

const CURATED_PLAN_DEFAULTS: Readonly<
  Record<
    string,
    {
      readonly method: 'POST' | 'PUT';
      readonly endpoint: string;
      readonly body: Readonly<Record<string, unknown>>;
    }
  >
> = Object.freeze({
  enable_datacenter_firewall: {
    method: 'PUT',
    endpoint: '/api2/json/cluster/firewall/options',
    body: { enable: 1 },
  },
  enable_guest_firewall: {
    method: 'PUT',
    endpoint: '/api2/json/cluster/firewall/options',
    body: { enable: 1 },
  },
});

function canonicalizeValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalizeValue);
  }
  if (value !== null && typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([k, v]) => [k, canonicalizeValue(v)] as const);
    return Object.fromEntries(entries);
  }
  return value;
}

export function computeBodySha256(body: Readonly<Record<string, unknown>> = {}): string {
  const canonical = JSON.stringify(canonicalizeValue(body));
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

function assertStrongSigningSecret(secret: string): void {
  if (secret.trim().length < MIN_PLAN_SIGNING_SECRET_LENGTH) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `PROXMOX_PLAN_SIGNING_SECRET must be at least ${MIN_PLAN_SIGNING_SECRET_LENGTH} characters.`,
      EXIT_GUARDRAIL
    );
  }
}

function computePlanHmac(payload: string, secret: string): string {
  return crypto.createHmac('sha256', secret).update(payload, 'utf8').digest('hex');
}

function constantTimeStringEqual(a: string, b: string): boolean {
  const digestA = crypto.createHash('sha256').update(a, 'utf8').digest();
  const digestB = crypto.createHash('sha256').update(b, 'utf8').digest();
  return crypto.timingSafeEqual(digestA, digestB);
}

interface CanonicalPlanFields {
  readonly planId: string;
  readonly nonce: string;
  readonly targetId: string;
  readonly action: string;
  readonly resourceId: string;
  readonly method: 'POST' | 'PUT';
  readonly endpoint: string;
  readonly bodySha256: string;
  readonly findingIds: readonly string[];
  readonly tags: readonly string[];
  readonly createdAtMs: number;
  readonly expiresAtMs: number;
}

function buildPlanCanonicalBody(fields: CanonicalPlanFields): string {
  return JSON.stringify({
    planId: fields.planId,
    nonce: fields.nonce,
    targetId: fields.targetId,
    action: fields.action,
    resourceId: fields.resourceId,
    method: fields.method,
    endpoint: fields.endpoint,
    bodySha256: fields.bodySha256,
    findingIds: [...fields.findingIds],
    tags: [...fields.tags],
    createdAtMs: fields.createdAtMs,
    expiresAtMs: fields.expiresAtMs,
  });
}

function resolvePlanMethod(
  inputMethod: 'POST' | 'PUT' | undefined,
  curatedMethod: 'POST' | 'PUT' | undefined
): 'POST' | 'PUT' {
  return inputMethod ?? curatedMethod ?? 'PUT';
}

function resolvePlanEndpoint(
  inputEndpoint: string | undefined,
  curatedEndpoint: string | undefined
): string {
  return (inputEndpoint ?? curatedEndpoint ?? '').trim();
}

function resolvePlanBody(
  inputBody: Readonly<Record<string, unknown>> | undefined,
  curatedBody: Readonly<Record<string, unknown>> | undefined
): Readonly<Record<string, unknown>> {
  return inputBody ?? curatedBody ?? {};
}

function resolvePlanActionSpec(input: SafeModePlanInput): {
  readonly method: 'POST' | 'PUT';
  readonly endpoint: string;
  readonly bodySha256: string;
} {
  const curated = CURATED_PLAN_DEFAULTS[input.action];
  const body = resolvePlanBody(input.body, curated?.body);
  return {
    method: resolvePlanMethod(input.method, curated?.method),
    endpoint: resolvePlanEndpoint(input.endpoint, curated?.endpoint),
    bodySha256: computeBodySha256(body),
  };
}

function buildIacHclSnippet(targetId: string, resourceId: string, action: string): string {
  return [
    `# Managed by OpenTofu (bpg/proxmox) — prefer declarative change over live API mutation`,
    `# Target: ${targetId} | Resource: ${resourceId} | Requested action: ${action}`,
    `resource "proxmox_virtual_environment_vm" "vm_${resourceId.replaceAll(/\W/g, '_')}" {`,
    `  node_name = "${targetId}"`,
    `  # Apply desired hardening/backup/firewall attribute here and run 'tofu plan'`,
    `}`,
  ].join('\n');
}

export function createSignedRemediationPlan(
  input: SafeModePlanInput,
  signingSecret: string,
  nowMs = Date.now()
): SignedRemediationPlan {
  assertStrongSigningSecret(signingSecret);
  const ttlSec = Math.min(
    Math.max(1, input.ttlSeconds ?? MAX_PLAN_TTL_SECONDS),
    MAX_PLAN_TTL_SECONDS
  );
  const expiresAtMs = nowMs + ttlSec * 1000;
  const nonce = crypto.randomBytes(16).toString('hex');
  const planSeed = `${input.targetId}:${input.resourceId}:${nowMs}:${nonce}`;
  const planId = `plan_${crypto.createHash('sha256').update(planSeed).digest('hex').slice(0, 16)}`;
  const actionSpec = resolvePlanActionSpec(input);
  const fields: CanonicalPlanFields = {
    planId,
    nonce,
    targetId: input.targetId,
    action: input.action,
    resourceId: input.resourceId,
    ...actionSpec,
    findingIds: Object.freeze([...input.findingIds]),
    tags: Object.freeze([...input.tags]),
    createdAtMs: nowMs,
    expiresAtMs,
  };
  const signatureHex = computePlanHmac(buildPlanCanonicalBody(fields), signingSecret);
  const approvalCode = signatureHex.slice(0, 8).toUpperCase();
  const protectedTagHit = hasProtectedTags(input.tags);
  const iacManaged = isIacManagedTags(input.tags);
  const base: SignedRemediationPlan = {
    ...fields,
    approvalCode,
    signatureHex,
    protectedTagHit,
    iacManaged,
  };
  return iacManaged
    ? { ...base, iacHclSnippet: buildIacHclSnippet(input.targetId, input.resourceId, input.action) }
    : base;
}

export function assertTripleLockWriteGate(input: TripleLockGateInput): void {
  if (!input.globalAllowWrites) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      'WRITES_DISABLED: PROXMOX_ALLOW_WRITES is not enabled.',
      EXIT_GUARDRAIL
    );
  }
  if (!input.target.allowWrites) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `WRITES_DISABLED: Target '${input.target.id}' has allow_writes=false.`,
      EXIT_GUARDRAIL
    );
  }
  if (input.principal !== undefined && !principalHasScope(input.principal, input.requiredScope)) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `WRITES_DISABLED: Principal '${input.principal.principalId}' lacks scope '${input.requiredScope}'.`,
      EXIT_GUARDRAIL
    );
  }
}

function assertValidPlanSignatureAndTtl(
  plan: SignedRemediationPlan,
  signingSecret: string,
  nowMs: number
): void {
  assertStrongSigningSecret(signingSecret);
  if (
    nowMs > plan.expiresAtMs ||
    plan.expiresAtMs - plan.createdAtMs > MAX_PLAN_TTL_SECONDS * 1000
  ) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `Remediation plan '${plan.planId}' has expired (TTL <= 300s).`,
      EXIT_GUARDRAIL
    );
  }
  const canonical = buildPlanCanonicalBody(plan);
  const expected = Buffer.from(computePlanHmac(canonical, signingSecret), 'hex');
  const actual = Buffer.from(plan.signatureHex, 'hex');
  if (expected.length !== actual.length || !crypto.timingSafeEqual(expected, actual)) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `Remediation plan '${plan.planId}' failed HMAC signature verification.`,
      EXIT_GUARDRAIL
    );
  }
}

function assertCodeOnlyApproval(plan: SignedRemediationPlan, req: SafeModeExecutionRequest): void {
  const provided = req.approvalCode ?? '';
  if (!constantTimeStringEqual(provided, plan.approvalCode)) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      'Approval code mismatch under PROXMOX_APPROVAL_MODE=code-only.',
      EXIT_GUARDRAIL
    );
  }
}

function assertApprovalMode(plan: SignedRemediationPlan, req: SafeModeExecutionRequest): void {
  if (req.approvalMode === 'code-only') {
    assertCodeOnlyApproval(plan, req);
  }
  if (req.approvalMode === 'elicitation-required' && req.explicitApproved !== true) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      'Explicit human elicitation approval required.',
      EXIT_GUARDRAIL
    );
  }
}

function assertApprovalAndProtection(
  plan: SignedRemediationPlan,
  req: SafeModeExecutionRequest
): void {
  assertApprovalMode(plan, req);
  if (plan.protectedTagHit && req.overrideProtectedTags !== true) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `Target resource '${plan.resourceId}' carries a protected tag; explicit override required.`,
      EXIT_GUARDRAIL
    );
  }
}

async function performRollback(
  callbacks: SafeModeCallbacks,
  snapshotId: string,
  reason: string,
  warnings: string[]
): Promise<boolean> {
  const outcome = await callbacks.rollback(snapshotId);
  const rolledBack = outcome !== false;
  warnings.push(
    rolledBack
      ? `${reason}; automatically rolled back to ${snapshotId}.`
      : `${reason}; automatic rollback was NOT performed (manual rollback required for ${snapshotId}).`
  );
  return rolledBack;
}

function handleMutationFailure(
  err: unknown,
  snapshotId: string,
  warnings: string[],
  callbacks: SafeModeCallbacks
): Promise<SafeModeExecutionReceipt> | SafeModeExecutionReceipt {
  if (err instanceof ProxmoxSecurityError && err.code === 'UPID_TIMEOUT') {
    warnings.push(
      `${err.message} Automatic rollback skipped because the Proxmox task may still be running; inspect manually.`
    );
    return {
      applied: 'unknown',
      rolledBack: false,
      snapshotId,
      verified: false,
      warnings,
      result: {},
    };
  }
  const msg = err instanceof Error ? err.message : String(err);
  return performRollback(callbacks, snapshotId, `Mutation failed (${msg})`, warnings).then(
    (rolledBack) => ({
      applied: false,
      rolledBack,
      snapshotId,
      verified: false,
      warnings,
      result: {},
    })
  );
}

async function runMutationWithRollback(
  snapshotId: string,
  warnings: string[],
  callbacks: SafeModeCallbacks
): Promise<SafeModeExecutionReceipt> {
  try {
    const result = await callbacks.applyMutation();
    const verified = await callbacks.verifyPostFix();
    if (!verified) {
      const rolledBack = await performRollback(
        callbacks,
        snapshotId,
        'Post-fix verification failed',
        warnings
      );
      return { applied: false, rolledBack, snapshotId, verified: false, warnings, result };
    }
    return { applied: true, rolledBack: false, snapshotId, verified: true, warnings, result };
  } catch (err) {
    return handleMutationFailure(err, snapshotId, warnings, callbacks);
  }
}

export async function executeSafeModePlan(
  plan: SignedRemediationPlan,
  signingSecret: string,
  request: SafeModeExecutionRequest,
  callbacks: SafeModeCallbacks
): Promise<SafeModeExecutionReceipt> {
  const nowMs = request.nowMs ?? Date.now();
  assertValidPlanSignatureAndTtl(plan, signingSecret, nowMs);
  assertApprovalAndProtection(plan, request);
  request.nonceStore?.consumeOnce({
    planId: plan.planId,
    nonce: plan.nonce,
    expiresAtMs: plan.expiresAtMs,
    nowMs,
  });
  const warnings: string[] = [];
  if (plan.iacManaged) {
    warnings.push(
      'IaC-managed resource detected; apply emitted bpg/proxmox HCL snippet to prevent OpenTofu drift.'
    );
  }
  const snapshotId = await callbacks.takePreSnapshot();
  return runMutationWithRollback(snapshotId, warnings, callbacks);
}
