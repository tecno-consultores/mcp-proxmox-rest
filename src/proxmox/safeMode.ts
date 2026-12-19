// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import type { FleetTarget } from '../config/inventory.js';
import { EXIT_GUARDRAIL, ProxmoxSecurityError } from '../security/errors.js';
import { principalHasScope, type McpScope, type ScopedPrincipal } from '../security/rbac.js';
import { isIacManagedTags } from '../services/diagnostics.js';

export type ApprovalMode = 'auto' | 'elicitation-required' | 'code-only';

export interface SafeModePlanInput {
  readonly targetId: string;
  readonly action: string;
  readonly resourceId: string;
  readonly findingIds: readonly string[];
  readonly tags: readonly string[];
  readonly ttlSeconds?: number;
}

export interface SignedRemediationPlan {
  readonly planId: string;
  readonly targetId: string;
  readonly action: string;
  readonly resourceId: string;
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

export interface SafeModeExecutionRequest {
  readonly approvalMode: ApprovalMode;
  readonly approvalCode?: string;
  readonly explicitApproved?: boolean;
  readonly overrideProtectedTags?: boolean;
  readonly nowMs?: number;
}

export interface SafeModeCallbacks {
  readonly takePreSnapshot: () => Promise<string>;
  readonly applyMutation: () => Promise<Record<string, unknown>>;
  readonly verifyPostFix: () => Promise<boolean>;
  readonly rollback: (snapshotId: string) => Promise<void>;
}

export interface SafeModeExecutionReceipt {
  readonly applied: boolean;
  readonly rolledBack: boolean;
  readonly snapshotId: string;
  readonly verified: boolean;
  readonly warnings: readonly string[];
  readonly result: Record<string, unknown>;
}

const MAX_PLAN_TTL_SECONDS = 300;
const PROTECTED_TAGS: ReadonlySet<string> = new Set(['prod', 'protected', 'quorum', 'pinned']);

function computePlanHmac(payload: string, secret: string): string {
  return crypto.createHmac('sha256', secret).update(payload, 'utf8').digest('hex');
}

function buildPlanCanonicalBody(
  planId: string,
  input: SafeModePlanInput,
  createdAtMs: number,
  expiresAtMs: number
): string {
  return JSON.stringify({
    planId,
    targetId: input.targetId,
    action: input.action,
    resourceId: input.resourceId,
    findingIds: [...input.findingIds],
    tags: [...input.tags],
    createdAtMs,
    expiresAtMs,
  });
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
  const ttlSec = Math.min(
    Math.max(1, input.ttlSeconds ?? MAX_PLAN_TTL_SECONDS),
    MAX_PLAN_TTL_SECONDS
  );
  const expiresAtMs = nowMs + ttlSec * 1000;
  const planSeed = `${input.targetId}:${input.resourceId}:${nowMs}`;
  const hash16 = crypto.createHash('sha256').update(planSeed).digest('hex').slice(0, 16);
  const planId = `plan_${hash16}`;
  const canonical = buildPlanCanonicalBody(planId, input, nowMs, expiresAtMs);
  const signatureHex = computePlanHmac(canonical, signingSecret);
  const approvalCode = signatureHex.slice(0, 8).toUpperCase();
  const protectedTagHit = input.tags.some((t) => PROTECTED_TAGS.has(t.trim().toLowerCase()));
  const iacManaged = isIacManagedTags(input.tags);
  const base: SignedRemediationPlan = {
    planId,
    targetId: input.targetId,
    action: input.action,
    resourceId: input.resourceId,
    findingIds: Object.freeze([...input.findingIds]),
    tags: Object.freeze([...input.tags]),
    createdAtMs: nowMs,
    expiresAtMs,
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
  const canonical = buildPlanCanonicalBody(plan.planId, plan, plan.createdAtMs, plan.expiresAtMs);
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

function assertApprovalMode(plan: SignedRemediationPlan, req: SafeModeExecutionRequest): void {
  if (req.approvalMode === 'code-only' && req.approvalCode !== plan.approvalCode) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      'Approval code mismatch under PROXMOX_APPROVAL_MODE=code-only.',
      EXIT_GUARDRAIL
    );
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

async function runMutationWithRollback(
  snapshotId: string,
  warnings: string[],
  callbacks: SafeModeCallbacks
): Promise<SafeModeExecutionReceipt> {
  try {
    const result = await callbacks.applyMutation();
    const verified = await callbacks.verifyPostFix();
    if (!verified) {
      await callbacks.rollback(snapshotId);
      warnings.push(`Post-fix verification failed; automatically rolled back to ${snapshotId}.`);
      return { applied: false, rolledBack: true, snapshotId, verified: false, warnings, result };
    }
    return { applied: true, rolledBack: false, snapshotId, verified: true, warnings, result };
  } catch (err) {
    await callbacks.rollback(snapshotId);
    const msg = err instanceof Error ? err.message : String(err);
    warnings.push(`Mutation failed (${msg}); automatically rolled back to ${snapshotId}.`);
    return { applied: false, rolledBack: true, snapshotId, verified: false, warnings, result: {} };
  }
}

export async function executeSafeModePlan(
  plan: SignedRemediationPlan,
  signingSecret: string,
  request: SafeModeExecutionRequest,
  callbacks: SafeModeCallbacks
): Promise<SafeModeExecutionReceipt> {
  assertValidPlanSignatureAndTtl(plan, signingSecret, request.nowMs ?? Date.now());
  assertApprovalAndProtection(plan, request);
  const warnings: string[] = [];
  if (plan.iacManaged) {
    warnings.push(
      'IaC-managed resource detected; apply emitted bpg/proxmox HCL snippet to prevent OpenTofu drift.'
    );
  }
  const snapshotId = await callbacks.takePreSnapshot();
  return runMutationWithRollback(snapshotId, warnings, callbacks);
}
