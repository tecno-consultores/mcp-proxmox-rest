// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import type { FleetTarget } from '../config/inventory.js';
import { EXIT_CONFIG, EXIT_GUARDRAIL, ProxmoxSecurityError } from '../security/errors.js';
import { hasProtectedTags, isIacManagedTags } from '../security/policy.js';
import { principalHasScope, type McpScope, type ScopedPrincipal } from '../security/rbac.js';
import { hasControlCharacters, redactString } from '../security/redactor.js';

export type ApprovalMode = 'auto' | 'elicitation-required' | 'code-only';

export interface SignedGuestTarget {
  readonly node: string;
  readonly kind: 'qemu' | 'lxc';
  readonly vmid: number;
}

export interface SafeModePlanInput {
  readonly targetId: string;
  readonly action: string;
  readonly resourceId: string;
  readonly findingIds: readonly string[];
  readonly tags: readonly string[];
  readonly guest?: SignedGuestTarget | null;
  readonly method?: 'POST' | 'PUT';
  readonly endpoint?: string;
  readonly body?: Readonly<Record<string, unknown>>;
  readonly verifyEndpoint?: string;
  readonly verifyField?: string;
  readonly verifyExpected?: unknown;
  readonly ttlSeconds?: number;
}

export interface SignedRemediationPlan {
  readonly planId: string;
  readonly nonce: string;
  readonly targetId: string;
  readonly action: string;
  readonly resourceId: string;
  readonly guest: SignedGuestTarget | null;
  readonly method: 'POST' | 'PUT';
  readonly endpoint: string;
  readonly bodySha256: string;
  readonly verifyEndpoint?: string;
  readonly verifyField?: string;
  readonly verifyExpected?: unknown;
  readonly findingIds: readonly string[];
  readonly tags: readonly string[];
  readonly createdAtMs: number;
  readonly expiresAtMs: number;
  readonly signatureHex: string;
  readonly protectedTagHit: boolean;
  readonly iacManaged: boolean;
  readonly iacHclSnippet?: string;
}

export interface TripleLockGateInput {
  readonly globalAllowWrites: boolean;
  readonly target: FleetTarget;
  readonly principal: ScopedPrincipal;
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

export type ElicitApprovalFn = (prompt: string) => Promise<boolean>;

export interface SafeModeExecutionRequest {
  readonly approvalMode: ApprovalMode;
  readonly approvalCode?: string;
  readonly expectedApprovalCode?: string;
  readonly approvalCodeVerified?: boolean;
  readonly elicitApproval?: ElicitApprovalFn;
  readonly overrideProtectedTags?: boolean;
  readonly onApprovedConsume?: () => void;
  readonly nonceStore?: NonceConsumer;
  readonly nowMs?: number;
}

export interface SafeModeCallbacks {
  readonly takePreSnapshot: () => Promise<string>;
  readonly getPreSnapshotWarnings?: () => readonly string[];
  readonly getRollbackWarnings?: () => readonly string[];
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

const CURATED_STATIC_DEFAULTS: Readonly<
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
});

function compareCodepoint(a: string, b: string): number {
  if (a < b) {
    return -1;
  }
  return a > b ? 1 : 0;
}

function canonicalizeValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalizeValue);
  }
  if (value !== null && typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>)
      .sort(([a], [b]) => compareCodepoint(a, b))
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

const MUTATION_FORBIDDEN_TOKENS: readonly string[] = Object.freeze(['..', '\\', '//', '?', '#']);

const FORBIDDEN_MUTATION_SEGMENTS: readonly RegExp[] = Object.freeze([
  /\/access\/(ticket|password|tfa|users|acl|roles|openid|groups|domains)/i,
  /\/config\/access\/(ldap|ad|tfa)/i,
  /\/(vncproxy|spiceproxy|termproxy|shell|agent\/exec|agent\/file-write|agent\/file-read|agent\/set-user-password)/i,
  /\/disks\/wipedisk/i,
  /\/nodes\/[^/]+\/status\/?$/i,
  /\/nodes\/[^/]+\/qemu\/[^/]+\/monitor(?:\/|$)/i,
  /\/nodes\/[^/]+\/execute(?:\/|$)/i,
  /\/nodes\/[^/]+\/services\/[^/]+\/(stop|restart)(?:\/|$)/i,
  /\/nodes\/[^/]+\/certificates\/custom(?:\/|$)/i,
  /\/cluster\/config\/(join|nodes)(?:\/|$)/i,
]);

function decodeEndpointOnce(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      'Malformed percent-encoding in Safe Mode mutation endpoint.',
      EXIT_GUARDRAIL
    );
  }
}

function decodeEndpointThreeTimes(raw: string): string {
  let current = raw;
  for (let i = 0; i < 3; i += 1) {
    const next = decodeEndpointOnce(current);
    if (next === current) {
      return current;
    }
    current = next;
  }
  return current;
}

function hasUnsafeEndpointChars(trimmed: string, decoded: string): boolean {
  return (
    hasControlCharacters(trimmed) ||
    hasControlCharacters(decoded) ||
    decoded.includes('%') ||
    MUTATION_FORBIDDEN_TOKENS.some((t) => decoded.includes(t))
  );
}

export function assertSafeMutationEndpoint(endpoint: string): string {
  const trimmed = endpoint.trim();
  const decoded = decodeEndpointThreeTimes(trimmed).normalize('NFKC');
  if (hasUnsafeEndpointChars(trimmed, decoded)) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `Safe Mode mutation endpoint '${trimmed}' is blocked by security denylist (forbidden characters).`,
      EXIT_GUARDRAIL
    );
  }
  if (!decoded.startsWith('/api2/json/')) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `Safe Mode mutation endpoint '${trimmed}' must start with '/api2/json/'.`,
      EXIT_CONFIG
    );
  }
  if (FORBIDDEN_MUTATION_SEGMENTS.some((re) => re.test(decoded))) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `Safe Mode mutation endpoint '${trimmed}' is blocked by security denylist.`,
      EXIT_GUARDRAIL
    );
  }
  return decoded;
}

interface CanonicalPlanFields {
  readonly planId: string;
  readonly nonce: string;
  readonly targetId: string;
  readonly action: string;
  readonly resourceId: string;
  readonly guest: SignedGuestTarget | null;
  readonly method: 'POST' | 'PUT';
  readonly endpoint: string;
  readonly bodySha256: string;
  readonly verifyEndpoint?: string;
  readonly verifyField?: string;
  readonly verifyExpected?: unknown;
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
    guest: fields.guest,
    method: fields.method,
    endpoint: fields.endpoint,
    bodySha256: fields.bodySha256,
    ...(fields.verifyEndpoint !== undefined ? { verifyEndpoint: fields.verifyEndpoint } : {}),
    ...(fields.verifyField !== undefined ? { verifyField: fields.verifyField } : {}),
    ...(fields.verifyExpected !== undefined
      ? { verifyExpected: canonicalizeValue(fields.verifyExpected) }
      : {}),
    findingIds: [...fields.findingIds],
    tags: [...fields.tags],
    createdAtMs: fields.createdAtMs,
    expiresAtMs: fields.expiresAtMs,
  });
}

function isValidGuestTarget(node: string, vmid: number): boolean {
  return node !== '' && Number.isInteger(vmid) && vmid >= 100;
}

function normalizeGuestTarget(
  guest: SignedGuestTarget | null | undefined
): SignedGuestTarget | null {
  if (guest === undefined || guest === null) {
    return null;
  }
  const node = guest.node.trim();
  if (!isValidGuestTarget(node, guest.vmid)) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      'Signed Safe Mode guest target requires non-empty node and integer vmid >= 100.',
      EXIT_CONFIG
    );
  }
  return Object.freeze({ node, kind: guest.kind, vmid: guest.vmid });
}

function resolveCuratedActionDefault(
  action: string,
  guest: SignedGuestTarget | null
):
  | {
      readonly method: 'POST' | 'PUT';
      readonly endpoint: string;
      readonly body: Readonly<Record<string, unknown>>;
    }
  | undefined {
  if (action === 'enable_guest_firewall') {
    if (guest === null) {
      throw new ProxmoxSecurityError(
        'INVALID_CONFIG',
        "Safe Mode action 'enable_guest_firewall' requires a signed guest target (node, kind, vmid).",
        EXIT_CONFIG
      );
    }
    return {
      method: 'PUT',
      endpoint: `/api2/json/nodes/${encodeURIComponent(guest.node)}/${guest.kind}/${guest.vmid}/firewall/options`,
      body: { enable: 1 },
    };
  }
  return CURATED_STATIC_DEFAULTS[action];
}

function pickMethod(
  explicit: 'POST' | 'PUT' | undefined,
  curated: 'POST' | 'PUT' | undefined
): 'POST' | 'PUT' {
  return explicit ?? curated ?? 'PUT';
}

function pickEndpoint(explicit: string | undefined, curated: string | undefined): string {
  return (explicit ?? curated ?? '').trim();
}

function pickBody(
  explicit: Readonly<Record<string, unknown>> | undefined,
  curated: Readonly<Record<string, unknown>> | undefined
): Readonly<Record<string, unknown>> {
  return explicit ?? curated ?? {};
}

function normalizeOptionalVerifyEndpoint(raw: string | undefined): string | undefined {
  if (raw === undefined || raw.trim() === '') {
    return undefined;
  }
  return assertSafeMutationEndpoint(raw);
}

function resolveOptionalSignedVerify(
  input: SafeModePlanInput
): Pick<CanonicalPlanFields, 'verifyEndpoint' | 'verifyField' | 'verifyExpected'> {
  const verifyEndpoint = normalizeOptionalVerifyEndpoint(input.verifyEndpoint);
  return {
    ...(verifyEndpoint !== undefined ? { verifyEndpoint } : {}),
    ...(input.verifyField !== undefined ? { verifyField: input.verifyField } : {}),
    ...(input.verifyExpected !== undefined ? { verifyExpected: input.verifyExpected } : {}),
  };
}

function resolvePlanActionSpec(
  input: SafeModePlanInput,
  guest: SignedGuestTarget | null
): {
  readonly method: 'POST' | 'PUT';
  readonly endpoint: string;
  readonly bodySha256: string;
  readonly verifyEndpoint?: string;
  readonly verifyField?: string;
  readonly verifyExpected?: unknown;
} {
  const curated = resolveCuratedActionDefault(input.action, guest);
  const rawEndpoint = pickEndpoint(input.endpoint, curated?.endpoint);
  const endpoint = rawEndpoint !== '' ? assertSafeMutationEndpoint(rawEndpoint) : '';
  return {
    method: pickMethod(input.method, curated?.method),
    endpoint,
    bodySha256: computeBodySha256(pickBody(input.body, curated?.body)),
    ...resolveOptionalSignedVerify(input),
  };
}

function buildIacHclSnippet(
  targetId: string,
  resourceId: string,
  action: string,
  guest: SignedGuestTarget | null
): string {
  const resourceType =
    guest?.kind === 'lxc'
      ? 'proxmox_virtual_environment_container'
      : 'proxmox_virtual_environment_vm';
  const nodeName = guest?.node ?? targetId;
  return [
    `# Managed by OpenTofu (bpg/proxmox) — prefer declarative change over live API mutation`,
    `# Target: ${targetId} | Resource: ${resourceId} | Requested action: ${action}`,
    `resource "${resourceType}" "res_${resourceId.replaceAll(/\W/g, '_')}" {`,
    `  node_name = "${nodeName}"`,
    `  # Apply desired hardening/backup/firewall attribute here and run 'tofu plan'`,
    `}`,
  ].join('\n');
}

const GUEST_ENDPOINT_RE = /^\/api2\/json\/nodes\/([^/]+)\/(qemu|lxc)\/(\d+)(?:\/|$)/i;
const CLONE_ENDPOINT_RE = /^\/api2\/json\/nodes\/[^/]+\/(?:qemu|lxc)\/\d+\/clone\/?$/i;

export function extractGuestTargetFromEndpoint(endpoint: string): SignedGuestTarget | null {
  const match = GUEST_ENDPOINT_RE.exec(endpoint.trim());
  if (match === null) {
    return null;
  }
  const node = decodeURIComponent(match[1]!).trim();
  const kind = match[2]!.toLowerCase() as 'qemu' | 'lxc';
  const vmid = Number.parseInt(match[3]!, 10);
  return isValidGuestTarget(node, vmid) ? Object.freeze({ node, kind, vmid }) : null;
}

function isSameGuestTarget(
  a: SignedGuestTarget,
  b: SignedGuestTarget,
  isCloneEndpoint: boolean
): boolean {
  if (a.node !== b.node || a.kind !== b.kind) {
    return false;
  }
  return isCloneEndpoint || a.vmid === b.vmid;
}

export function assertGuestMatchesEndpoint(
  guest: SignedGuestTarget | null,
  endpoint: string
): SignedGuestTarget | null {
  const trimmed = endpoint.trim();
  const fromEndpoint = extractGuestTargetFromEndpoint(trimmed);
  if (fromEndpoint === null) {
    return guest;
  }
  if (guest === null) {
    return fromEndpoint;
  }
  if (!isSameGuestTarget(guest, fromEndpoint, CLONE_ENDPOINT_RE.test(trimmed))) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `Signed guest target (${guest.kind}/${guest.vmid}@${guest.node}) does not match endpoint guest (${fromEndpoint.kind}/${fromEndpoint.vmid}@${fromEndpoint.node}).`,
      EXIT_GUARDRAIL
    );
  }
  return guest;
}

export function createSignedRemediationPlan(
  input: SafeModePlanInput,
  signingSecret: string,
  nowMs = Date.now()
): SignedRemediationPlan {
  assertStrongSigningSecret(signingSecret);
  const rawGuest = normalizeGuestTarget(input.guest);
  const ttlSec = Math.min(
    Math.max(1, input.ttlSeconds ?? MAX_PLAN_TTL_SECONDS),
    MAX_PLAN_TTL_SECONDS
  );
  const expiresAtMs = nowMs + ttlSec * 1000;
  const nonce = crypto.randomBytes(16).toString('hex');
  const planSeed = `${input.targetId}:${input.resourceId}:${nowMs}:${nonce}`;
  const planId = `plan_${crypto.createHash('sha256').update(planSeed).digest('hex').slice(0, 16)}`;
  const actionSpec = resolvePlanActionSpec(input, rawGuest);
  const guest = assertGuestMatchesEndpoint(rawGuest, actionSpec.endpoint);
  const fields: CanonicalPlanFields = {
    planId,
    nonce,
    targetId: input.targetId,
    action: input.action,
    resourceId: input.resourceId,
    guest,
    ...actionSpec,
    findingIds: Object.freeze([...input.findingIds]),
    tags: Object.freeze([...input.tags]),
    createdAtMs: nowMs,
    expiresAtMs,
  };
  const signatureHex = computePlanHmac(buildPlanCanonicalBody(fields), signingSecret);
  const protectedTagHit = hasProtectedTags(input.tags);
  const iacManaged = isIacManagedTags(input.tags);
  const base: SignedRemediationPlan = {
    ...fields,
    signatureHex,
    protectedTagHit,
    iacManaged,
  };
  return iacManaged
    ? {
        ...base,
        iacHclSnippet: buildIacHclSnippet(input.targetId, input.resourceId, input.action, guest),
      }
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
  if (!principalHasScope(input.principal, input.requiredScope)) {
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
      `Remediation plan '${plan.planId}' has expired (TTL <= ${MAX_PLAN_TTL_SECONDS}s).`,
      EXIT_GUARDRAIL
    );
  }
  const expectedSig = computePlanHmac(buildPlanCanonicalBody(plan), signingSecret);
  if (!constantTimeStringEqual(plan.signatureHex, expectedSig)) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `Remediation plan '${plan.planId}' HMAC-SHA256 signature verification failed.`,
      EXIT_GUARDRAIL
    );
  }
}

function normalizeCodeToken(raw: string): string {
  return raw.replaceAll(/[\s-]/g, '').toUpperCase();
}

function codesMatch(provided: string, expected: string): boolean {
  return provided !== '' && expected !== '' && constantTimeStringEqual(provided, expected);
}

function assertCodeOnlyApproval(req: SafeModeExecutionRequest): void {
  if (req.approvalCodeVerified === true) {
    return;
  }
  const provided = normalizeCodeToken(req.approvalCode ?? '');
  const expected = normalizeCodeToken(req.expectedApprovalCode ?? '');
  if (!codesMatch(provided, expected)) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      'Approval code mismatch under PROXMOX_APPROVAL_MODE=code-only.',
      EXIT_GUARDRAIL
    );
  }
}

async function assertElicitationApproval(
  plan: SignedRemediationPlan,
  req: SafeModeExecutionRequest
): Promise<void> {
  if (req.elicitApproval === undefined) {
    throw new ProxmoxSecurityError(
      'APPROVAL_UNAVAILABLE',
      'MCP client does not support human elicitation under PROXMOX_APPROVAL_MODE=elicitation-required.',
      EXIT_GUARDRAIL
    );
  }
  const targetLabel = plan.guest
    ? `${plan.targetId}/${plan.guest.node}/${plan.guest.kind}/${plan.guest.vmid}`
    : `${plan.targetId}/${plan.resourceId}`;
  const approved = await req.elicitApproval(
    `Approve Safe Mode plan ${plan.planId} (${plan.action} on ${targetLabel})?`
  );
  if (!approved) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      'Operator declined human elicitation approval.',
      EXIT_GUARDRAIL
    );
  }
}

async function assertApprovalAndProtection(
  plan: SignedRemediationPlan,
  req: SafeModeExecutionRequest
): Promise<void> {
  if (hasProtectedTags(plan.tags) && req.overrideProtectedTags !== true) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `Protected workload tags detected on '${plan.resourceId}'; explicit override_protected_tags=true required.`,
      EXIT_GUARDRAIL
    );
  }
  if (req.approvalMode === 'code-only') {
    assertCodeOnlyApproval(req);
  } else if (req.approvalMode === 'elicitation-required') {
    await assertElicitationApproval(plan, req);
  }
}

function collectRollbackWarnings(callbacks: SafeModeCallbacks, warnings: string[]): void {
  const rbWarnings = callbacks.getRollbackWarnings?.();
  if (rbWarnings !== undefined && rbWarnings.length > 0) {
    warnings.push(...rbWarnings);
  }
}

async function performRollback(
  callbacks: SafeModeCallbacks,
  snapshotId: string,
  reason: string,
  warnings: string[]
): Promise<boolean> {
  try {
    const rolledBack = (await callbacks.rollback(snapshotId)) !== false;
    collectRollbackWarnings(callbacks, warnings);
    warnings.push(
      rolledBack
        ? `${reason}; automatic rollback executed using ${snapshotId}.`
        : `${reason}; automatic rollback was NOT performed (manual rollback required for ${snapshotId}).`
    );
    return rolledBack;
  } catch (rbErr) {
    const rbMsg = redactString(rbErr instanceof Error ? rbErr.message : String(rbErr));
    warnings.push(
      `${reason}; automatic rollback FAILED (${rbMsg}) — manual rollback required for ${snapshotId}.`
    );
    return false;
  }
}

function isIndeterminateUpidError(err: unknown): err is ProxmoxSecurityError {
  return (
    err instanceof ProxmoxSecurityError &&
    (err.code === 'UPID_TIMEOUT' || err.code === 'UPID_POLL_ERROR')
  );
}

function handleMutationFailure(
  err: unknown,
  snapshotId: string,
  warnings: string[],
  callbacks: SafeModeCallbacks
): Promise<SafeModeExecutionReceipt> | SafeModeExecutionReceipt {
  if (isIndeterminateUpidError(err)) {
    warnings.push(
      `${redactString(err.message)} Automatic rollback skipped because the Proxmox task may still be running; inspect manually.`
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
  const msg = redactString(err instanceof Error ? err.message : String(err));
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

function collectPreSnapshotWarnings(callbacks: SafeModeCallbacks, warnings: string[]): void {
  const extra = callbacks.getPreSnapshotWarnings?.();
  if (extra !== undefined && extra.length > 0) {
    warnings.push(...extra);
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
  await assertApprovalAndProtection(plan, request);
  request.onApprovedConsume?.();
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
  collectPreSnapshotWarnings(callbacks, warnings);
  return runMutationWithRollback(snapshotId, warnings, callbacks);
}
