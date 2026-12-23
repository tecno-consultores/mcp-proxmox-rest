// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { FleetTarget } from '../config/inventory.js';
import { EXIT_CONFIG, EXIT_GUARDRAIL, ProxmoxSecurityError } from '../security/errors.js';
import { assertNotProtectedTags, parseProxmoxTagsString } from '../security/policy.js';
import { hasControlCharacters, redactUnknown } from '../security/redactor.js';
import type { TargetClientPool } from './liveCollector.js';
import { decodePathUpToThree } from './readonlyGuard.js';
import type { ProxmoxRestClient } from './restClient.js';
import {
  computeBodySha256,
  type SafeModeCallbacks,
  type SignedRemediationPlan,
} from './safeMode.js';
import { extractNodeFromUpid, pollUpidTask, type UpidPollOptions } from './upidPoller.js';

export interface LiveSafeModeContext {
  readonly target: FleetTarget;
  readonly clientPool: TargetClientPool;
  readonly plan: SignedRemediationPlan;
  readonly params: Readonly<Record<string, unknown>>;
  readonly pollOptions?: UpidPollOptions;
}

interface ResolvedMutationAction {
  readonly method: 'POST' | 'PUT';
  readonly endpoint: string;
  readonly verifyEndpoint: string;
  readonly body: Readonly<Record<string, unknown>>;
  readonly verifyField?: string;
  readonly verifyExpected?: unknown;
}

interface GuestSnapshotTarget {
  readonly node: string;
  readonly kind: 'qemu' | 'lxc';
  readonly vmid: number;
}

const FORBIDDEN_MUTATION_SEGMENTS: readonly RegExp[] = Object.freeze([
  /\/access\/(ticket|password|tfa|users|acl|roles|openid|groups|domains)/i,
  /\/(vncproxy|spiceproxy|termproxy|shell|agent\/exec|agent\/file-write|agent\/set-user-password)/i,
  /\/disks\/wipedisk/i,
  /\/nodes\/[^/]+\/status$/i,
  /\.\./,
]);

const CURATED_ACTION_MAP: Readonly<Record<string, ResolvedMutationAction>> = Object.freeze({
  enable_datacenter_firewall: {
    method: 'PUT',
    endpoint: '/api2/json/cluster/firewall/options',
    verifyEndpoint: '/api2/json/cluster/firewall/options',
    body: { enable: 1 },
    verifyField: 'enable',
    verifyExpected: 1,
  },
  enable_guest_firewall: {
    method: 'PUT',
    endpoint: '/api2/json/cluster/firewall/options',
    verifyEndpoint: '/api2/json/cluster/firewall/options',
    body: { enable: 1 },
    verifyField: 'enable',
    verifyExpected: 1,
  },
});

function asString(value: unknown): string {
  return typeof value === 'string' ? value.trim() : '';
}

function asRecord(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' ? (value as Record<string, unknown>) : {};
}

function extractUpid(payload: unknown): string {
  const data = asRecord(payload).data;
  return typeof data === 'string' ? data : '';
}

const UNSAFE_ENDPOINT_TOKENS: readonly string[] = Object.freeze(['..', '\\', '//', '?', '#']);

function hasUnsafeEndpointChars(value: string): boolean {
  return hasControlCharacters(value) || UNSAFE_ENDPOINT_TOKENS.some((tok) => value.includes(tok));
}

function assertSafeMutationEndpoint(endpoint: string): string {
  const trimmed = endpoint.trim();
  const decoded = decodePathUpToThree(trimmed).normalize('NFKC');
  if (hasUnsafeEndpointChars(endpoint) || hasUnsafeEndpointChars(decoded)) {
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

function buildExplicitMutationAction(
  explicitEndpoint: string,
  params: Readonly<Record<string, unknown>>
): ResolvedMutationAction {
  const endpoint = assertSafeMutationEndpoint(explicitEndpoint);
  const verifyRaw = asString(params.verify_endpoint);
  const verifyEndpoint = verifyRaw !== '' ? assertSafeMutationEndpoint(verifyRaw) : endpoint;
  return {
    method: params.method === 'POST' ? 'POST' : 'PUT',
    endpoint,
    verifyEndpoint,
    body: asRecord(params.body),
    ...(typeof params.verify_field === 'string' ? { verifyField: params.verify_field } : {}),
    ...(params.verify_expected !== undefined ? { verifyExpected: params.verify_expected } : {}),
  };
}

function assertMatchesSignedPlan(
  plan: SignedRemediationPlan,
  action: ResolvedMutationAction
): void {
  const bodyHash = computeBodySha256(action.body);
  if (
    action.method !== plan.method ||
    action.endpoint !== plan.endpoint ||
    bodyHash !== plan.bodySha256
  ) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `Safe Mode execution params do not match signed plan '${plan.planId}' (tampering blocked).`,
      EXIT_GUARDRAIL
    );
  }
}

function resolveMutationAction(
  plan: SignedRemediationPlan,
  params: Readonly<Record<string, unknown>>
): ResolvedMutationAction {
  const explicitEndpoint = asString(params.endpoint);
  let resolved: ResolvedMutationAction;
  if (explicitEndpoint !== '') {
    resolved = buildExplicitMutationAction(explicitEndpoint, params);
  } else {
    const curated = CURATED_ACTION_MAP[plan.action];
    if (curated === undefined) {
      throw new ProxmoxSecurityError(
        'INVALID_CONFIG',
        `Safe Mode action '${plan.action}' requires an explicit '/api2/json/...' endpoint in params.`,
        EXIT_CONFIG
      );
    }
    resolved = curated;
  }
  assertMatchesSignedPlan(plan, resolved);
  return resolved;
}

function resolveGuestSnapshotTarget(
  params: Readonly<Record<string, unknown>>
): GuestSnapshotTarget | null {
  const node = asString(params.node);
  const vmid = typeof params.vmid === 'number' ? params.vmid : 0;
  if (node === '' || vmid <= 0) {
    return null;
  }
  return { node, kind: params.kind === 'lxc' ? 'lxc' : 'qemu', vmid };
}

async function pollIfUpid(
  client: ProxmoxRestClient,
  node: string,
  payload: unknown,
  pollOptions?: UpidPollOptions
): Promise<Record<string, unknown>> {
  const upid = extractUpid(payload);
  if (upid === '') {
    return { upid: null, response: redactUnknown(payload) };
  }
  const effectiveNode = extractNodeFromUpid(upid) ?? node;
  const task = await pollUpidTask(client, effectiveNode, upid, pollOptions);
  return { upid, task };
}

function buildSnapName(planId: string): string {
  const safe = planId.replaceAll(/\W/g, '_').slice(0, 28);
  return `pre_${safe}`;
}

async function assertAuthoritativeGuestProtection(
  client: ProxmoxRestClient,
  guest: GuestSnapshotTarget,
  override: boolean
): Promise<void> {
  const cfgPath = `/api2/json/nodes/${encodeURIComponent(guest.node)}/${guest.kind}/${guest.vmid}/config`;
  const payload = await client.getJson(cfgPath);
  const data = asRecord(asRecord(payload).data);
  const liveTags = parseProxmoxTagsString(data.tags);
  assertNotProtectedTags(liveTags, override);
}

async function takeGuestOrConfigSnapshot(
  client: ProxmoxRestClient,
  guest: GuestSnapshotTarget | null,
  action: ResolvedMutationAction,
  ctx: LiveSafeModeContext
): Promise<{ readonly snapshotId: string; readonly previousConfig: Record<string, unknown> }> {
  const snapName = buildSnapName(ctx.plan.planId);
  if (guest !== null) {
    await assertAuthoritativeGuestProtection(
      client,
      guest,
      ctx.params.override_protected_tags === true
    );
    const ep = `/api2/json/nodes/${encodeURIComponent(guest.node)}/${guest.kind}/${guest.vmid}/snapshot`;
    const res = await client.postJson(ep, { snapname: snapName });
    await pollIfUpid(client, guest.node, res, ctx.pollOptions);
    return { snapshotId: snapName, previousConfig: {} };
  }
  const prior = await client.getJson(action.verifyEndpoint);
  return { snapshotId: `cfg_${snapName}`, previousConfig: asRecord(asRecord(prior).data) };
}

async function executeResolvedMutation(
  client: ProxmoxRestClient,
  action: ResolvedMutationAction,
  node: string,
  pollOptions?: UpidPollOptions
): Promise<Record<string, unknown>> {
  const response =
    action.method === 'POST'
      ? await client.postJson(action.endpoint, action.body)
      : await client.putJson(action.endpoint, action.body);
  const tracked = await pollIfUpid(client, node, response, pollOptions);
  return { method: action.method, endpoint: action.endpoint, ...tracked };
}

async function verifyActionPostFix(
  client: ProxmoxRestClient,
  action: ResolvedMutationAction
): Promise<boolean> {
  try {
    const payload = await client.getJson(action.verifyEndpoint);
    if (action.verifyField === undefined) {
      return true;
    }
    const data = asRecord(asRecord(payload).data);
    return data[action.verifyField] === action.verifyExpected;
  } catch {
    return false;
  }
}

interface RollbackExecSpec {
  readonly client: ProxmoxRestClient;
  readonly guest: GuestSnapshotTarget | null;
  readonly action: ResolvedMutationAction;
  readonly snapshotId: string;
  readonly previousConfig: Record<string, unknown>;
  readonly pollOptions?: UpidPollOptions;
}

async function executeRollbackAction(spec: RollbackExecSpec): Promise<boolean> {
  if (spec.guest !== null) {
    const ep = `/api2/json/nodes/${encodeURIComponent(spec.guest.node)}/${spec.guest.kind}/${spec.guest.vmid}/snapshot/${encodeURIComponent(spec.snapshotId)}/rollback`;
    const res = await spec.client.postJson(ep);
    await pollIfUpid(spec.client, spec.guest.node, res, spec.pollOptions);
    return true;
  }
  if (spec.action.method === 'PUT' && Object.keys(spec.previousConfig).length > 0) {
    await spec.client.putJson(spec.action.endpoint, spec.previousConfig);
    return true;
  }
  return false;
}

export function createLiveSafeModeCallbacks(ctx: LiveSafeModeContext): SafeModeCallbacks {
  if (ctx.target.kind === 'pdm') {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      "Safe Mode mutations are permanently disabled for read-only 'pdm' targets.",
      EXIT_GUARDRAIL
    );
  }
  const action = resolveMutationAction(ctx.plan, ctx.params);
  const guest = resolveGuestSnapshotTarget(ctx.params);
  const client = ctx.clientPool.getClient(ctx.target);
  const pollNode = guest?.node ?? (asString(ctx.params.node) || 'localhost');
  let capturedConfig: Record<string, unknown> = {};

  return {
    takePreSnapshot: async () => {
      const snap = await takeGuestOrConfigSnapshot(client, guest, action, ctx);
      capturedConfig = snap.previousConfig;
      return snap.snapshotId;
    },
    applyMutation: () => executeResolvedMutation(client, action, pollNode, ctx.pollOptions),
    verifyPostFix: () => verifyActionPostFix(client, action),
    rollback: (snapshotId) =>
      executeRollbackAction({
        client,
        guest,
        action,
        snapshotId,
        previousConfig: capturedConfig,
        ...(ctx.pollOptions ? { pollOptions: ctx.pollOptions } : {}),
      }),
  };
}
