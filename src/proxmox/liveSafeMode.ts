// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { FleetTarget } from '../config/inventory.js';
import { EXIT_CONFIG, EXIT_GUARDRAIL, ProxmoxSecurityError } from '../security/errors.js';
import { assertNotProtectedTags, parseProxmoxTagsString } from '../security/policy.js';
import { hasControlCharacters, redactUnknown } from '../security/redactor.js';
import { asRecord } from '../util/coerce.js';
import {
  captureFirewallRulesSnapshot,
  executeFirewallRulePostRollback,
  isFallbackEligibleAction,
  isFirewallRuleItemPut,
  isFirewallRulesPost,
  VOLATILE_RULE_KEYS,
} from './firewallRuleRollback.js';
import type { TargetClientPool } from './liveCollector.js';
import type { ProxmoxRestClient } from './restClient.js';
import {
  computeBodySha256,
  type SafeModeCallbacks,
  type SignedGuestTarget,
  type SignedRemediationPlan,
} from './safeMode.js';
import { extractNodeFromUpid, pollUpidTask, type UpidPollOptions } from './upidPoller.js';

export interface LiveSafeModeContext {
  readonly target: FleetTarget;
  readonly clientPool: TargetClientPool;
  readonly plan: SignedRemediationPlan;
  readonly params: Readonly<Record<string, unknown>>;
  readonly plannedBody?: Readonly<Record<string, unknown>>;
  readonly pollOptions?: UpidPollOptions;
}

interface ResolvedMutationAction {
  readonly method: 'POST' | 'PUT';
  readonly endpoint: string;
  readonly body: Readonly<Record<string, unknown>>;
  readonly verifyEndpoint: string;
  readonly verifyField?: string;
  readonly verifyExpected?: unknown;
}

function asString(value: unknown): string {
  return typeof value === 'string' ? value.trim() : '';
}

function extractUpid(payload: unknown): string {
  const data = asRecord(payload).data;
  return typeof data === 'string' ? data : '';
}

function resolveCuratedMutation(
  action: string,
  guest: SignedGuestTarget | null
): ResolvedMutationAction | undefined {
  if (action === 'enable_datacenter_firewall') {
    return {
      method: 'PUT',
      endpoint: '/api2/json/cluster/firewall/options',
      body: { enable: 1 },
      verifyEndpoint: '/api2/json/cluster/firewall/options',
      verifyField: 'enable',
      verifyExpected: 1,
    };
  }
  if (action === 'enable_guest_firewall' && guest !== null) {
    const ep = `/api2/json/nodes/${encodeURIComponent(guest.node)}/${guest.kind}/${guest.vmid}/firewall/options`;
    return {
      method: 'PUT',
      endpoint: ep,
      body: { enable: 1 },
      verifyEndpoint: ep,
      verifyField: 'enable',
      verifyExpected: 1,
    };
  }
  return undefined;
}

const MUTATION_FORBIDDEN_TOKENS: readonly string[] = Object.freeze(['..', '\\', '//', '?', '#']);

const FORBIDDEN_MUTATION_SEGMENTS: readonly RegExp[] = Object.freeze([
  /\/access\/(ticket|password|tfa|users|acl|roles|openid|groups|domains)/i,
  /\/(vncproxy|spiceproxy|termproxy|shell|agent\/exec|agent\/file-write|agent\/set-user-password)/i,
  /\/disks\/wipedisk/i,
  /\/nodes\/[^/]+\/status$/i,
]);

function decodeEndpointThreeTimes(raw: string): string {
  let current = raw;
  for (let i = 0; i < 3; i += 1) {
    try {
      const next = decodeURIComponent(current);
      if (next === current) {
        return current;
      }
      current = next;
    } catch {
      throw new ProxmoxSecurityError(
        'INVALID_CONFIG',
        'Malformed percent-encoding in Safe Mode mutation endpoint.',
        EXIT_GUARDRAIL
      );
    }
  }
  return current;
}

function hasUnsafeEndpointChars(trimmed: string, decoded: string): boolean {
  return (
    hasControlCharacters(trimmed) ||
    hasControlCharacters(decoded) ||
    MUTATION_FORBIDDEN_TOKENS.some((t) => decoded.includes(t))
  );
}

function assertValidApiEndpoint(endpoint: string): string {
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

function assertMatchesSignedPlan(
  plan: SignedRemediationPlan,
  resolved: ResolvedMutationAction
): void {
  const endpointMatches = plan.endpoint !== '' && resolved.endpoint === plan.endpoint;
  const methodMatches = resolved.method === plan.method;
  const bodyMatches = computeBodySha256(resolved.body) === plan.bodySha256;
  if (!endpointMatches || !methodMatches || !bodyMatches) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `Safe Mode execution parameters do not match signed plan '${plan.planId}' (method/endpoint/body tampering blocked).`,
      EXIT_GUARDRAIL
    );
  }
}

const SNAPSHOT_UNSUPPORTED_RE =
  /snapshot feature is not available|does not support snapshots|snapshots? (?:are|is) not supported/i;

const CONFIG_ONLY_SNAPSHOT_WARNING = 'snapshot_fallback: "config_only_storage_unsupported"';

function resolveEffectiveMethod(rawMethod: unknown, fallback: 'POST' | 'PUT'): 'POST' | 'PUT' {
  if (rawMethod === undefined) {
    return fallback;
  }
  return rawMethod === 'POST' ? 'POST' : 'PUT';
}

function resolveEffectiveBody(
  params: Readonly<Record<string, unknown>>,
  plannedBody: Readonly<Record<string, unknown>> | undefined,
  curated: ResolvedMutationAction | undefined
): Readonly<Record<string, unknown>> {
  if (params.body !== undefined) {
    return asRecord(params.body);
  }
  return plannedBody ?? curated?.body ?? {};
}

function resolveVerifyEndpoint(
  safeEp: string,
  params: Readonly<Record<string, unknown>>,
  curated: ResolvedMutationAction | undefined
): string {
  const rawVerify = asString(params.verify_endpoint);
  if (rawVerify !== '') {
    return assertValidApiEndpoint(rawVerify);
  }
  return curated?.verifyEndpoint ?? safeEp;
}

function resolveVerifyField(
  params: Readonly<Record<string, unknown>>,
  curated: ResolvedMutationAction | undefined
): string | undefined {
  return typeof params.verify_field === 'string' ? params.verify_field : curated?.verifyField;
}

function resolveVerifyExpected(
  params: Readonly<Record<string, unknown>>,
  curated: ResolvedMutationAction | undefined
): unknown {
  return params.verify_expected !== undefined ? params.verify_expected : curated?.verifyExpected;
}

function resolveVerifyConfig(
  safeEp: string,
  params: Readonly<Record<string, unknown>>,
  curated: ResolvedMutationAction | undefined
): Pick<ResolvedMutationAction, 'verifyEndpoint' | 'verifyField' | 'verifyExpected'> {
  const verifyField = resolveVerifyField(params, curated);
  const verifyExpected = resolveVerifyExpected(params, curated);
  return {
    verifyEndpoint: resolveVerifyEndpoint(safeEp, params, curated),
    ...(verifyField !== undefined ? { verifyField } : {}),
    ...(verifyExpected !== undefined ? { verifyExpected } : {}),
  };
}

function buildResolvedMutationAction(
  rawEndpoint: string,
  plan: SignedRemediationPlan,
  params: Readonly<Record<string, unknown>>,
  curated: ResolvedMutationAction | undefined
): ResolvedMutationAction {
  const safeEp = assertValidApiEndpoint(rawEndpoint);
  return {
    method: resolveEffectiveMethod(params.method, curated?.method ?? plan.method),
    endpoint: safeEp,
    body: {},
    ...resolveVerifyConfig(safeEp, params, curated),
  };
}

function resolveMutationAction(
  plan: SignedRemediationPlan,
  params: Readonly<Record<string, unknown>>,
  plannedBody?: Readonly<Record<string, unknown>>
): ResolvedMutationAction {
  const curated = resolveCuratedMutation(plan.action, plan.guest);
  const rawEndpoint = asString(params.endpoint) || curated?.endpoint || plan.endpoint;
  if (rawEndpoint === '') {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `Safe Mode action '${plan.action}' requires an explicit '/api2/json/...' endpoint in params.`,
      EXIT_CONFIG
    );
  }
  const base = buildResolvedMutationAction(rawEndpoint, plan, params, curated);
  const resolved: ResolvedMutationAction = {
    ...base,
    body: resolveEffectiveBody(params, plannedBody, curated),
  };
  assertMatchesSignedPlan(plan, resolved);
  return resolved;
}

async function pollIfUpid(
  client: ProxmoxRestClient,
  fallbackNode: string,
  payload: unknown,
  pollOptions?: UpidPollOptions
): Promise<Record<string, unknown>> {
  const upid = extractUpid(payload);
  if (upid === '') {
    return { upid: null, response: redactUnknown(payload) };
  }
  const effectiveNode = extractNodeFromUpid(upid) ?? fallbackNode;
  const task = await pollUpidTask(client, effectiveNode, upid, pollOptions);
  return { upid, task };
}

function buildSnapName(planId: string): string {
  const safe = planId.replaceAll(/\W/g, '_').slice(0, 28);
  return `pre_${safe}`;
}

async function assertAuthoritativeGuestProtection(
  client: ProxmoxRestClient,
  guest: SignedGuestTarget,
  override: boolean
): Promise<void> {
  const cfgPath = `/api2/json/nodes/${encodeURIComponent(guest.node)}/${guest.kind}/${guest.vmid}/config`;
  const payload = await client.getJson(cfgPath);
  const data = asRecord(asRecord(payload).data);
  const liveTags = parseProxmoxTagsString(data.tags);
  assertNotProtectedTags(liveTags, override);
}

interface PreSnapshotCapture {
  readonly snapshotId: string;
  readonly previousConfig: Record<string, unknown>;
  readonly previousRules?: readonly Record<string, unknown>[];
  readonly warnings: readonly string[];
}

const AUTH_OR_FORBIDDEN_HTTP_RE = /\bHTTP\s+(?:401|403)\b/i;

function isFailClosedSnapshotError(err: ProxmoxSecurityError): boolean {
  return (
    err.code === 'PERMISSION_DENIED' ||
    err.code === 'UPID_TIMEOUT' ||
    AUTH_OR_FORBIDDEN_HTTP_RE.test(err.message)
  );
}

function isSnapshotUnsupportedError(err: unknown): boolean {
  if (err instanceof ProxmoxSecurityError) {
    return !isFailClosedSnapshotError(err) && SNAPSHOT_UNSUPPORTED_RE.test(err.message);
  }
  return err instanceof Error && SNAPSHOT_UNSUPPORTED_RE.test(err.message);
}

function pickMutatedPreviousConfig(
  currentConfig: Readonly<Record<string, unknown>>,
  mutationBody: Readonly<Record<string, unknown>>,
  excludeKeys?: ReadonlySet<string>
): Record<string, unknown> {
  const subset: Record<string, unknown> = {};
  for (const key of Object.keys(mutationBody)) {
    if (!excludeKeys?.has(key) && Object.prototype.hasOwnProperty.call(currentConfig, key)) {
      subset[key] = currentConfig[key];
    }
  }
  return subset;
}

async function captureConfigOnlyFallback(
  client: ProxmoxRestClient,
  action: ResolvedMutationAction,
  snapName: string
): Promise<PreSnapshotCapture> {
  if (isFirewallRulesPost(action.method, action.endpoint)) {
    const previousRules = await captureFirewallRulesSnapshot(client, action.endpoint);
    return {
      snapshotId: `cfg_${snapName}`,
      previousConfig: {},
      previousRules,
      warnings: [CONFIG_ONLY_SNAPSHOT_WARNING],
    };
  }
  const existing = await client.getJson(action.endpoint);
  const currentConfig = asRecord(asRecord(existing).data);
  const excludeKeys = isFirewallRuleItemPut(action.method, action.endpoint)
    ? VOLATILE_RULE_KEYS
    : undefined;
  return {
    snapshotId: `cfg_${snapName}`,
    previousConfig: pickMutatedPreviousConfig(currentConfig, action.body, excludeKeys),
    warnings: [CONFIG_ONLY_SNAPSHOT_WARNING],
  };
}

const FEATURE_ENDPOINT_UNAVAILABLE_HTTP_RE = /\bHTTP\s+(?:400|404|405|501)\b/i;

function isFeatureExplicitlyUnsupported(payload: unknown): boolean {
  const raw = asRecord(asRecord(payload).data).hasFeature;
  return raw === false || raw === 0;
}

function isFeatureProbeUnavailableError(err: unknown): boolean {
  return (
    err instanceof ProxmoxSecurityError &&
    err.code === 'TRANSPORT_ERROR' &&
    FEATURE_ENDPOINT_UNAVAILABLE_HTTP_RE.test(err.message)
  );
}

async function isGuestSnapshotProactivelyUnsupported(
  client: ProxmoxRestClient,
  guest: SignedGuestTarget
): Promise<boolean> {
  const ep = `/api2/json/nodes/${encodeURIComponent(guest.node)}/${guest.kind}/${guest.vmid}/feature?feature=snapshot`;
  try {
    return isFeatureExplicitlyUnsupported(await client.getJson(ep));
  } catch (err) {
    if (isFeatureProbeUnavailableError(err)) {
      return false;
    }
    throw err;
  }
}

async function shouldSkipSnapshotProactively(
  client: ProxmoxRestClient,
  guest: SignedGuestTarget,
  action: ResolvedMutationAction
): Promise<boolean> {
  if (!isFallbackEligibleAction(action)) {
    return false;
  }
  return isGuestSnapshotProactivelyUnsupported(client, guest);
}

async function attemptNativeGuestSnapshot(
  client: ProxmoxRestClient,
  guest: SignedGuestTarget,
  snapName: string,
  pollOptions?: UpidPollOptions
): Promise<PreSnapshotCapture> {
  const ep = `/api2/json/nodes/${encodeURIComponent(guest.node)}/${guest.kind}/${guest.vmid}/snapshot`;
  const res = await client.postJson(ep, { snapname: snapName });
  await pollIfUpid(client, guest.node, res, pollOptions);
  return { snapshotId: snapName, previousConfig: {}, warnings: [] };
}

function canDegradeSnapshotError(action: ResolvedMutationAction, err: unknown): boolean {
  return isFallbackEligibleAction(action) && isSnapshotUnsupportedError(err);
}

async function tryGuestSnapshotWithFallback(
  client: ProxmoxRestClient,
  guest: SignedGuestTarget,
  action: ResolvedMutationAction,
  ctx: LiveSafeModeContext
): Promise<PreSnapshotCapture> {
  const snapName = buildSnapName(ctx.plan.planId);
  if (await shouldSkipSnapshotProactively(client, guest, action)) {
    return captureConfigOnlyFallback(client, action, snapName);
  }
  try {
    return await attemptNativeGuestSnapshot(client, guest, snapName, ctx.pollOptions);
  } catch (err) {
    if (canDegradeSnapshotError(action, err)) {
      return captureConfigOnlyFallback(client, action, snapName);
    }
    throw err;
  }
}

async function takeGuestOrConfigSnapshot(
  client: ProxmoxRestClient,
  guest: SignedGuestTarget | null,
  action: ResolvedMutationAction,
  ctx: LiveSafeModeContext
): Promise<PreSnapshotCapture> {
  const snapName = buildSnapName(ctx.plan.planId);
  if (guest !== null) {
    await assertAuthoritativeGuestProtection(
      client,
      guest,
      ctx.params.override_protected_tags === true
    );
    return tryGuestSnapshotWithFallback(client, guest, action, ctx);
  }
  const existing = await client.getJson(action.endpoint).catch(() => ({ data: {} }));
  return {
    snapshotId: `cfg_${snapName}`,
    previousConfig: asRecord(asRecord(existing).data),
    warnings: [],
  };
}

async function executeResolvedMutation(
  client: ProxmoxRestClient,
  action: ResolvedMutationAction,
  pollNode: string,
  pollOptions?: UpidPollOptions
): Promise<Record<string, unknown>> {
  const payload =
    action.method === 'POST'
      ? await client.postJson(action.endpoint, action.body)
      : await client.putJson(action.endpoint, action.body);
  const pollResult = await pollIfUpid(client, pollNode, payload, pollOptions);
  return { method: action.method, endpoint: action.endpoint, ...pollResult };
}

function matchesVerifyField(
  rawData: unknown,
  verifyField: string,
  verifyExpected: unknown
): boolean {
  if (Array.isArray(rawData)) {
    return rawData.some((item) => asRecord(item)[verifyField] === verifyExpected);
  }
  return asRecord(rawData)[verifyField] === verifyExpected;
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
    return matchesVerifyField(asRecord(payload).data, action.verifyField, action.verifyExpected);
  } catch {
    return false;
  }
}

interface RollbackExecSpec {
  readonly client: ProxmoxRestClient;
  readonly guest: SignedGuestTarget | null;
  readonly action: ResolvedMutationAction;
  readonly snapshotId: string;
  readonly previousConfig: Record<string, unknown>;
  readonly previousRules?: readonly Record<string, unknown>[];
  readonly pollOptions?: UpidPollOptions;
}

function computeAddedMutationKeys(
  mutationBody: Readonly<Record<string, unknown>>,
  previousConfig: Record<string, unknown>,
  excludeKeys?: ReadonlySet<string>
): readonly string[] {
  return Object.keys(mutationBody).filter(
    (k) => !excludeKeys?.has(k) && !Object.prototype.hasOwnProperty.call(previousConfig, k)
  );
}

async function verifyConfigRollbackState(
  client: ProxmoxRestClient,
  endpoint: string,
  previousConfig: Record<string, unknown>,
  addedKeys: readonly string[]
): Promise<boolean> {
  try {
    const after = asRecord(asRecord(await client.getJson(endpoint)).data);
    const restoredOk = Object.entries(previousConfig).every(
      ([k, v]) => JSON.stringify(after[k]) === JSON.stringify(v)
    );
    const deletedOk = addedKeys.every((k) => after[k] === undefined || after[k] === 0);
    return restoredOk && deletedOk;
  } catch {
    return false;
  }
}

async function executeConfigRollback(spec: RollbackExecSpec): Promise<boolean> {
  const excludeKeys = isFirewallRuleItemPut(spec.action.method, spec.action.endpoint)
    ? VOLATILE_RULE_KEYS
    : undefined;
  const addedKeys = computeAddedMutationKeys(spec.action.body, spec.previousConfig, excludeKeys);
  const hasPrevious = Object.keys(spec.previousConfig).length > 0;
  if (!hasPrevious && addedKeys.length === 0) {
    return false;
  }
  const restorePayload: Record<string, unknown> = {
    ...spec.previousConfig,
    ...(addedKeys.length > 0 ? { delete: addedKeys.join(',') } : {}),
  };
  await spec.client.putJson(spec.action.endpoint, restorePayload);
  return verifyConfigRollbackState(
    spec.client,
    spec.action.endpoint,
    spec.previousConfig,
    addedKeys
  );
}

async function executeNativeSnapshotRollback(
  spec: RollbackExecSpec,
  guest: SignedGuestTarget
): Promise<boolean> {
  const ep = `/api2/json/nodes/${encodeURIComponent(guest.node)}/${guest.kind}/${guest.vmid}/snapshot/${encodeURIComponent(spec.snapshotId)}/rollback`;
  const res = await spec.client.postJson(ep);
  await pollIfUpid(spec.client, guest.node, res, spec.pollOptions);
  return true;
}

async function executeRollbackAction(spec: RollbackExecSpec): Promise<boolean> {
  const nativeGuest = !spec.snapshotId.startsWith('cfg_') ? spec.guest : null;
  if (nativeGuest !== null) {
    return executeNativeSnapshotRollback(spec, nativeGuest);
  }
  if (spec.previousRules !== undefined) {
    return executeFirewallRulePostRollback({
      client: spec.client,
      endpoint: spec.action.endpoint,
      mutationBody: spec.action.body,
      previousRules: spec.previousRules,
    });
  }
  return spec.action.method === 'PUT' ? executeConfigRollback(spec) : false;
}

export function createLiveSafeModeCallbacks(ctx: LiveSafeModeContext): SafeModeCallbacks {
  if (ctx.target.kind === 'pdm') {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      "Safe Mode mutations are permanently disabled for read-only 'pdm' targets.",
      EXIT_GUARDRAIL
    );
  }
  const action = resolveMutationAction(ctx.plan, ctx.params, ctx.plannedBody);
  // REQ-059: guest identity comes strictly from the HMAC-signed plan, never untrusted params
  const guest = ctx.plan.guest;
  const client = ctx.clientPool.getClient(ctx.target);
  const pollNode = guest?.node ?? ctx.target.id;
  let capturedConfig: Record<string, unknown> = {};
  let capturedRules: readonly Record<string, unknown>[] | undefined;
  let preSnapshotWarnings: readonly string[] = [];

  return {
    takePreSnapshot: async () => {
      const snap = await takeGuestOrConfigSnapshot(client, guest, action, ctx);
      capturedConfig = snap.previousConfig;
      capturedRules = snap.previousRules;
      preSnapshotWarnings = snap.warnings;
      return snap.snapshotId;
    },
    getPreSnapshotWarnings: () => preSnapshotWarnings,
    applyMutation: () => executeResolvedMutation(client, action, pollNode, ctx.pollOptions),
    verifyPostFix: () => verifyActionPostFix(client, action),
    rollback: (snapshotId) =>
      executeRollbackAction({
        client,
        guest,
        action,
        snapshotId,
        previousConfig: capturedConfig,
        ...(capturedRules !== undefined ? { previousRules: capturedRules } : {}),
        ...(ctx.pollOptions ? { pollOptions: ctx.pollOptions } : {}),
      }),
  };
}
