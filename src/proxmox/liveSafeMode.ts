// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { FleetTarget } from '../config/inventory.js';
import { EXIT_CONFIG, EXIT_GUARDRAIL, ProxmoxSecurityError } from '../security/errors.js';
import { assertNotProtectedTags, parseProxmoxTagsString } from '../security/policy.js';
import { redactUnknown } from '../security/redactor.js';
import { asRecord } from '../util/coerce.js';
import {
  captureFirewallRulesSnapshot,
  executeFirewallRulePostRollback,
  extractDeletedMutationKeys,
  extractValidRuleDigest,
  isFallbackEligibleAction,
  isFirewallRuleItemPut,
  isFirewallRulesPost,
  VOLATILE_RULE_KEYS,
} from './firewallRuleRollback.js';
import type { TargetClientPool } from './liveCollector.js';
import type { ProxmoxRestClient } from './restClient.js';
import {
  assertSafeMutationEndpoint,
  computeBodySha256,
  extractGuestTargetFromEndpoint,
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

function guestTargetsEqual(a: SignedGuestTarget | null, b: SignedGuestTarget): boolean {
  return a !== null && a.node === b.node && a.kind === b.kind && a.vmid === b.vmid;
}

function assertPlanGuestBinding(plan: SignedRemediationPlan, endpoint: string): void {
  const endpointGuest = extractGuestTargetFromEndpoint(endpoint);
  if (endpointGuest !== null && !guestTargetsEqual(plan.guest, endpointGuest)) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `Safe Mode guest endpoint '${endpoint}' does not match signed plan guest target.`,
      EXIT_GUARDRAIL
    );
  }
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
  assertPlanGuestBinding(plan, resolved.endpoint);
}

const SNAPSHOT_UNSUPPORTED_RE =
  /snapshot feature is not available|does not support snapshots|snapshots? (?:are|is) not supported/i;

const CONFIG_ONLY_SNAPSHOT_WARNING = 'snapshot_fallback: "config_only_storage_unsupported"';
const FIREWALL_CONFIG_SNAPSHOT_WARNING = 'snapshot_mode: "config_only_firewall"';
const CLUSTER_VOLATILE_KEYS: ReadonlySet<string> = new Set(['digest']);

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

function resolveAllowedVerifyEndpoint(
  plan: SignedRemediationPlan,
  safeEp: string,
  curated: ResolvedMutationAction | undefined
): string {
  return plan.verifyEndpoint ?? curated?.verifyEndpoint ?? safeEp;
}

function resolveVerifyEndpoint(
  plan: SignedRemediationPlan,
  safeEp: string,
  params: Readonly<Record<string, unknown>>,
  curated: ResolvedMutationAction | undefined
): string {
  const allowed = resolveAllowedVerifyEndpoint(plan, safeEp, curated);
  const rawVerify = asString(params.verify_endpoint);
  if (rawVerify === '') {
    return allowed;
  }
  const safeVerify = assertSafeMutationEndpoint(rawVerify);
  if (safeVerify !== allowed) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `Unsigned apply-time verify_endpoint override ('${safeVerify}') does not match signed plan endpoint.`,
      EXIT_GUARDRAIL
    );
  }
  return safeVerify;
}

function assertSignedVerifyFieldMatches(
  signedField: string | undefined,
  paramField: string | undefined
): void {
  if (signedField !== undefined && paramField !== undefined && paramField !== signedField) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `Apply-time verify_field ('${paramField}') does not match signed plan verify_field.`,
      EXIT_GUARDRAIL
    );
  }
}

function resolveVerifyField(
  plan: SignedRemediationPlan,
  params: Readonly<Record<string, unknown>>,
  curated: ResolvedMutationAction | undefined
): string | undefined {
  const paramField = typeof params.verify_field === 'string' ? params.verify_field : undefined;
  const lockedField = plan.verifyField ?? curated?.verifyField;
  assertSignedVerifyFieldMatches(lockedField, paramField);
  return lockedField ?? paramField;
}

function assertSignedVerifyExpectedMatches(signedExpected: unknown, paramExpected: unknown): void {
  if (
    signedExpected !== undefined &&
    paramExpected !== undefined &&
    JSON.stringify(paramExpected) !== JSON.stringify(signedExpected)
  ) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      'Apply-time verify_expected does not match signed plan verify_expected.',
      EXIT_GUARDRAIL
    );
  }
}

function resolveVerifyExpected(
  plan: SignedRemediationPlan,
  params: Readonly<Record<string, unknown>>,
  curated: ResolvedMutationAction | undefined
): unknown {
  const lockedExpected =
    plan.verifyExpected !== undefined ? plan.verifyExpected : curated?.verifyExpected;
  assertSignedVerifyExpectedMatches(lockedExpected, params.verify_expected);
  return lockedExpected !== undefined ? lockedExpected : params.verify_expected;
}

function resolveVerifyConfig(
  plan: SignedRemediationPlan,
  safeEp: string,
  params: Readonly<Record<string, unknown>>,
  curated: ResolvedMutationAction | undefined
): Pick<ResolvedMutationAction, 'verifyEndpoint' | 'verifyField' | 'verifyExpected'> {
  const verifyEndpoint = resolveVerifyEndpoint(plan, safeEp, params, curated);
  const verifyField = resolveVerifyField(plan, params, curated);
  const verifyExpected = resolveVerifyExpected(plan, params, curated);
  return {
    verifyEndpoint,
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
  const safeEp = assertSafeMutationEndpoint(rawEndpoint);
  return {
    method: resolveEffectiveMethod(params.method, curated?.method ?? plan.method),
    endpoint: safeEp,
    body: {},
    ...resolveVerifyConfig(plan, safeEp, params, curated),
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

function collectTrackedConfigKeys(
  mutationBody: Readonly<Record<string, unknown>>
): readonly string[] {
  const keys = new Set<string>(Object.keys(mutationBody));
  for (const deletedKey of extractDeletedMutationKeys(mutationBody)) {
    keys.add(deletedKey);
  }
  keys.delete('delete');
  return [...keys];
}

function pickMutatedPreviousConfig(
  currentConfig: Readonly<Record<string, unknown>>,
  mutationBody: Readonly<Record<string, unknown>>,
  excludeKeys?: ReadonlySet<string>
): Record<string, unknown> {
  const subset: Record<string, unknown> = {};
  for (const key of collectTrackedConfigKeys(mutationBody)) {
    if (!excludeKeys?.has(key) && Object.prototype.hasOwnProperty.call(currentConfig, key)) {
      subset[key] = currentConfig[key];
    }
  }
  return subset;
}

async function captureConfigOnlyFallback(
  client: ProxmoxRestClient,
  action: ResolvedMutationAction,
  snapName: string,
  warning = CONFIG_ONLY_SNAPSHOT_WARNING
): Promise<PreSnapshotCapture> {
  if (isFirewallRulesPost(action.method, action.endpoint)) {
    const previousRules = await captureFirewallRulesSnapshot(client, action.endpoint);
    return {
      snapshotId: `cfg_${snapName}`,
      previousConfig: {},
      previousRules,
      warnings: [warning],
    };
  }
  const existing = await client.getJson(action.endpoint);
  const currentConfig = asRecord(asRecord(existing).data);
  const excludeKeys = isFirewallRuleItemPut(action.method, action.endpoint)
    ? VOLATILE_RULE_KEYS
    : CLUSTER_VOLATILE_KEYS;
  return {
    snapshotId: `cfg_${snapName}`,
    previousConfig: pickMutatedPreviousConfig(currentConfig, action.body, excludeKeys),
    warnings: [warning],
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

function isGuestFirewallEndpoint(endpoint: string): boolean {
  return endpoint.includes('/firewall/');
}

function captureGuestFirewallSnapshot(
  client: ProxmoxRestClient,
  action: ResolvedMutationAction,
  snapName: string
): Promise<PreSnapshotCapture> {
  if (!isFallbackEligibleAction(action)) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `Safe Mode firewall mutation '${action.method} ${action.endpoint}' is not eligible for config-only rollback (moveto/unsupported operation blocked).`,
      EXIT_GUARDRAIL
    );
  }
  return captureConfigOnlyFallback(client, action, snapName, FIREWALL_CONFIG_SNAPSHOT_WARNING);
}

async function tryGuestSnapshotWithFallback(
  client: ProxmoxRestClient,
  guest: SignedGuestTarget,
  action: ResolvedMutationAction,
  ctx: LiveSafeModeContext
): Promise<PreSnapshotCapture> {
  const snapName = buildSnapName(ctx.plan.planId);
  if (isGuestFirewallEndpoint(action.endpoint)) {
    return captureGuestFirewallSnapshot(client, action, snapName);
  }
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

function assertClusterOrNodeFirewallEligible(action: ResolvedMutationAction): void {
  if (isFirewallRuleItemPut(action.method, action.endpoint) && !isFallbackEligibleAction(action)) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `Firewall rule mutation on '${action.endpoint}' is ineligible for config-only rollback (moveto/unsupported action blocked fail-closed).`,
      EXIT_GUARDRAIL
    );
  }
}

async function captureClusterOrNodeConfigSnapshot(
  client: ProxmoxRestClient,
  action: ResolvedMutationAction,
  snapName: string
): Promise<PreSnapshotCapture> {
  assertClusterOrNodeFirewallEligible(action);
  try {
    if (isFirewallRulesPost(action.method, action.endpoint)) {
      const previousRules = await captureFirewallRulesSnapshot(client, action.endpoint);
      return {
        snapshotId: `cfg_${snapName}`,
        previousConfig: {},
        previousRules,
        warnings: [],
      };
    }
    const existing = await client.getJson(action.endpoint);
    const currentConfig = asRecord(asRecord(existing).data);
    const excludeKeys = isFirewallRuleItemPut(action.method, action.endpoint)
      ? VOLATILE_RULE_KEYS
      : CLUSTER_VOLATILE_KEYS;
    return {
      snapshotId: `cfg_${snapName}`,
      previousConfig: pickMutatedPreviousConfig(currentConfig, action.body, excludeKeys),
      warnings: [],
    };
  } catch {
    return {
      snapshotId: `cfg_failed_${snapName}`,
      previousConfig: {},
      warnings: ['Pre-snapshot GET failed; automatic config rollback unavailable (fail closed).'],
    };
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
  return captureClusterOrNodeConfigSnapshot(client, action, snapName);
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
  readonly postMutationDigest?: string;
  readonly rollbackWarnings: string[];
  readonly pollOptions?: UpidPollOptions;
}

function computeAddedMutationKeys(
  mutationBody: Readonly<Record<string, unknown>>,
  previousConfig: Record<string, unknown>,
  excludeKeys?: ReadonlySet<string>
): readonly string[] {
  return Object.keys(mutationBody).filter(
    (k) =>
      k !== 'delete' &&
      !excludeKeys?.has(k) &&
      !Object.prototype.hasOwnProperty.call(previousConfig, k)
  );
}

async function fetchCurrentRuleDigest(
  client: ProxmoxRestClient,
  endpoint: string
): Promise<string | undefined> {
  try {
    const payload = await client.getJson(endpoint);
    return extractValidRuleDigest(asRecord(asRecord(payload).data));
  } catch {
    return undefined;
  }
}

async function attachFirewallRuleRollbackDigest(
  spec: RollbackExecSpec,
  basePayload: Record<string, unknown>
): Promise<Record<string, unknown> | null> {
  const liveDigest = await fetchCurrentRuleDigest(spec.client, spec.action.endpoint);
  if (
    spec.postMutationDigest !== undefined &&
    liveDigest !== undefined &&
    liveDigest !== spec.postMutationDigest
  ) {
    spec.rollbackWarnings.push(
      'Firewall rule digest changed concurrently after apply; automatic rollback aborted to avoid overwriting concurrent edits.'
    );
    return null;
  }
  return liveDigest !== undefined ? { ...basePayload, digest: liveDigest } : basePayload;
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

function hasRollbackPayload(
  previousConfig: Readonly<Record<string, unknown>>,
  addedKeys: readonly string[]
): boolean {
  return Object.keys(previousConfig).length > 0 || addedKeys.length > 0;
}

async function buildConfigRestorePayload(
  spec: RollbackExecSpec,
  addedKeys: readonly string[],
  isRulePut: boolean
): Promise<Record<string, unknown> | null> {
  const basePayload: Record<string, unknown> = {
    ...spec.previousConfig,
    ...(addedKeys.length > 0 ? { delete: addedKeys.join(',') } : {}),
  };
  return isRulePut ? attachFirewallRuleRollbackDigest(spec, basePayload) : basePayload;
}

async function executeConfigRollback(spec: RollbackExecSpec): Promise<boolean> {
  if (spec.snapshotId.startsWith('cfg_failed_')) {
    return false;
  }
  const isRulePut = isFirewallRuleItemPut(spec.action.method, spec.action.endpoint);
  const excludeKeys = isRulePut ? VOLATILE_RULE_KEYS : CLUSTER_VOLATILE_KEYS;
  const addedKeys = computeAddedMutationKeys(spec.action.body, spec.previousConfig, excludeKeys);
  if (!hasRollbackPayload(spec.previousConfig, addedKeys)) {
    return false;
  }
  const restorePayload = await buildConfigRestorePayload(spec, addedKeys, isRulePut);
  if (restorePayload === null) {
    return false;
  }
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
  let postMutationDigest: string | undefined;
  let preSnapshotWarnings: readonly string[] = [];
  const rollbackWarnings: string[] = [];

  return {
    takePreSnapshot: async () => {
      const snap = await takeGuestOrConfigSnapshot(client, guest, action, ctx);
      capturedConfig = snap.previousConfig;
      capturedRules = snap.previousRules;
      preSnapshotWarnings = snap.warnings;
      return snap.snapshotId;
    },
    getPreSnapshotWarnings: () => preSnapshotWarnings,
    getRollbackWarnings: () => rollbackWarnings,
    applyMutation: async () => {
      const result = await executeResolvedMutation(client, action, pollNode, ctx.pollOptions);
      if (isFirewallRuleItemPut(action.method, action.endpoint)) {
        postMutationDigest = await fetchCurrentRuleDigest(client, action.endpoint);
      }
      return result;
    },
    verifyPostFix: () => verifyActionPostFix(client, action),
    rollback: (snapshotId) =>
      executeRollbackAction({
        client,
        guest,
        action,
        snapshotId,
        previousConfig: capturedConfig,
        rollbackWarnings,
        ...(capturedRules !== undefined ? { previousRules: capturedRules } : {}),
        ...(postMutationDigest !== undefined ? { postMutationDigest } : {}),
        ...(ctx.pollOptions ? { pollOptions: ctx.pollOptions } : {}),
      }),
  };
}
