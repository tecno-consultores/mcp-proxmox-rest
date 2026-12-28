// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { asRecord, unwrapDataArray } from '../util/coerce.js';
import type { ProxmoxRestClient } from './restClient.js';

const CONFIG_OR_FW_OPTIONS_RE =
  /^\/api2\/json\/(?:cluster\/firewall\/options|nodes\/[^/]+\/(?:firewall\/options|(?:qemu|lxc)\/\d+\/(?:config|firewall\/options)))$/;
const FIREWALL_RULES_COLLECTION_RE =
  /^\/api2\/json\/(?:cluster|nodes\/[^/]+|nodes\/[^/]+\/(?:qemu|lxc)\/\d+)\/firewall\/rules$/;
const FIREWALL_RULE_ITEM_RE =
  /^\/api2\/json\/(?:cluster|nodes\/[^/]+|nodes\/[^/]+\/(?:qemu|lxc)\/\d+)\/firewall\/rules\/\d+$/;
const SAFE_DIGEST_RE = /^[a-f0-9]{40,64}$/i;

export const VOLATILE_RULE_KEYS: ReadonlySet<string> = new Set(['pos', 'digest', 'ipversion']);
const IGNORED_RULE_DIFF_KEYS: ReadonlySet<string> = new Set([
  'pos',
  'digest',
  'ipversion',
  'moveto',
]);
const CASE_INSENSITIVE_RULE_KEYS: ReadonlySet<string> = new Set([
  'action',
  'type',
  'proto',
  'macro',
  'log',
]);

export interface FallbackActionLike {
  readonly method: 'POST' | 'PUT';
  readonly endpoint: string;
  readonly body: Readonly<Record<string, unknown>>;
}

export interface FirewallRulePostRollbackSpec {
  readonly client: ProxmoxRestClient;
  readonly endpoint: string;
  readonly mutationBody: Readonly<Record<string, unknown>>;
  readonly previousRules: readonly Record<string, unknown>[];
}

export function isFirewallRulesPost(method: 'POST' | 'PUT', endpoint: string): boolean {
  return method === 'POST' && FIREWALL_RULES_COLLECTION_RE.test(endpoint);
}

export function isFirewallRuleItemPut(method: 'POST' | 'PUT', endpoint: string): boolean {
  return method === 'PUT' && FIREWALL_RULE_ITEM_RE.test(endpoint);
}

function isPutFallbackEligible(action: FallbackActionLike): boolean {
  if (action.method !== 'PUT') {
    return false;
  }
  if (CONFIG_OR_FW_OPTIONS_RE.test(action.endpoint)) {
    return true;
  }
  return FIREWALL_RULE_ITEM_RE.test(action.endpoint) && action.body.moveto === undefined;
}

export function isFallbackEligibleAction(action: FallbackActionLike): boolean {
  return isPutFallbackEligible(action) || isFirewallRulesPost(action.method, action.endpoint);
}

function compareCodepoint(a: string, b: string): number {
  if (a < b) {
    return -1;
  }
  return a > b ? 1 : 0;
}

function normalizeRuleScalar(key: string, value: unknown): string {
  if (typeof value === 'boolean') {
    return String(Number(value));
  }
  if (typeof value === 'number') {
    return String(value);
  }
  const text = typeof value === 'string' ? value.trim() : '';
  return CASE_INSENSITIVE_RULE_KEYS.has(key.toLowerCase()) ? text.toLowerCase() : text;
}

function isComparableRuleEntry(entry: readonly [string, unknown]): boolean {
  const [key, value] = entry;
  return !IGNORED_RULE_DIFF_KEYS.has(key) && value !== undefined && value !== null && value !== '';
}

function canonicalizeRule(rule: Readonly<Record<string, unknown>>): string {
  const entries = Object.entries(rule)
    .filter(isComparableRuleEntry)
    .map(([key, value]) => [key, normalizeRuleScalar(key, value)] as const)
    .sort(([a], [b]) => compareCodepoint(a, b));
  return JSON.stringify(entries);
}

function ruleMatchesMutationBody(
  rule: Readonly<Record<string, unknown>>,
  body: Readonly<Record<string, unknown>>
): boolean {
  const expectedEntries = Object.entries(body).filter(
    ([key, value]) => !IGNORED_RULE_DIFF_KEYS.has(key) && value !== undefined
  );
  return expectedEntries.every(
    ([key, expected]) => normalizeRuleScalar(key, rule[key]) === normalizeRuleScalar(key, expected)
  );
}

function rulesSequenceMatches(
  actual: readonly Record<string, unknown>[],
  expected: readonly Record<string, unknown>[]
): boolean {
  if (actual.length !== expected.length) {
    return false;
  }
  return actual.every(
    (rule, idx) => canonicalizeRule(rule) === canonicalizeRule(asRecord(expected[idx]))
  );
}

function isNonNegativeInt(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0;
}

function candidatePositionsForPost(
  body: Readonly<Record<string, unknown>>,
  afterLen: number
): readonly number[] {
  if (body.pos === undefined) {
    return [0];
  }
  if (!isNonNegativeInt(body.pos) || body.pos >= afterLen) {
    return [];
  }
  return body.pos === 0 ? [0] : [0, body.pos];
}

function hasMatchingPosField(
  rule: Readonly<Record<string, unknown>>,
  expectedPos: number
): boolean {
  return typeof rule.pos !== 'number' || rule.pos === expectedPos;
}

interface ValidatedRuleMatch {
  readonly pos: number;
  readonly rule: Record<string, unknown>;
}

function verifyCandidateAtPos(
  afterRules: readonly Record<string, unknown>[],
  previousRules: readonly Record<string, unknown>[],
  mutationBody: Readonly<Record<string, unknown>>,
  pos: number
): ValidatedRuleMatch | null {
  const candidate = asRecord(afterRules[pos]);
  if (!hasMatchingPosField(candidate, pos) || !ruleMatchesMutationBody(candidate, mutationBody)) {
    return null;
  }
  const remaining = [...afterRules.slice(0, pos), ...afterRules.slice(pos + 1)];
  return rulesSequenceMatches(remaining, previousRules) ? { pos, rule: candidate } : null;
}

function findValidatedInsertedRule(
  afterRules: readonly Record<string, unknown>[],
  previousRules: readonly Record<string, unknown>[],
  mutationBody: Readonly<Record<string, unknown>>
): ValidatedRuleMatch | null {
  if (afterRules.length !== previousRules.length + 1) {
    return null;
  }
  for (const pos of candidatePositionsForPost(mutationBody, afterRules.length)) {
    const match = verifyCandidateAtPos(afterRules, previousRules, mutationBody, pos);
    if (match !== null) {
      return match;
    }
  }
  return null;
}

function buildRuleDeleteEndpoint(
  collectionEndpoint: string,
  pos: number,
  liveRule: Readonly<Record<string, unknown>>
): string {
  const base = `${collectionEndpoint}/${pos}`;
  const digest = typeof liveRule.digest === 'string' ? liveRule.digest.trim() : '';
  return SAFE_DIGEST_RE.test(digest) ? `${base}?digest=${encodeURIComponent(digest)}` : base;
}

async function fetchLiveRulesSafe(
  client: ProxmoxRestClient,
  endpoint: string
): Promise<readonly Record<string, unknown>[] | null> {
  try {
    return unwrapDataArray(await client.getJson(endpoint));
  } catch {
    return null;
  }
}

async function deleteAndVerifyRule(
  spec: FirewallRulePostRollbackSpec,
  match: ValidatedRuleMatch
): Promise<boolean> {
  const deleteEp = buildRuleDeleteEndpoint(spec.endpoint, match.pos, match.rule);
  try {
    await spec.client.deleteJson(deleteEp);
  } catch {
    return false;
  }
  const postDelete = await fetchLiveRulesSafe(spec.client, spec.endpoint);
  return postDelete !== null && rulesSequenceMatches(postDelete, spec.previousRules);
}

export async function captureFirewallRulesSnapshot(
  client: ProxmoxRestClient,
  endpoint: string
): Promise<readonly Record<string, unknown>[]> {
  const rules = unwrapDataArray(await client.getJson(endpoint));
  return rules.map((rule) => ({ ...rule }));
}

export async function executeFirewallRulePostRollback(
  spec: FirewallRulePostRollbackSpec
): Promise<boolean> {
  const afterRules = await fetchLiveRulesSafe(spec.client, spec.endpoint);
  if (afterRules === null) {
    return false;
  }
  const match = findValidatedInsertedRule(afterRules, spec.previousRules, spec.mutationBody);
  if (match === null) {
    return false;
  }
  return deleteAndVerifyRule(spec, match);
}

export function extractValidRuleDigest(
  rule: Readonly<Record<string, unknown>>
): string | undefined {
  const digest = typeof rule.digest === 'string' ? rule.digest.trim() : '';
  return SAFE_DIGEST_RE.test(digest) ? digest : undefined;
}

export function extractDeletedMutationKeys(
  body: Readonly<Record<string, unknown>>
): readonly string[] {
  const raw = body.delete;
  if (typeof raw !== 'string') {
    return [];
  }
  return raw
    .split(/[,\s]+/)
    .map((k) => k.trim())
    .filter((k) => k.length > 0 && !VOLATILE_RULE_KEYS.has(k));
}
