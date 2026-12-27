// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { EXIT_TRANSPORT, ProxmoxSecurityError } from '../security/errors.js';
import { redactString } from '../security/redactor.js';
import { asRecord } from '../util/coerce.js';
import type { ProxmoxRestClient } from './restClient.js';

export interface UpidPollOptions {
  readonly maxPolls?: number;
  readonly pollIntervalMs?: number;
  readonly timeoutMs?: number;
  readonly logLimit?: number;
  readonly nowMs?: () => number;
  readonly sleepFn?: (ms: number) => Promise<void>;
}

export type UpidOutcome = 'ok' | 'warnings';

export interface UpidPollResult {
  readonly upid: string;
  readonly node: string;
  readonly status: 'stopped';
  readonly exitstatus: string;
  readonly outcome: UpidOutcome;
  readonly warnings: readonly string[];
  readonly polls: number;
  readonly logs: readonly string[];
}

export const MAX_UPID_POLLS = 600;
export const DEFAULT_TASK_TIMEOUT_MS = 600_000;
export const MIN_TASK_TIMEOUT_MS = 180_000;
const DEFAULT_MAX_POLLS = 120;
const BASE_BACKOFF_MS = 1_000;
const MAX_BACKOFF_MS = 10_000;
const DEFAULT_LOG_LIMIT = 50;
const UPID_NODE_RE = /^UPID:([^:\s]+):/;
const WARNINGS_EXIT_RE = /^WARNINGS:\s*\d+$/;

/* v8 ignore next 2 */
const DEFAULT_SLEEP: (ms: number) => Promise<void> = (ms) =>
  new Promise((resolve) => setTimeout(resolve, ms));

/* v8 ignore next */
const DEFAULT_NOW: () => number = () => Date.now();

export function extractNodeFromUpid(upid: string): string | null {
  const match = UPID_NODE_RE.exec(upid.trim());
  const node = match?.[1];
  return node !== undefined && node.length > 0 ? node : null;
}

export function isWarningExitStatus(exitstatus: string): boolean {
  return WARNINGS_EXIT_RE.test(exitstatus.trim());
}

export function resolveTaskTimeoutMs(rawEnvValue: string | undefined): number {
  if (rawEnvValue === undefined || rawEnvValue.trim() === '') {
    return DEFAULT_TASK_TIMEOUT_MS;
  }
  const parsed = Number(rawEnvValue);
  if (!Number.isFinite(parsed) || parsed < MIN_TASK_TIMEOUT_MS) {
    return MIN_TASK_TIMEOUT_MS;
  }
  return Math.floor(parsed);
}

function extractLogLines(payload: unknown): readonly string[] {
  const data = asRecord(payload).data;
  if (!Array.isArray(data)) {
    return [];
  }
  return data
    .map((entry) => asRecord(entry).t)
    .filter((line): line is string => typeof line === 'string')
    .map((line) => redactString(line));
}

async function fetchRedactedUpidLogs(
  client: ProxmoxRestClient,
  node: string,
  upid: string,
  logLimit: number
): Promise<readonly string[]> {
  const encodedNode = encodeURIComponent(node);
  const encodedUpid = encodeURIComponent(upid);
  try {
    const payload = await client.getJson(
      `/api2/json/nodes/${encodedNode}/tasks/${encodedUpid}/log?limit=${logLimit}`
    );
    return extractLogLines(payload);
  } catch {
    return [];
  }
}

interface UpidAttemptSpec {
  readonly node: string;
  readonly upid: string;
  readonly attempt: number;
  readonly logLimit: number;
}

interface ResolvedPollSettings {
  readonly maxPolls: number;
  readonly fixedIntervalMs?: number;
  readonly timeoutMs: number;
  readonly logLimit: number;
  readonly nowMs: () => number;
  readonly sleepFn: (ms: number) => Promise<void>;
}

function clampBound(value: number | undefined, fallback: number, max: number): number {
  return Math.min(Math.max(1, value ?? fallback), max);
}

function resolveFixedInterval(pollIntervalMs: number | undefined): Partial<ResolvedPollSettings> {
  return pollIntervalMs !== undefined ? { fixedIntervalMs: Math.max(0, pollIntervalMs) } : {};
}

function resolvePollSettings(options: UpidPollOptions): ResolvedPollSettings {
  return {
    maxPolls: clampBound(options.maxPolls, DEFAULT_MAX_POLLS, MAX_UPID_POLLS),
    ...resolveFixedInterval(options.pollIntervalMs),
    timeoutMs: Math.max(1, options.timeoutMs ?? DEFAULT_TASK_TIMEOUT_MS),
    logLimit: clampBound(options.logLimit, DEFAULT_LOG_LIMIT, 100),
    nowMs: options.nowMs ?? DEFAULT_NOW,
    sleepFn: options.sleepFn ?? DEFAULT_SLEEP,
  };
}

function computePollDelayMs(settings: ResolvedPollSettings, attempt: number): number {
  if (settings.fixedIntervalMs !== undefined) {
    return settings.fixedIntervalMs;
  }
  const shift = Math.min(attempt - 1, 4);
  return Math.min(MAX_BACKOFF_MS, BASE_BACKOFF_MS * 2 ** shift);
}

function classifyStoppedExit(
  spec: UpidAttemptSpec,
  exitstatus: string,
  logs: readonly string[]
): UpidPollResult {
  const isWarning = isWarningExitStatus(exitstatus);
  if (exitstatus !== 'OK' && !isWarning) {
    throw new ProxmoxSecurityError(
      'TRANSPORT_ERROR',
      `UPID task '${spec.upid}' failed with exitstatus '${redactString(exitstatus)}'.`,
      EXIT_TRANSPORT
    );
  }
  return {
    upid: spec.upid,
    node: spec.node,
    status: 'stopped',
    exitstatus,
    outcome: isWarning ? 'warnings' : 'ok',
    warnings: isWarning ? [`UPID task '${spec.upid}' completed with ${exitstatus}.`] : [],
    polls: spec.attempt,
    logs,
  };
}

async function fetchUpidStatusPayload(
  client: ProxmoxRestClient,
  statusPath: string,
  upid: string
): Promise<unknown> {
  try {
    return await client.getJson(statusPath);
  } catch (err) {
    const detail = redactString(err instanceof Error ? err.message : String(err));
    throw new ProxmoxSecurityError(
      'UPID_POLL_ERROR',
      `Transient error polling UPID task '${upid}': ${detail}`,
      EXIT_TRANSPORT
    );
  }
}

async function checkSingleUpidAttempt(
  client: ProxmoxRestClient,
  spec: UpidAttemptSpec
): Promise<UpidPollResult | null> {
  const encodedNode = encodeURIComponent(spec.node);
  const encodedUpid = encodeURIComponent(spec.upid);
  const statusPath = `/api2/json/nodes/${encodedNode}/tasks/${encodedUpid}/status`;
  const payload = await fetchUpidStatusPayload(client, statusPath, spec.upid);
  const data = asRecord(asRecord(payload).data);
  if (data.status !== 'stopped') {
    return null;
  }
  const exitstatus = typeof data.exitstatus === 'string' ? data.exitstatus : 'UNKNOWN';
  const logs = await fetchRedactedUpidLogs(client, spec.node, spec.upid, spec.logLimit);
  return classifyStoppedExit(spec, exitstatus, logs);
}

async function waitBetweenPolls(
  settings: ResolvedPollSettings,
  startedAt: number,
  attempt: number
): Promise<boolean> {
  if (attempt >= settings.maxPolls || settings.nowMs() - startedAt >= settings.timeoutMs) {
    return false;
  }
  await settings.sleepFn(computePollDelayMs(settings, attempt));
  return true;
}

async function runPollLoop(
  client: ProxmoxRestClient,
  effectiveNode: string,
  upid: string,
  settings: ResolvedPollSettings
): Promise<UpidPollResult | null> {
  const startedAt = settings.nowMs();
  for (let attempt = 1; attempt <= settings.maxPolls; attempt += 1) {
    const completed = await checkSingleUpidAttempt(client, {
      node: effectiveNode,
      upid,
      attempt,
      logLimit: settings.logLimit,
    });
    if (completed !== null) {
      return completed;
    }
    if (!(await waitBetweenPolls(settings, startedAt, attempt))) {
      return null;
    }
  }
  return null;
}

export async function pollUpidTask(
  client: ProxmoxRestClient,
  node: string,
  upid: string,
  options: UpidPollOptions = {}
): Promise<UpidPollResult> {
  const effectiveNode = extractNodeFromUpid(upid) ?? node;
  const completed = await runPollLoop(client, effectiveNode, upid, resolvePollSettings(options));
  if (completed !== null) {
    return completed;
  }
  throw new ProxmoxSecurityError(
    'UPID_TIMEOUT',
    `UPID task '${upid}' timed out after polling node '${effectiveNode}'; task may still be running.`,
    EXIT_TRANSPORT
  );
}
