// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { EXIT_TRANSPORT, ProxmoxSecurityError } from '../security/errors.js';
import { redactString } from '../security/redactor.js';
import type { ProxmoxRestClient } from './restClient.js';

export interface UpidPollOptions {
  readonly maxPolls?: number;
  readonly pollIntervalMs?: number;
  readonly logLimit?: number;
  readonly sleepFn?: (ms: number) => Promise<void>;
}

export interface UpidPollResult {
  readonly upid: string;
  readonly node: string;
  readonly status: 'stopped';
  readonly exitstatus: string;
  readonly polls: number;
  readonly logs: readonly string[];
}

export const MAX_UPID_POLLS = 60;
const DEFAULT_MAX_POLLS = 20;
const DEFAULT_POLL_INTERVAL_MS = 1_000;
const DEFAULT_LOG_LIMIT = 50;

/* v8 ignore next 2 */
const DEFAULT_SLEEP: (ms: number) => Promise<void> = (ms) =>
  new Promise((resolve) => setTimeout(resolve, ms));

function asRecord(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' ? (value as Record<string, unknown>) : {};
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
  readonly pollIntervalMs: number;
  readonly logLimit: number;
  readonly sleepFn: (ms: number) => Promise<void>;
}

function resolvePollSettings(options: UpidPollOptions): ResolvedPollSettings {
  return {
    maxPolls: Math.min(Math.max(1, options.maxPolls ?? DEFAULT_MAX_POLLS), MAX_UPID_POLLS),
    pollIntervalMs: Math.max(0, options.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS),
    logLimit: Math.min(Math.max(1, options.logLimit ?? DEFAULT_LOG_LIMIT), 100),
    sleepFn: options.sleepFn ?? DEFAULT_SLEEP,
  };
}

async function checkSingleUpidAttempt(
  client: ProxmoxRestClient,
  spec: UpidAttemptSpec
): Promise<UpidPollResult | null> {
  const encodedNode = encodeURIComponent(spec.node);
  const encodedUpid = encodeURIComponent(spec.upid);
  const payload = await client.getJson(
    `/api2/json/nodes/${encodedNode}/tasks/${encodedUpid}/status`
  );
  const data = asRecord(asRecord(payload).data);
  if (data.status !== 'stopped') {
    return null;
  }
  const exitstatus = typeof data.exitstatus === 'string' ? data.exitstatus : 'UNKNOWN';
  const logs = await fetchRedactedUpidLogs(client, spec.node, spec.upid, spec.logLimit);
  if (exitstatus !== 'OK') {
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
    polls: spec.attempt,
    logs,
  };
}

export async function pollUpidTask(
  client: ProxmoxRestClient,
  node: string,
  upid: string,
  options: UpidPollOptions = {}
): Promise<UpidPollResult> {
  const settings = resolvePollSettings(options);
  for (let attempt = 1; attempt <= settings.maxPolls; attempt += 1) {
    const completed = await checkSingleUpidAttempt(client, {
      node,
      upid,
      attempt,
      logLimit: settings.logLimit,
    });
    if (completed !== null) {
      return completed;
    }
    if (attempt < settings.maxPolls) {
      await settings.sleepFn(settings.pollIntervalMs);
    }
  }
  throw new ProxmoxSecurityError(
    'TRANSPORT_ERROR',
    `UPID task '${upid}' timed out after ${settings.maxPolls} poll(s).`,
    EXIT_TRANSPORT
  );
}
