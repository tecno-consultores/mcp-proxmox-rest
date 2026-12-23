// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Strict real-schema Proxmox VE / PBS capture replay engine (REQ-070, QA-MOCK-PARITY-01).
// Matches exact pathname+query from sanitized capture index.json and returns HTTP 404 for any uncaptured URL.

import * as fs from 'node:fs';
import * as path from 'node:path';
import type { RestFetchFn, RestFetchResponse } from '../../src/proxmox/restClient.js';

export const CAPTURE_BASE_EPOCH_SEC = 1_766_000_000;

export interface CaptureEntryFile {
  readonly path: string;
  readonly status: number;
  readonly body?: unknown;
  readonly error?: string;
}

export type ReplayOverride =
  | { readonly status: number; readonly body: unknown }
  | ((url: URL) => RestFetchResponse | Promise<RestFetchResponse>);

export interface ReplayFetchOptions {
  readonly nowMs?: number;
  readonly capturedAtSec?: number;
  readonly overrides?: Readonly<Record<string, ReplayOverride>>;
}

const EPOCH_SECOND_KEYS: ReadonlySet<string> = new Set([
  'notafter',
  'notbefore',
  'expire',
  'snaptime',
  'backup-time',
  'last-run-endtime',
  'starttime',
  'endtime',
]);

function rebaseTimestamps(value: unknown, deltaSec: number): unknown {
  if (deltaSec === 0 || value === null || value === undefined) {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => rebaseTimestamps(item, deltaSec));
  }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (EPOCH_SECOND_KEYS.has(k) && typeof v === 'number' && v > 1_000_000_000) {
        out[k] = v + deltaSec;
      } else {
        out[k] = rebaseTimestamps(v, deltaSec);
      }
    }
    return out;
  }
  return value;
}

function toJsonResponse(body: unknown, status: number): RestFetchResponse {
  return {
    status,
    ok: status >= 200 && status < 300,
    text: async () => JSON.stringify(body),
  };
}

function loadCaptureIndex(captureDir: string): Map<string, CaptureEntryFile> {
  const indexPath = path.join(captureDir, 'index.json');
  const index = JSON.parse(fs.readFileSync(indexPath, 'utf8')) as Record<string, string>;
  const map = new Map<string, CaptureEntryFile>();
  for (const [reqPath, filename] of Object.entries(index)) {
    const raw = JSON.parse(
      fs.readFileSync(path.join(captureDir, filename), 'utf8')
    ) as CaptureEntryFile;
    map.set(reqPath, raw);
  }
  return map;
}

export function createReplayFetch(
  captureDir: string,
  options: ReplayFetchOptions = {}
): RestFetchFn {
  const entries = loadCaptureIndex(captureDir);
  const capturedAtSec = options.capturedAtSec ?? CAPTURE_BASE_EPOCH_SEC;
  const deltaSec =
    options.nowMs !== undefined ? Math.floor(options.nowMs / 1000) - capturedAtSec : 0;
  const overrides = options.overrides ?? {};

  return async (urlRaw) => {
    const parsed = new URL(urlRaw);
    const exactKey = `${parsed.pathname}${parsed.search}`;
    const override = overrides[exactKey];
    if (override !== undefined) {
      if (typeof override === 'function') {
        return override(parsed);
      }
      return toJsonResponse(override.body, override.status);
    }
    const captured = entries.get(exactKey);
    if (captured === undefined) {
      return toJsonResponse(
        {
          data: null,
          errors: { endpoint: `HTTP 404: uncaptured endpoint '${exactKey}' in strict replay.` },
        },
        404
      );
    }
    const body = rebaseTimestamps(captured.body ?? { data: null }, deltaSec);
    return toJsonResponse(body, captured.status);
  };
}

export const PVE_CAPTURE_DIR = path.resolve('tests/fixtures/captures/pve');
export const PBS_CAPTURE_DIR = path.resolve('tests/fixtures/captures/pbs');

export function createPveReplayFetch(
  nowMs?: number,
  overrides?: Readonly<Record<string, ReplayOverride>>
): RestFetchFn {
  return createReplayFetch(PVE_CAPTURE_DIR, {
    ...(nowMs !== undefined ? { nowMs } : {}),
    ...(overrides !== undefined ? { overrides } : {}),
  });
}

export function createPbsReplayFetch(
  nowMs?: number,
  overrides?: Readonly<Record<string, ReplayOverride>>
): RestFetchFn {
  return createReplayFetch(PBS_CAPTURE_DIR, {
    ...(nowMs !== undefined ? { nowMs } : {}),
    ...(overrides !== undefined ? { overrides } : {}),
  });
}
