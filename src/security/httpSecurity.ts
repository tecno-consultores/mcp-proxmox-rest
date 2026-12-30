// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as path from 'node:path';
import { EXIT_GUARDRAIL, ProxmoxSecurityError } from './errors.js';
import { redactString, redactUnknown } from './redactor.js';

interface NonceConsumptionInput {
  readonly planId: string;
  readonly nonce: string;
  readonly expiresAtMs: number;
  readonly nowMs: number;
}

const DEFAULT_MAX_NONCES = 4096;

export class SingleUseNonceStore {
  private readonly maxEntries: number;
  private readonly used = new Map<string, number>();

  public constructor(maxEntries = DEFAULT_MAX_NONCES) {
    this.maxEntries = Math.max(1, maxEntries);
  }

  private pruneExpired(nowMs: number): void {
    for (const [key, exp] of this.used.entries()) {
      if (exp < nowMs) {
        this.used.delete(key);
      }
    }
  }

  private evictIfFull(): void {
    if (this.used.size < this.maxEntries) {
      return;
    }
    const oldest = this.used.keys().next().value;
    if (oldest !== undefined) {
      this.used.delete(oldest);
    }
  }

  public consumeOnce(input: NonceConsumptionInput): void {
    this.pruneExpired(input.nowMs);
    const compositeKey = `${input.planId}:${input.nonce}`;
    if (this.used.has(compositeKey)) {
      throw new ProxmoxSecurityError(
        'PERMISSION_DENIED',
        `Remediation plan '${input.planId}' nonce already consumed (replay blocked).`,
        EXIT_GUARDRAIL
      );
    }
    this.evictIfFull();
    this.used.set(compositeKey, input.expiresAtMs);
  }

  public size(): number {
    return this.used.size;
  }
}

export interface RateLimitOptions {
  readonly maxRequests?: number;
  readonly windowMs?: number;
  readonly maxBuckets?: number;
  readonly nowMs?: () => number;
}

const DEFAULT_MAX_BUCKETS = 10_000;

function resolveRateLimitConfig(options: RateLimitOptions) {
  return {
    maxRequests: Math.max(1, options.maxRequests ?? 120),
    windowMs: Math.max(1_000, options.windowMs ?? 60_000),
    maxBuckets: Math.max(1, options.maxBuckets ?? DEFAULT_MAX_BUCKETS),
    nowMs: options.nowMs ?? (() => Date.now()),
  };
}

export class HttpSlidingWindowRateLimiter {
  private readonly maxRequests: number;
  private readonly windowMs: number;
  private readonly maxBuckets: number;
  private readonly nowMs: () => number;
  private readonly buckets = new Map<string, number[]>();

  public constructor(options: RateLimitOptions = {}) {
    const resolved = resolveRateLimitConfig(options);
    this.maxRequests = resolved.maxRequests;
    this.windowMs = resolved.windowMs;
    this.maxBuckets = resolved.maxBuckets;
    this.nowMs = resolved.nowMs;
  }

  private pruneInactive(cutoff: number): void {
    for (const [key, timestamps] of this.buckets.entries()) {
      const latest = timestamps[timestamps.length - 1];
      if (latest === undefined || latest <= cutoff) {
        this.buckets.delete(key);
      }
    }
  }

  private evictIfFull(cutoff: number): void {
    if (this.buckets.size < this.maxBuckets) {
      return;
    }
    this.pruneInactive(cutoff);
    if (this.buckets.size >= this.maxBuckets) {
      const oldest = this.buckets.keys().next().value;
      if (oldest !== undefined) {
        this.buckets.delete(oldest);
      }
    }
  }

  public bucketCount(): number {
    return this.buckets.size;
  }

  public allow(clientKey: string): boolean {
    const now = this.nowMs();
    const cutoff = now - this.windowMs;
    const existing = this.buckets.get(clientKey);
    if (existing === undefined) {
      this.evictIfFull(cutoff);
    }
    const recent = (existing ?? []).filter((ts) => ts > cutoff);
    if (recent.length >= this.maxRequests) {
      this.buckets.delete(clientKey);
      this.buckets.set(clientKey, recent);
      return false;
    }
    recent.push(now);
    this.buckets.delete(clientKey);
    this.buckets.set(clientKey, recent);
    return true;
  }
}

export interface HttpAuditRecord {
  readonly ts: string;
  readonly method: string;
  readonly path: string;
  readonly status: number;
  readonly clientIp: string;
  readonly principalId: string;
  readonly durationMs: number;
  readonly error?: string;
}

export type AuditSinkFn = ((record: HttpAuditRecord) => void) & {
  readonly close?: () => Promise<void>;
  readonly registerErrorHook?: (fn: (err: unknown) => void) => void;
};

function openAppend0600NoFollow(filePath: string): number {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const flags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_APPEND |
    (fs.constants.O_NOFOLLOW ?? 0);
  const fd = fs.openSync(filePath, flags, 0o600);
  fs.fchmodSync(fd, 0o600);
  return fd;
}

interface NdjsonSinkState {
  fd: number | null;
  pendingWrites: number;
  closing: boolean;
  errorHooks: Array<(err: unknown) => void>;
  drainResolvers: Array<() => void>;
}

function resolveDrainWaiters(state: NdjsonSinkState): void {
  for (const resolve of state.drainResolvers.splice(0)) {
    resolve();
  }
}

function closeRawFdSafely(state: NdjsonSinkState, current: number): void {
  try {
    fs.closeSync(current);
  } catch (err) {
    notifySinkError(state, err);
  }
}

function closeFdQuietly(state: NdjsonSinkState): void {
  if (state.pendingWrites > 0) {
    return;
  }
  if (state.fd !== null) {
    const current = state.fd;
    state.fd = null;
    closeRawFdSafely(state, current);
  }
  resolveDrainWaiters(state);
}

function notifySinkError(state: NdjsonSinkState, err: unknown): void {
  for (const hook of state.errorHooks) {
    hook(err);
  }
}

export function createNdjsonAuditSink(
  filePath: string,
  onError?: (err: unknown) => void
): AuditSinkFn {
  const resolved = path.resolve(filePath);
  const state: NdjsonSinkState = {
    fd: null,
    pendingWrites: 0,
    closing: false,
    errorHooks: onError ? [onError] : [],
    drainResolvers: [],
  };

  const sink = ((record: HttpAuditRecord): void => {
    if (state.closing) {
      return;
    }
    try {
      const line = `${JSON.stringify(redactUnknown(record))}\n`;
      if (state.fd === null) {
        state.fd = openAppend0600NoFollow(resolved);
      }
      state.pendingWrites += 1;
      fs.write(state.fd, Buffer.from(line, 'utf8'), (writeErr) => {
        state.pendingWrites -= 1;
        if (writeErr !== null) {
          notifySinkError(state, writeErr);
        }
        if (state.closing) {
          closeFdQuietly(state);
        }
      });
    } catch (err) {
      notifySinkError(state, err);
    }
  }) as AuditSinkFn;

  Object.defineProperty(sink, 'close', {
    value: (): Promise<void> => {
      state.closing = true;
      if (state.pendingWrites === 0) {
        closeFdQuietly(state);
        return Promise.resolve();
      }
      return new Promise<void>((resolve) => {
        state.drainResolvers.push(resolve);
      });
    },
    enumerable: false,
  });

  Object.defineProperty(sink, 'registerErrorHook', {
    value: (fn: (err: unknown) => void): void => {
      state.errorHooks.push(fn);
    },
    enumerable: false,
  });

  return sink;
}

export function formatRedactedErrorLog(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  return redactString(raw).slice(0, 300);
}
