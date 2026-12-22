// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as path from 'node:path';
import { EXIT_GUARDRAIL, ProxmoxSecurityError } from './errors.js';
import { redactString, redactUnknown } from './redactor.js';

export interface NonceConsumptionInput {
  readonly planId: string;
  readonly nonce: string;
  readonly expiresAtMs: number;
  readonly nowMs: number;
}

export class SingleUseNonceStore {
  private readonly used = new Map<string, number>();

  private pruneExpired(nowMs: number): void {
    for (const [key, exp] of this.used.entries()) {
      if (exp < nowMs) {
        this.used.delete(key);
      }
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
    this.used.set(compositeKey, input.expiresAtMs);
  }

  public size(): number {
    return this.used.size;
  }
}

export interface RateLimitOptions {
  readonly maxRequests?: number;
  readonly windowMs?: number;
  readonly nowMs?: () => number;
}

export class HttpSlidingWindowRateLimiter {
  private readonly maxRequests: number;
  private readonly windowMs: number;
  private readonly nowMs: () => number;
  private readonly buckets = new Map<string, number[]>();

  public constructor(options: RateLimitOptions = {}) {
    this.maxRequests = Math.max(1, options.maxRequests ?? 120);
    this.windowMs = Math.max(1_000, options.windowMs ?? 60_000);
    this.nowMs = options.nowMs ?? (() => Date.now());
  }

  public allow(clientKey: string): boolean {
    const now = this.nowMs();
    const cutoff = now - this.windowMs;
    const recent = (this.buckets.get(clientKey) ?? []).filter((ts) => ts > cutoff);
    if (recent.length >= this.maxRequests) {
      this.buckets.set(clientKey, recent);
      return false;
    }
    recent.push(now);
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

export type AuditSinkFn = (record: HttpAuditRecord) => void;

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

export function createNdjsonAuditSink(filePath: string): AuditSinkFn {
  const resolved = path.resolve(filePath);
  return (record: HttpAuditRecord) => {
    const safe = redactUnknown(record);
    const line = `${JSON.stringify(safe)}\n`;
    const fd = openAppend0600NoFollow(resolved);
    try {
      fs.writeFileSync(fd, line, 'utf8');
    } finally {
      fs.closeSync(fd);
    }
  };
}

export function formatRedactedErrorLog(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  return redactString(raw).slice(0, 300);
}
