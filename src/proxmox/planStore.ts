// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import { EXIT_GUARDRAIL, ProxmoxSecurityError } from '../security/errors.js';
import type { SignedRemediationPlan } from './safeMode.js';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const MAX_STORED_PLANS = 256;

interface StoredPlanRecord {
  readonly plan: SignedRemediationPlan;
  readonly approvalCodeHashHex: string;
  readonly plannedBody?: Readonly<Record<string, unknown>>;
  consumed: boolean;
}

function clonePlannedBody(
  body: Readonly<Record<string, unknown>>
): Readonly<Record<string, unknown>> {
  return Object.freeze(structuredClone(body));
}

export interface StoredPlanReceipt {
  readonly planId: string;
  readonly approvalCode: string;
}

export interface ConsumePlanInput {
  readonly planId: string;
  readonly approvalCode?: string;
  readonly signingSecret: string;
  readonly nowMs: number;
  readonly requireCode: boolean;
}

function encodeBase32(bytes: Uint8Array, length: number): string {
  let out = '';
  let bits = 0;
  let value = 0;
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5 && out.length < length) {
      bits -= 5;
      out += BASE32_ALPHABET[(value >>> bits) & 31]!;
    }
  }
  return out.slice(0, length);
}

export function generateIndependentApprovalCode(): string {
  const raw = encodeBase32(crypto.randomBytes(16), 8);
  return `${raw.slice(0, 4)}-${raw.slice(4, 8)}`;
}

function normalizeApprovalCode(raw: string): string {
  return raw.replaceAll(/[\s-]/g, '').toUpperCase();
}

function hashApprovalCode(code: string, signingSecret: string): string {
  return crypto
    .createHmac('sha256', signingSecret)
    .update(`approval:${normalizeApprovalCode(code)}`, 'utf8')
    .digest('hex');
}

function constantTimeHexEqual(a: string, b: string): boolean {
  const bufA = crypto.createHash('sha256').update(a, 'utf8').digest();
  const bufB = crypto.createHash('sha256').update(b, 'utf8').digest();
  return crypto.timingSafeEqual(bufA, bufB);
}

export class PlanStore {
  private readonly maxEntries: number;
  private readonly plans = new Map<string, StoredPlanRecord>();

  public constructor(maxEntries = MAX_STORED_PLANS) {
    this.maxEntries = Math.max(1, maxEntries);
  }

  private pruneExpired(nowMs: number): void {
    for (const [id, entry] of this.plans.entries()) {
      if (entry.consumed || entry.plan.expiresAtMs < nowMs) {
        this.plans.delete(id);
      }
    }
  }

  private evictIfFull(nowMs: number): void {
    if (this.plans.size < this.maxEntries) {
      return;
    }
    this.pruneExpired(nowMs);
    if (this.plans.size >= this.maxEntries) {
      const oldestKey = this.plans.keys().next().value;
      if (oldestKey !== undefined) {
        this.plans.delete(oldestKey);
      }
    }
  }

  public put(
    plan: SignedRemediationPlan,
    signingSecret: string,
    nowMs = Date.now(),
    plannedBody?: Readonly<Record<string, unknown>>
  ): StoredPlanReceipt {
    this.evictIfFull(nowMs);
    const approvalCode = generateIndependentApprovalCode();
    const approvalCodeHashHex = hashApprovalCode(approvalCode, signingSecret);
    this.plans.set(plan.planId, {
      plan,
      approvalCodeHashHex,
      ...(plannedBody !== undefined ? { plannedBody: clonePlannedBody(plannedBody) } : {}),
      consumed: false,
    });
    return { planId: plan.planId, approvalCode };
  }

  private getActiveEntry(planId: string, nowMs: number): StoredPlanRecord | undefined {
    const entry = this.plans.get(planId);
    if (entry === undefined || entry.consumed || entry.plan.expiresAtMs < nowMs) {
      return undefined;
    }
    return entry;
  }

  public peek(planId: string, nowMs = Date.now()): SignedRemediationPlan | null {
    return this.getActiveEntry(planId, nowMs)?.plan ?? null;
  }

  public peekBody(
    planId: string,
    nowMs = Date.now()
  ): Readonly<Record<string, unknown>> | undefined {
    const body = this.getActiveEntry(planId, nowMs)?.plannedBody;
    return body !== undefined ? clonePlannedBody(body) : undefined;
  }

  public consume(input: ConsumePlanInput): SignedRemediationPlan {
    this.pruneExpired(input.nowMs);
    const entry = this.plans.get(input.planId);
    if (entry === undefined || entry.consumed) {
      throw new ProxmoxSecurityError(
        'PERMISSION_DENIED',
        `Remediation plan '${input.planId}' was not found, expired, or already consumed.`,
        EXIT_GUARDRAIL
      );
    }
    if (input.requireCode) {
      this.assertApprovalCodeMatches(entry, input);
    }
    entry.consumed = true;
    this.plans.delete(input.planId);
    return entry.plan;
  }

  private assertApprovalCodeMatches(entry: StoredPlanRecord, input: ConsumePlanInput): void {
    const provided = input.approvalCode ?? '';
    const candidateHash = hashApprovalCode(provided, input.signingSecret);
    if (provided.trim() === '' || !constantTimeHexEqual(candidateHash, entry.approvalCodeHashHex)) {
      throw new ProxmoxSecurityError(
        'PERMISSION_DENIED',
        'Approval code mismatch under PROXMOX_APPROVAL_MODE=code-only.',
        EXIT_GUARDRAIL
      );
    }
  }

  public size(): number {
    return this.plans.size;
  }
}
