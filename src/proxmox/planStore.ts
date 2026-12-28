// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import { EXIT_GUARDRAIL, ProxmoxSecurityError } from '../security/errors.js';
import type { SignedRemediationPlan } from './safeMode.js';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const MAX_STORED_PLANS = 256;
const APPROVAL_CODE_LENGTH = 26;
const MAX_APPROVAL_ATTEMPTS = 3;

export type PlanDomain = 'remediation' | 'provision';

interface StoredPlanRecord {
  readonly plan: SignedRemediationPlan;
  readonly approvalCodeHashHex: string;
  readonly domain: PlanDomain;
  readonly principalId?: string;
  readonly plannedBody?: Readonly<Record<string, unknown>>;
  failedAttempts: number;
  consumed: boolean;
}

export interface PutPlanOptions {
  readonly plannedBody?: Readonly<Record<string, unknown>>;
  readonly domain?: PlanDomain;
  readonly principalId?: string;
}

export interface PlanLookupFilter {
  readonly domain?: PlanDomain;
  readonly principalId?: string;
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
  readonly domain?: PlanDomain;
  readonly principalId?: string;
}

function drainBase32Bits(state: { value: number; bits: number; out: string }): void {
  while (state.bits >= 5) {
    state.bits -= 5;
    state.out += BASE32_ALPHABET[(state.value >>> state.bits) & 31]!;
  }
}

function encodeBase32(bytes: Uint8Array, length: number): string {
  const state = { value: 0, bits: 0, out: '' };
  for (const byte of bytes) {
    state.value = (state.value << 8) | byte;
    state.bits += 8;
    drainBase32Bits(state);
  }
  if (state.bits > 0) {
    state.out += BASE32_ALPHABET[(state.value << (5 - state.bits)) & 31]!;
  }
  return state.out.slice(0, length);
}

export function generateIndependentApprovalCode(): string {
  const raw = encodeBase32(crypto.randomBytes(16), APPROVAL_CODE_LENGTH);
  const groups: string[] = [];
  for (let i = 0; i < raw.length; i += 4) {
    groups.push(raw.slice(i, i + 4));
  }
  return groups.join('-');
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

function isPutPlanOptions(
  value: PutPlanOptions | Readonly<Record<string, unknown>> | undefined
): value is PutPlanOptions {
  if (value === undefined) {
    return false;
  }
  return 'domain' in value || 'principalId' in value || 'plannedBody' in value;
}

function normalizePutOptions(
  optionsOrBody?: PutPlanOptions | Readonly<Record<string, unknown>>
): PutPlanOptions {
  if (optionsOrBody === undefined) {
    return {};
  }
  return isPutPlanOptions(optionsOrBody) ? optionsOrBody : { plannedBody: optionsOrBody };
}

function matchesDomain(entry: StoredPlanRecord, domain?: PlanDomain): boolean {
  return domain === undefined || entry.domain === domain;
}

function matchesPrincipal(entry: StoredPlanRecord, principalId?: string): boolean {
  return entry.principalId === undefined || principalId === entry.principalId;
}

function entryMatchesFilter(entry: StoredPlanRecord, filter?: PlanLookupFilter): boolean {
  return matchesDomain(entry, filter?.domain) && matchesPrincipal(entry, filter?.principalId);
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
    optionsOrBody?: PutPlanOptions | Readonly<Record<string, unknown>>
  ): StoredPlanReceipt {
    this.evictIfFull(nowMs);
    const opts = normalizePutOptions(optionsOrBody);
    const approvalCode = generateIndependentApprovalCode();
    const approvalCodeHashHex = hashApprovalCode(approvalCode, signingSecret);
    this.plans.set(plan.planId, {
      plan,
      approvalCodeHashHex,
      domain: opts.domain ?? 'remediation',
      ...(opts.principalId !== undefined ? { principalId: opts.principalId } : {}),
      ...(opts.plannedBody !== undefined
        ? { plannedBody: clonePlannedBody(opts.plannedBody) }
        : {}),
      failedAttempts: 0,
      consumed: false,
    });
    return { planId: plan.planId, approvalCode };
  }

  private getActiveEntry(
    planId: string,
    nowMs: number,
    filter?: PlanLookupFilter
  ): StoredPlanRecord | undefined {
    const entry = this.plans.get(planId);
    if (entry === undefined || entry.consumed || entry.plan.expiresAtMs < nowMs) {
      return undefined;
    }
    return entryMatchesFilter(entry, filter) ? entry : undefined;
  }

  public peek(
    planId: string,
    nowMs = Date.now(),
    filter?: PlanLookupFilter
  ): SignedRemediationPlan | null {
    return this.getActiveEntry(planId, nowMs, filter)?.plan ?? null;
  }

  public peekBody(
    planId: string,
    nowMs = Date.now(),
    filter?: PlanLookupFilter
  ): Readonly<Record<string, unknown>> | undefined {
    const body = this.getActiveEntry(planId, nowMs, filter)?.plannedBody;
    return body !== undefined ? clonePlannedBody(body) : undefined;
  }

  public consume(input: ConsumePlanInput): SignedRemediationPlan {
    this.pruneExpired(input.nowMs);
    const entry = this.getActiveEntry(input.planId, input.nowMs, {
      ...(input.domain !== undefined ? { domain: input.domain } : {}),
      ...(input.principalId !== undefined ? { principalId: input.principalId } : {}),
    });
    if (entry === undefined) {
      throw new ProxmoxSecurityError(
        'PERMISSION_DENIED',
        `Remediation plan '${input.planId}' was not found, expired, or not authorized for this principal/domain.`,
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
      entry.failedAttempts += 1;
      if (entry.failedAttempts >= MAX_APPROVAL_ATTEMPTS) {
        entry.consumed = true;
        this.plans.delete(input.planId);
      }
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
