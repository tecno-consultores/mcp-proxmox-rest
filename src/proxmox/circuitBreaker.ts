// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { EXIT_TRANSPORT, ProxmoxSecurityError } from '../security/errors.js';

export type CircuitState = 'CLOSED' | 'OPEN' | 'HALF_OPEN';

export interface CircuitBreakerOptions {
  readonly failureThreshold?: number;
  readonly cooldownMs?: number;
  readonly now?: () => number;
}

export interface CircuitSnapshot {
  readonly targetId: string;
  readonly state: CircuitState;
  readonly consecutiveFailures: number;
  readonly openedAtMs: number | null;
}

const DEFAULT_FAILURE_THRESHOLD = 3;
const DEFAULT_COOLDOWN_MS = 30_000;

export class TargetCircuitBreaker {
  public readonly targetId: string;
  private readonly failureThreshold: number;
  private readonly cooldownMs: number;
  private readonly now: () => number;
  private state: CircuitState = 'CLOSED';
  private consecutiveFailures = 0;
  private openedAtMs: number | null = null;
  private probeInFlight = false;

  public constructor(targetId: string, options: CircuitBreakerOptions = {}) {
    this.targetId = targetId;
    this.failureThreshold = options.failureThreshold ?? DEFAULT_FAILURE_THRESHOLD;
    this.cooldownMs = options.cooldownMs ?? DEFAULT_COOLDOWN_MS;
    this.now = options.now ?? (() => Date.now());
  }

  public getSnapshot(): CircuitSnapshot {
    this.refreshState();
    return {
      targetId: this.targetId,
      state: this.state,
      consecutiveFailures: this.consecutiveFailures,
      openedAtMs: this.openedAtMs,
    };
  }

  public assertCanExecute(): void {
    this.refreshState();
    if (this.state === 'OPEN') {
      throw new ProxmoxSecurityError(
        'CIRCUIT_OPEN',
        `Circuit breaker OPEN for target '${this.targetId}'; skipping probe during cooldown.`,
        EXIT_TRANSPORT
      );
    }
    this.acquireHalfOpenProbe();
  }

  public recordSuccess(): void {
    this.probeInFlight = false;
    this.state = 'CLOSED';
    this.consecutiveFailures = 0;
    this.openedAtMs = null;
  }

  public recordFailure(): void {
    this.probeInFlight = false;
    this.consecutiveFailures += 1;
    if (this.state === 'HALF_OPEN' || this.consecutiveFailures >= this.failureThreshold) {
      this.state = 'OPEN';
      this.openedAtMs = this.now();
    }
  }

  public releaseProbe(): void {
    this.probeInFlight = false;
  }

  private acquireHalfOpenProbe(): void {
    if (this.state !== 'HALF_OPEN') {
      return;
    }
    if (this.probeInFlight) {
      throw new ProxmoxSecurityError(
        'CIRCUIT_OPEN',
        `Circuit breaker HALF_OPEN probe already in flight for target '${this.targetId}'.`,
        EXIT_TRANSPORT
      );
    }
    this.probeInFlight = true;
  }

  private refreshState(): void {
    if (this.state !== 'OPEN' || this.openedAtMs === null) {
      return;
    }
    if (this.now() - this.openedAtMs >= this.cooldownMs) {
      this.state = 'HALF_OPEN';
      this.probeInFlight = false;
    }
  }
}
