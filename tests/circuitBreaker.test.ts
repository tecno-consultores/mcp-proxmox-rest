// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { describe, expect, it } from 'vitest';
import { TargetCircuitBreaker } from '../src/proxmox/circuitBreaker.js';
import { EXIT_TRANSPORT, ProxmoxSecurityError } from '../src/security/errors.js';

describe('REQ-010: per-target circuit breaker 3-phase lifecycle', () => {
  it('REQ-010: transitions CLOSED -> OPEN after 3 failures, HALF_OPEN after cooldown, then CLOSED on success', () => {
    let clock = 1_000;
    const breaker = new TargetCircuitBreaker('pve-01', {
      failureThreshold: 3,
      cooldownMs: 30_000,
      now: () => clock,
    });

    expect(breaker.getSnapshot().state).toBe('CLOSED');
    breaker.assertCanExecute();

    breaker.recordFailure();
    breaker.recordFailure();
    expect(breaker.getSnapshot().state).toBe('CLOSED');

    breaker.recordFailure();
    const opened = breaker.getSnapshot();
    expect(opened.state).toBe('OPEN');
    expect(opened.consecutiveFailures).toBe(3);
    expect(opened.openedAtMs).toBe(1_000);

    try {
      breaker.assertCanExecute();
      expect.fail('Expected CIRCUIT_OPEN');
    } catch (error) {
      const secErr = error as ProxmoxSecurityError;
      expect(secErr.code).toBe('CIRCUIT_OPEN');
      expect(secErr.exitCode).toBe(EXIT_TRANSPORT);
    }

    clock = 31_000;
    expect(breaker.getSnapshot().state).toBe('HALF_OPEN');
    breaker.assertCanExecute();

    breaker.recordSuccess();
    expect(breaker.getSnapshot()).toEqual({
      targetId: 'pve-01',
      state: 'CLOSED',
      consecutiveFailures: 0,
      openedAtMs: null,
    });
  });

  it('REQ-010: immediately reopens on failure during HALF_OPEN probe and supports default clock', () => {
    let clock = 5_000;
    const breaker = new TargetCircuitBreaker('pbs-01', {
      failureThreshold: 1,
      cooldownMs: 1_000,
      now: () => clock,
    });
    breaker.recordFailure();
    expect(breaker.getSnapshot().state).toBe('OPEN');

    clock = 6_500;
    expect(breaker.getSnapshot().state).toBe('HALF_OPEN');
    breaker.recordFailure();
    expect(breaker.getSnapshot().state).toBe('OPEN');
    expect(breaker.getSnapshot().openedAtMs).toBe(6_500);

    const defaultClockBreaker = new TargetCircuitBreaker('pve-default');
    defaultClockBreaker.recordFailure();
    defaultClockBreaker.recordFailure();
    defaultClockBreaker.recordFailure();
    const defaultSnap = defaultClockBreaker.getSnapshot();
    expect(defaultSnap.state).toBe('OPEN');
    expect(typeof defaultSnap.openedAtMs).toBe('number');
    expect(defaultSnap.openedAtMs).toBeGreaterThan(0);
  });
});
