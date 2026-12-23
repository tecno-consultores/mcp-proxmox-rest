// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { describe, expect, it } from 'vitest';
import type { FleetTarget } from '../src/config/inventory.js';
import { TargetCircuitBreaker } from '../src/proxmox/circuitBreaker.js';
import {
  ProxmoxRestClient,
  buildAuthHeader,
  buildPinnedTlsConnectOptions,
  createPinnedTlsDispatcher,
  verifyPeerCertificateFingerprint,
  type RestFetchFn,
} from '../src/proxmox/restClient.js';
import { EXIT_TRANSPORT, ProxmoxSecurityError } from '../src/security/errors.js';

const PVE_TARGET: FleetTarget = {
  id: 'pve-lab-01',
  name: 'PVE Lab 01',
  kind: 'pve',
  host: 'https://10.10.0.10:8006',
  port: 8006,
  tokenId: 'auditor@pve!mcp',
  tokenSecretEnv: 'PVE_LAB_SECRET',
  tlsFingerprintSha256: 'cc'.repeat(32),
  allowWrites: false,
  tags: ['lab'],
};

describe('REQ-001, REQ-004, REQ-005 & REQ-010: zero-SSH HTTPS REST client', () => {
  it('REQ-001: constructs native PVE, PBS, and Semaphore HTTPS Authorization headers', () => {
    expect(buildAuthHeader('pve', 'auditor@pve!mcp', 'tok-1')).toBe(
      'PVEAPIToken=auditor@pve!mcp=tok-1'
    );
    expect(buildAuthHeader('pbs', 'auditor@pbs!mcp', 'tok-2')).toBe(
      'PBSAPIToken=auditor@pbs!mcp:tok-2'
    );
    expect(buildAuthHeader('semaphore', 'ignored', 'tok-3')).toBe('Bearer tok-3');
  });

  it('REQ-004: configures TLS >= 1.2 options and verifies pinned SHA-256 peer certificate fingerprints', () => {
    const pin = 'cc'.repeat(32);
    const matchingCert = { fingerprint256: Array.from({ length: 32 }, () => 'CC').join(':') };
    const mismatchCert = { fingerprint256: Array.from({ length: 32 }, () => 'DD').join(':') };

    const pinnedOpts = buildPinnedTlsConnectOptions(pin);
    expect(pinnedOpts.minVersion).toBe('TLSv1.2');
    expect(pinnedOpts.rejectUnauthorized).toBe(false);
    expect(pinnedOpts.checkServerIdentity('pve.local', matchingCert as never)).toBeUndefined();
    expect(pinnedOpts.checkServerIdentity('pve.local', mismatchCert as never)).toBeInstanceOf(
      ProxmoxSecurityError
    );

    const unpinnedOpts = buildPinnedTlsConnectOptions();
    expect(unpinnedOpts.minVersion).toBe('TLSv1.2');
    expect(unpinnedOpts.rejectUnauthorized).toBe(true);
    expect(unpinnedOpts.checkServerIdentity('pve.local', mismatchCert as never)).toBeUndefined();

    expect(
      verifyPeerCertificateFingerprint(pin, { fingerprint256: undefined as unknown as string })
    ).toBeInstanceOf(ProxmoxSecurityError);
    expect(createPinnedTlsDispatcher(pin)).toBeDefined();
    expect(createPinnedTlsDispatcher()).toBeDefined();
  });

  it('REQ-001 & REQ-005: performs authenticated GET JSON and handles leading slash & whitespace body', async () => {
    const seenUrls: string[] = [];
    let seenAuth = '';
    let seenAccept = '';
    const fetchMock: RestFetchFn = async (url, init) => {
      seenUrls.push(url);
      seenAuth = init.headers.Authorization ?? '';
      seenAccept = init.headers.Accept ?? '';
      if (url.endsWith('/empty')) {
        return { status: 200, ok: true, text: async () => '   \n  ' };
      }
      return {
        status: 200,
        ok: true,
        text: async () => JSON.stringify({ data: { version: '8.3.1' } }),
      };
    };

    const client = new ProxmoxRestClient(PVE_TARGET, 'my-secret-val', { fetchFn: fetchMock });
    const res = await client.getJson('api2/json/version');
    expect(seenUrls[0]).toBe('https://10.10.0.10:8006/api2/json/version');
    expect(seenAuth).toBe('PVEAPIToken=auditor@pve!mcp=my-secret-val');
    expect(seenAccept).toBe('application/json');
    expect(res).toEqual({ data: { version: '8.3.1' } });
    expect(client.getCircuitSnapshot().state).toBe('CLOSED');

    const emptyRes = await client.getJson('/empty');
    expect(seenUrls[1]).toBe('https://10.10.0.10:8006/empty');
    expect(emptyRes).toEqual({ status: 200, data: null });
  });

  it('REQ-005 & REQ-010: redacts/truncates errors and trips circuit breaker after 3 failures', async () => {
    let clock = 10_000;
    const breaker = new TargetCircuitBreaker('pve-lab-01', {
      failureThreshold: 3,
      cooldownMs: 30_000,
      now: () => clock,
    });

    let call = 0;
    const flakyFetch: RestFetchFn = async () => {
      call += 1;
      if (call === 1) {
        return {
          status: 401,
          ok: false,
          text: async () => `Denied PVEAPIToken=auditor@pve!mcp=leaked-123 ${'x'.repeat(300)}`,
        };
      }
      if (call === 2) {
        return {
          status: 503,
          ok: false,
          text: async () => `Upstream error Bearer secret-503 ${'z'.repeat(300)}`,
        };
      }
      if (call === 3) {
        return {
          status: 200,
          ok: true,
          text: async () => `<html>Bearer secret-html-token ${'y'.repeat(300)}</html>`,
        };
      }
      if (call === 4) {
        throw new Error('ECONNREFUSED Bearer raw-net-secret');
      }
      throw 'raw-string-error Bearer hidden-tok' as unknown as Error;
    };

    const client = new ProxmoxRestClient(PVE_TARGET, 'tok', {
      circuitBreaker: breaker,
      fetchFn: flakyFetch,
    });

    try {
      await client.getJson('/api2/json/cluster/status');
      expect.fail('Expected HTTP 401 error');
    } catch (error) {
      const secErr = error as ProxmoxSecurityError;
      expect(secErr.code).toBe('TRANSPORT_ERROR');
      expect(secErr.exitCode).toBe(EXIT_TRANSPORT);
      expect(secErr.message).toMatch(/HTTP 401 from target 'pve-lab-01': Denied \[REDACTED\]/);
      expect(secErr.message.length).toBeLessThan(260);
    }
    // 4xx does NOT trip circuit breaker (REQ-054)
    expect(client.getCircuitSnapshot().consecutiveFailures).toBe(0);

    await expect(client.getJson('/api2/json/cluster/status')).rejects.toThrowError(
      /HTTP 503 from target 'pve-lab-01': Upstream error \[REDACTED\]/
    );

    try {
      await client.getJson('/api2/json/cluster/status');
      expect.fail('Expected Non-JSON error');
    } catch (error) {
      const secErr = error as ProxmoxSecurityError;
      expect(secErr.code).toBe('TRANSPORT_ERROR');
      expect(secErr.message).toMatch(/Non-JSON response \(HTTP 200\): <html>\[REDACTED\]/);
      expect(secErr.message.length).toBeLessThan(260);
    }

    await expect(client.getJson('/api2/json/cluster/status')).rejects.toThrowError(
      /ECONNREFUSED \[REDACTED\]/
    );

    expect(client.getCircuitSnapshot().state).toBe('OPEN');
    try {
      await client.getJson('/api2/json/cluster/status');
      expect.fail('Expected CIRCUIT_OPEN');
    } catch (error) {
      const secErr = error as ProxmoxSecurityError;
      expect(secErr.code).toBe('CIRCUIT_OPEN');
      expect(secErr.exitCode).toBe(EXIT_TRANSPORT);
      expect(secErr.message).toContain("'pve-lab-01'");
    }

    clock += 35_000;
    expect(client.getCircuitSnapshot().state).toBe('HALF_OPEN');
    await expect(client.getJson('/api2/json/cluster/status')).rejects.toThrowError(
      /raw-string-error \[REDACTED\]/
    );
    expect(client.getCircuitSnapshot().state).toBe('OPEN');

    const defaultClient = new ProxmoxRestClient(PVE_TARGET, 'tok');
    expect(defaultClient.getCircuitSnapshot().state).toBe('CLOSED');
  });
});
