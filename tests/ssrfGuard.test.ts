// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { describe, expect, it } from 'vitest';
import { EXIT_GUARDRAIL, ProxmoxSecurityError } from '../src/security/errors.js';
import {
  isIpv4InCidr,
  normalizeTlsFingerprint,
  validateTargetUrl,
  verifyTlsFingerprint,
} from '../src/security/ssrfGuard.js';

const VALID_HEX = 'aa'.repeat(32);
const VALID_COLON_HEX = Array.from({ length: 32 }, () => 'AA').join(':');

function expectSecErr(fn: () => unknown, code: string, msgPattern: RegExp): void {
  try {
    fn();
    expect.fail(`Expected ${code}`);
  } catch (error) {
    expect(error).toBeInstanceOf(ProxmoxSecurityError);
    const secErr = error as ProxmoxSecurityError;
    expect(secErr.code).toBe(code);
    expect(secErr.exitCode).toBe(EXIT_GUARDRAIL);
    expect(secErr.message).toMatch(msgPattern);
  }
}

describe('REQ-004: HTTPS-only, SSRF/CIDR allowlist, TLS TOFU pinning & offline guard', () => {
  it('REQ-004: rejects http://, malformed URLs, control characters, and embedded userinfo', () => {
    expectSecErr(
      () => validateTargetUrl('http://10.0.0.10:8006'),
      'HTTPS_REQUIRED',
      /Only https:\/\/ targets are permitted; received http:/
    );
    expectSecErr(() => validateTargetUrl('not a url'), 'SSRF_BLOCKED', /Invalid target URL/);
    expectSecErr(
      () => validateTargetUrl('https://10.0.0.10:8006\r\n'),
      'SSRF_BLOCKED',
      /forbidden control characters/
    );
    expectSecErr(
      () => validateTargetUrl('https://root:secret@10.0.0.10:8006'),
      'CLEARTEXT_SECRET_FORBIDDEN',
      /Embedded URL credentials/
    );
    expectSecErr(
      () => validateTargetUrl('https://:onlypass@10.0.0.10:8006'),
      'CLEARTEXT_SECRET_FORBIDDEN',
      /Embedded URL credentials/
    );
  });

  it('REQ-004: enforces IPv4 CIDR edge boundaries, host allowlists, and offline mode', () => {
    expect(isIpv4InCidr('10.20.30.40', '10.20.0.0/16')).toBe(true);
    expect(isIpv4InCidr('10.21.30.40', '10.20.0.0/16')).toBe(false);
    expect(isIpv4InCidr('10.0.0.1', '10.0.0.1/32')).toBe(true);
    expect(isIpv4InCidr('10.0.0.2', '10.0.0.1/32')).toBe(false);
    expect(isIpv4InCidr('192.0.2.1', '0.0.0.0/0')).toBe(true);
    expect(isIpv4InCidr('pve.internal', '10.0.0.0/8')).toBe(false);

    expectSecErr(
      () => isIpv4InCidr('10.0.0.1', '10.0.0.0/33'),
      'SSRF_BLOCKED',
      /invalid IPv4 CIDR/
    );
    expectSecErr(
      () => isIpv4InCidr('10.0.0.1', '10.0.0.0/-1'),
      'SSRF_BLOCKED',
      /invalid IPv4 CIDR/
    );
    expectSecErr(
      () => isIpv4InCidr('10.0.0.1', '10.0.0.0/16.5'),
      'SSRF_BLOCKED',
      /invalid IPv4 CIDR/
    );
    expectSecErr(() => isIpv4InCidr('10.0.0.1', '10.0.0.0'), 'SSRF_BLOCKED', /invalid IPv4 CIDR/);
    expectSecErr(
      () => isIpv4InCidr('10.0.0.1', '999.0.0.0/24'),
      'SSRF_BLOCKED',
      /invalid IPv4 CIDR/
    );

    const allowedByCidr = validateTargetUrl('https://10.20.1.5:8006/api2/json/version', {
      allowedCidrs: ['10.20.0.0/16'],
    });
    expect(allowedByCidr.hostname).toBe('10.20.1.5');

    const allowedByHost = validateTargetUrl('https://pve-01.corp.local:8006', {
      allowedHosts: ['PVE-01.CORP.LOCAL'],
    });
    expect(allowedByHost.hostname).toBe('pve-01.corp.local');

    expectSecErr(
      () =>
        validateTargetUrl('https://192.168.99.9:8006', {
          allowedCidrs: ['10.20.0.0/16'],
        }),
      'SSRF_BLOCKED',
      /outside configured SSRF allowlist/
    );
    expectSecErr(
      () =>
        validateTargetUrl('https://evil.example:8006', {
          allowedHosts: ['pve-01.corp.local'],
        }),
      'SSRF_BLOCKED',
      /outside configured SSRF allowlist/
    );

    expectSecErr(
      () =>
        validateTargetUrl('https://services.nvd.nist.gov/rest/json/cves/2.0', {
          offlineMode: true,
          isExternalFeed: true,
        }),
      'OFFLINE_BLOCKED',
      /PROXMOX_OFFLINE=true/
    );
    expect(
      validateTargetUrl('https://10.0.0.5:8006', { offlineMode: true, isExternalFeed: false })
        .hostname
    ).toBe('10.0.0.5');
  });

  it('REQ-004: normalizes trimmed 64-hex SHA-256 TLS TOFU fingerprints and verifies mismatches', () => {
    expect(normalizeTlsFingerprint(`  ${VALID_COLON_HEX}  `)).toBe(VALID_HEX);
    expect(() => verifyTlsFingerprint(VALID_COLON_HEX, VALID_HEX)).not.toThrow();
    expectSecErr(
      () => normalizeTlsFingerprint('deadbeef'),
      'TLS_PIN_MISMATCH',
      /64 hexadecimal characters/
    );
    expectSecErr(
      () => verifyTlsFingerprint(VALID_HEX, 'bb'.repeat(32)),
      'TLS_PIN_MISMATCH',
      /does not match pinned value/
    );
  });
});
