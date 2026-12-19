// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { describe, expect, it } from 'vitest';
import {
  REDACTED_MARKER,
  REDACTION_KEY_SUBSTRINGS,
  hasControlCharacters,
  isSensitiveKey,
  redactString,
  redactUnknown,
} from '../src/security/redactor.js';

describe('REQ-005: recursive secret redactor', () => {
  it('REQ-005: declares at least 28 distinct credential key redaction substrings', () => {
    expect(REDACTION_KEY_SUBSTRINGS.length).toBeGreaterThanOrEqual(28);
    expect(new Set(REDACTION_KEY_SUBSTRINGS).size).toBe(REDACTION_KEY_SUBSTRINGS.length);
  });

  it('REQ-005: detects sensitive keys case-insensitively and leaves safe keys untouched', () => {
    expect(isSensitiveKey('PVEAPIToken')).toBe(true);
    expect(isSensitiveKey('pbsApiToken')).toBe(true);
    expect(isSensitiveKey('csrfPreventionToken')).toBe(true);
    expect(isSensitiveKey('x-api-key')).toBe(true);
    expect(isSensitiveKey('clusterName')).toBe(false);
    expect(isSensitiveKey('nodeStatus')).toBe(false);
  });

  it('REQ-005: redacts PVEAPIToken, PBSAPIToken, cookies, Bearer, Basic, and PEM blocks in strings', () => {
    const pve = redactString('Header Authorization: PVEAPIToken=root@pam!audit=11111111-2222-3333');
    const pbs = redactString('Auth PBSAPIToken=auditor@pbs!ro:super-secret-value ok');
    const cookie = redactString(
      'PVEAuthCookie=PVE:root@pam:6754ABCD CSRFPreventionToken=ABCD:1234'
    );
    const bearer = redactString('Authorization: Bearer eyJhbGciOiJFUzI1NiJ9.payload.sig');
    const basic = redactString('Authorization: Basic dXNlcjpwYXNzd29yZA==');
    const pem = redactString(
      'key=-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----'
    );
    const kv = redactString('error password=mysecretvalue token_secret:abc123');

    expect(pve).toContain(REDACTED_MARKER);
    expect(pve).not.toContain('11111111-2222-3333');
    expect(pbs).not.toContain('super-secret-value');
    expect(cookie).not.toContain('6754ABCD');
    expect(cookie).not.toContain('ABCD:1234');
    expect(bearer).not.toContain('eyJhbGciOiJFUzI1NiJ9');
    expect(basic).not.toContain('dXNlcjpwYXNzd29yZA==');
    expect(pem).toContain(REDACTED_MARKER);
    expect(pem).not.toContain('MIIEvQIBADAN');
    expect(kv).not.toContain('mysecretvalue');
    expect(kv).not.toContain('abc123');
  });

  it('REQ-005: recursively redacts nested objects, arrays, Buffers, Errors, primitives, and circular refs', () => {
    const circularObj: Record<string, unknown> = {
      node: 'pve-01',
      apiKey: 'secret-value',
      nested: {
        token_secret: 'hidden-secret',
        uptime: 12345,
        healthy: true,
        empty: null,
        buf: Buffer.from('Bearer tok_1234567890abcdef', 'utf8'),
        err: new Error('Failed PVEAPIToken=mcp@pve!ro=leaked-token'),
      },
    };
    circularObj.self = circularObj;

    const circularArr: unknown[] = ['ok', 'PBSAPIToken=u@pbs!t:xyz'];
    circularArr.push(circularArr);
    circularObj.list = circularArr;

    const redacted = redactUnknown(circularObj) as Record<string, unknown>;
    expect(redacted.node).toBe('pve-01');
    expect(redacted.apiKey).toBe(REDACTED_MARKER);
    expect(redacted.self).toBe('[CIRCULAR]');

    const nested = redacted.nested as Record<string, unknown>;
    expect(nested.token_secret).toBe(REDACTED_MARKER);
    expect(nested.uptime).toBe(12345);
    expect(nested.healthy).toBe(true);
    expect(nested.empty).toBeNull();
    expect(nested.buf).toBe(REDACTED_MARKER);
    expect(nested.err).toEqual({
      name: 'Error',
      message: `Failed ${REDACTED_MARKER}`,
    });

    const list = redacted.list as unknown[];
    expect(list[0]).toBe('ok');
    expect(list[1]).toBe(REDACTED_MARKER);
    expect(list[2]).toBe('[CIRCULAR]');
  });

  it('REQ-005: detects ASCII control characters', () => {
    expect(hasControlCharacters('https://pve.local:8006')).toBe(false);
    expect(hasControlCharacters('https://pve.local\r\nX-Injected: 1')).toBe(true);
    expect(hasControlCharacters('abc\x7fdef')).toBe(true);
  });
});
