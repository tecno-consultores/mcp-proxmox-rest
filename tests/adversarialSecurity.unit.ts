// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { describe, expect, it } from 'vitest';
import {
  assertAllowedProxmoxDocUrl,
  isBlockedNonPublicIp,
  safeExternalFetch,
} from '../src/security/externalFetch.js';

describe('REQ-034 & REQ-040: Adversarial SSRF, DNS rebinding, traversal & stream exhaustion suite', () => {
  it('REQ-034: blocks every private, loopback, link-local, CGNAT, multicast, ULA, mapped-IPv6 & malformed IP', () => {
    const blocked = [
      '0.0.0.1',
      '10.0.0.1',
      '100.64.0.1',
      '127.0.0.1',
      '169.254.169.254',
      '172.16.0.1',
      '192.0.0.1',
      '192.0.2.10',
      '192.168.1.1',
      '198.18.0.1',
      '224.0.0.1',
      '240.0.0.1',
      '::',
      '::1',
      'fc00::1',
      'fd12:3456::1',
      'fe80::1%eth0',
      'ff02::1',
      '64:ff9b::1',
      '2001:db8::1',
      '::ffff:127.0.0.1',
      '::ffff:7f00:1',
      '::ffff:10.0.0.5',
      'not-an-ip',
    ];
    for (const ip of blocked) {
      expect(isBlockedNonPublicIp(ip), `Expected ${ip} to be blocked`).toBe(true);
    }

    const allowed = [
      '212.224.123.70',
      '1.1.1.1',
      '8.8.8.8',
      '2606:4700:4700::1111',
      '::ffff:1.1.1.1',
    ];
    for (const ip of allowed) {
      expect(isBlockedNonPublicIp(ip), `Expected ${ip} to be public`).toBe(false);
    }
    // Malformed hex mapped tails stay safe
    expect(isBlockedNonPublicIp('::ffff:gggg:1')).toBe(true);
    expect(isBlockedNonPublicIp('::ffff:1:zzzz')).toBe(true);
    expect(isBlockedNonPublicIp('::ffff:1:2:3')).toBe(true);
  });

  it('REQ-034: rejects SSRF host spoofing, non-HTTPS, non-443 ports, userinfo, control chars, backslashes & traversal', () => {
    const attacks = [
      '',
      'https://pve.proxmox.com',
      'http://pve.proxmox.com/pve-docs/chapter-pvecm.html',
      'https://evil.example.com/pve-docs/chapter-pvecm.html',
      'https://127.0.0.1/pve-docs/chapter-pvecm.html',
      'https://user:pass@pve.proxmox.com/pve-docs/chapter-pvecm.html',
      'https://pve.proxmox.com:8443/pve-docs/chapter-pvecm.html',
      'https://pve.proxmox.com/admin/secret',
      'https://pbs.proxmox.com/pve-docs/chapter-pvecm.html',
      'https://pve.proxmox.com/pve-docs/../etc/passwd',
      'https://pve.proxmox.com/pve-docs/%2e%2e/secret',
      'https://pve.proxmox.com/pve-docs/%252e%252e/secret',
      'https://pve.proxmox.com/pve-docs/%25252e%25252e/secret',
      'https://pve.proxmox.com/pve-docs/\uff0e\uff0e/secret',
      'https://pve.proxmox.com/pve-docs/..\\secret',
      'https://pve.proxmox.com/pve-docs/%5csecret',
      'https://pve.proxmox.com/pve-docs/bad\r\nheader',
      'https://pve.proxmox.com/pve-docs/%ZZinvalid',
      'https://[invalid-url',
    ];
    for (const attack of attacks) {
      expect(
        () => assertAllowedProxmoxDocUrl(attack),
        `Expected attack blocked: ${attack}`
      ).toThrow();
    }
  });

  it('REQ-034: blocks DNS rebinding, DNS failures, unauthorized redirects, redirect loops & oversized bodies', async () => {
    const validUrl = assertAllowedProxmoxDocUrl('https://pve.proxmox.com/pve-docs/chapter-qm.html');
    const pubDns = async () => [{ address: '212.224.123.70', family: 4 }];

    // DNS rebinding to loopback / IMDS
    await expect(
      safeExternalFetch(validUrl, {
        fetchFn: async () => new Response('ok'),
        dnsLookupFn: async () => [{ address: '169.254.169.254' }],
      })
    ).rejects.toThrow(/non-public IP/i);

    // DNS lookup failure
    await expect(
      safeExternalFetch(validUrl, {
        fetchFn: async () => new Response('ok'),
        dnsLookupFn: async () => {
          throw new Error('ENOTFOUND');
        },
      })
    ).rejects.toThrow(/DNS resolution failed/i);

    // Offline mode fail-closed
    await expect(
      safeExternalFetch(validUrl, {
        offlineMode: true,
        dnsLookupFn: pubDns,
        fetchFn: async () => new Response('ok'),
      })
    ).rejects.toThrow(/PROXMOX_OFFLINE=true/i);

    // Redirect smuggling to disallowed host
    await expect(
      safeExternalFetch(validUrl, {
        dnsLookupFn: pubDns,
        fetchFn: async () =>
          new Response(null, {
            status: 302,
            headers: { location: 'https://169.254.169.254/latest' },
          }),
        allowedRedirectValidator: (next) => assertAllowedProxmoxDocUrl(next, 'pve'),
      })
    ).rejects.toThrow(/allowlist/i);

    // Redirect depth exceeded
    await expect(
      safeExternalFetch(validUrl, {
        maxRedirects: 0,
        dnsLookupFn: pubDns,
        fetchFn: async () =>
          new Response(null, {
            status: 301,
            headers: { location: 'https://pve.proxmox.com/pve-docs/chapter-pvecm.html' },
          }),
        allowedRedirectValidator: (next) => assertAllowedProxmoxDocUrl(next, 'pve'),
      })
    ).rejects.toThrow(/Maximum redirect depth/i);

    // Redirect with no headers option and redirect without Location header
    let hop = 0;
    const redirNoHeaders = await safeExternalFetch(validUrl, {
      dnsLookupFn: pubDns,
      fetchFn: async () => {
        hop += 1;
        return hop === 1
          ? new Response(null, {
              status: 302,
              headers: { location: '/pve-docs/chapter-pvecm.html' },
            })
          : new Response('ok-after-redir', { status: 200 });
      },
      allowedRedirectValidator: (next) => assertAllowedProxmoxDocUrl(next, 'pve'),
    });
    expect(redirNoHeaders).toEqual({ status: 200, body: 'ok-after-redir' });

    const redirMissingLocation = await safeExternalFetch(validUrl, {
      dnsLookupFn: pubDns,
      fetchFn: async () => new Response('no-loc', { status: 302 }),
      allowedRedirectValidator: (next) => assertAllowedProxmoxDocUrl(next, 'pve'),
    });
    expect(redirMissingLocation).toEqual({ status: 302, body: 'no-loc' });

    // Invalid redirect Location header throws SSRF_BLOCKED
    await expect(
      safeExternalFetch(validUrl, {
        dnsLookupFn: pubDns,
        fetchFn: async () =>
          new Response(null, { status: 302, headers: { location: 'http://[::1' } }),
        allowedRedirectValidator: (next) => assertAllowedProxmoxDocUrl(next, 'pve'),
      })
    ).rejects.toThrow(/Invalid redirect Location/i);

    // Oversized streaming body aborts cleanly
    const bigStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(Buffer.alloc(60, 65));
        controller.enqueue(Buffer.alloc(60, 66));
        controller.close();
      },
    });
    await expect(
      safeExternalFetch(validUrl, {
        maxBytes: 100,
        dnsLookupFn: pubDns,
        fetchFn: async () => new Response(bigStream, { status: 200 }),
      })
    ).rejects.toThrow(/exceeded 100 bytes/i);

    // Oversized non-stream body fallback
    const fakeNoBodyResponse = {
      status: 200,
      body: null,
      headers: new Headers(),
      text: async () => 'a'.repeat(120),
    } as unknown as Response;
    await expect(
      safeExternalFetch(validUrl, {
        maxBytes: 100,
        dnsLookupFn: pubDns,
        fetchFn: async () => fakeNoBodyResponse,
      })
    ).rejects.toThrow(/exceeded 100 bytes/i);

    // Non-stream small body succeeds
    const smallNoBodyResponse = {
      status: 200,
      body: null,
      headers: new Headers(),
      text: async () => 'small-ok',
    } as unknown as Response;
    const ok = await safeExternalFetch(validUrl, {
      maxBytes: 100,
      dnsLookupFn: pubDns,
      fetchFn: async () => smallNoBodyResponse,
    });
    expect(ok).toEqual({ status: 200, body: 'small-ok' });

    // Exact byte boundary succeeds for both stream and non-stream (kills >= mutants)
    const exact100Stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(Buffer.alloc(100, 65));
        controller.close();
      },
    });
    const exactStreamRes = await safeExternalFetch(validUrl, {
      maxBytes: 100,
      dnsLookupFn: pubDns,
      fetchFn: async () => new Response(exact100Stream, { status: 200 }),
    });
    expect(exactStreamRes.body).toHaveLength(100);

    const exactNoBody = {
      status: 200,
      body: null,
      headers: new Headers(),
      text: async () => 'b'.repeat(100),
    } as unknown as Response;
    const exactNoBodyRes = await safeExternalFetch(validUrl, {
      maxBytes: 100,
      dnsLookupFn: pubDns,
      fetchFn: async () => exactNoBody,
    });
    expect(exactNoBodyRes.body).toHaveLength(100);

    // Mixed DNS response (1 public + 1 private) and empty DNS response MUST block
    await expect(
      safeExternalFetch(validUrl, {
        fetchFn: async () => new Response('ok'),
        dnsLookupFn: async () => [{ address: '212.224.123.70' }, { address: '127.0.0.1' }],
      })
    ).rejects.toMatchObject({ code: 'SSRF_BLOCKED' });

    await expect(
      safeExternalFetch(validUrl, {
        fetchFn: async () => new Response('ok'),
        dnsLookupFn: async () => [],
      })
    ).rejects.toMatchObject({ code: 'SSRF_BLOCKED' });

    // 2-hop redirect exceeds default maxRedirects=1 (kills redirectsLeft + 1)
    let hops = 0;
    await expect(
      safeExternalFetch(validUrl, {
        dnsLookupFn: pubDns,
        fetchFn: async () => {
          hops += 1;
          return new Response(null, {
            status: 302,
            headers: { location: `/pve-docs/hop-${hops}.html` },
          });
        },
        allowedRedirectValidator: (next) => assertAllowedProxmoxDocUrl(next, 'pve'),
      })
    ).rejects.toMatchObject({ code: 'SSRF_BLOCKED' });

    // Assert fetch init redirect mode ('error' without validator, 'manual' with validator) & User-Agent
    let seenInit: RequestInit | undefined;
    await safeExternalFetch(validUrl, {
      dnsLookupFn: pubDns,
      fetchFn: async (_u, init) => {
        seenInit = init;
        return new Response('ok', { status: 200 });
      },
    });
    expect(seenInit?.redirect).toBe('error');
    expect((seenInit?.headers as Record<string, string>)['user-agent']).toContain(
      'mcp-proxmox-rest/'
    );

    // Timeout aborts hanging request cleanly
    await expect(
      safeExternalFetch(validUrl, {
        timeoutMs: 15,
        dnsLookupFn: pubDns,
        fetchFn: async (_u, init) =>
          new Promise((_resolve, reject) => {
            init?.signal?.addEventListener('abort', () => reject(new Error('ABORTED_BY_TIMEOUT')));
          }),
      })
    ).rejects.toThrow(/ABORTED_BY_TIMEOUT/);

    // Whitespace-trimmed relative URL & query string with dots stays allowed
    expect(assertAllowedProxmoxDocUrl('  chapter-qm.html?ref=..  ', 'pve').pathname).toBe(
      '/pve-docs/chapter-qm.html'
    );
  });
});
