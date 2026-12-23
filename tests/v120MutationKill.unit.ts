// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { describe, expect, it, vi } from 'vitest';
import {
  PBS_APIDOC_URL,
  PVE_APIDOC_URL,
  assertAllowedProxmoxDocUrl,
  isBlockedNonPublicIp,
  safeExternalFetch,
} from '../src/security/externalFetch.js';
import {
  ProxmoxDocsCache,
  extractApiSchemaJson,
  extractReadableDocText,
  getProxmoxDocTopic,
  parseProxmoxApiDocJs,
  searchProxmoxDocs,
} from '../src/services/docsGrounding.js';
import { SAMPLE_PBS_APIDOC_JS, SAMPLE_PVE_APIDOC_JS } from './fixtures/trimodalFixtures.js';

function toUrlString(input: string | URL | Request): string {
  if (typeof input === 'string') {
    return input;
  }
  return input instanceof URL ? input.toString() : input.url;
}

describe('REQ-033..REQ-036: Targeted v1.2.0 Stryker mutation-kill suite', () => {
  it('REQ-033 & REQ-035: kills parser, optional metadata, cache key, ranking, HTML & guide boundary mutants in docsGrounding', async () => {
    // 1. Prefix before apiSchema with earlier '=' and '[' plus index-0 apiSchema=[]
    expect(extractApiSchemaJson('apiSchema=[]')).toEqual([]);
    const prefixed =
      'const ignored = [1, 2]; const apiSchema = [{"path":"/ok","info":{"GET":{"name":"ok_fn","description":"desc"}}}];';
    const parsedPrefixed = parseProxmoxApiDocJs(prefixed, 'pve');
    expect(parsedPrefixed).toHaveLength(1);
    const det = parsedPrefixed[0]!.methodDetails!.GET!;
    expect('allowtoken' in det).toBe(false);
    expect('permissions' in det).toBe(false);
    expect('parameters' in det).toBe(false);
    expect('returns' in det).toBe(false);
    expect(() => extractApiSchemaJson('no marker')).toThrow(
      expect.objectContaining({ code: 'INVALID_CONFIG' })
    );
    expect(() => extractApiSchemaJson('const apiSchema = [bad];')).toThrow(
      expect.objectContaining({ code: 'INVALID_CONFIG' })
    );

    // 2. Cache key separation (pve vs local:t1) & shouldPreferLocalPve with empty targetId
    const cache = new ProxmoxDocsCache();
    const localFetcher = vi.fn(async () => SAMPLE_PVE_APIDOC_JS);
    const pubFetch = vi.fn<typeof fetch>(async (u) => {
      const s = toUrlString(u);
      if (s === PVE_APIDOC_URL) {
        return new Response(SAMPLE_PVE_APIDOC_JS, { status: 200 });
      }
      if (s === PBS_APIDOC_URL) {
        return new Response(SAMPLE_PBS_APIDOC_JS, { status: 200 });
      }
      if (s === 'https://pbs.proxmox.com/docs/maintenance.html') {
        return new Response('M'.repeat(256), { status: 200 });
      }
      if (s === 'https://pve.proxmox.com/pve-docs/subdir') {
        return new Response('Subdir content', { status: 200 });
      }
      return new Response('Guide body', { status: 200 });
    });

    const pubDns = async () => [{ address: '212.224.123.70', family: 4 }];
    // Empty targetId with offline=false MUST use public fetch, not localFetcher
    const rPublic = await searchProxmoxDocs(
      cache,
      { query: 'nodes', product: 'pve', targetId: '', offline: false },
      { localSchemaFetcher: localFetcher, fetchFn: pubFetch, dnsLookupFn: pubDns }
    );
    expect(rPublic.source).toBe('live');
    expect(localFetcher).not.toHaveBeenCalled();

    // Non-empty targetId MUST use separate local:t1 cache key, not public 'pve' cache
    const rLocal = await searchProxmoxDocs(
      cache,
      { query: 'nodes', product: 'pve', targetId: 't1', offline: false },
      { localSchemaFetcher: localFetcher, fetchFn: pubFetch, dnsLookupFn: pubDns }
    );
    expect(rLocal.source).toBe('local_node');
    expect(localFetcher).toHaveBeenCalledTimes(1);

    // 3. Ranking exact title vs prefix vs multi-space tokens, kind/method filters, no-match
    const exactGuide = await searchProxmoxDocs(cache, {
      query: 'Proxmox VE Firewall',
      product: 'pve',
      kind: 'guide',
      offline: true,
    });
    expect((exactGuide.results as Array<{ title: string }>)[0]?.title).toBe('Proxmox VE Firewall');

    const prefixGuide = await searchProxmoxDocs(cache, {
      query: 'Proxmox VE',
      product: 'pve',
      kind: 'guide',
      offline: true,
    });
    expect(
      (prefixGuide.results as Array<{ title: string }>)[0]?.title.startsWith('Proxmox VE')
    ).toBe(true);

    const suffixOnly = await searchProxmoxDocs(cache, {
      query: 'Firewall',
      product: 'pve',
      kind: 'guide',
      offline: true,
    });
    expect(suffixOnly.total_returned).toBeGreaterThanOrEqual(1);

    const multiSpace = await searchProxmoxDocs(cache, {
      query: 'cluster   quorum',
      product: 'pve',
      method: '   ',
      offline: true,
    });
    expect(multiSpace.total_returned).toBeGreaterThanOrEqual(1);

    const postOnly = await searchProxmoxDocs(cache, {
      query: 'nodes',
      product: 'pve',
      kind: 'api',
      method: 'POST',
      offline: true,
    });
    expect(
      (postOnly.results as Array<{ methods: string[] }>).every((r) => r.methods.includes('POST'))
    ).toBe(true);

    const noMatch = await searchProxmoxDocs(cache, {
      query: 'xyznonexistent999',
      product: 'pve',
      offline: true,
    });
    expect(noMatch.total_returned).toBe(0);

    // 4. HTML readability edge cases (<head> without <html>, multi-space collapse, empty lines)
    expect(
      extractReadableDocText('<head><title>Skip</title></head><body>A   \t  B\n\n\nC</body>')
    ).toBe('A B\nC');
    expect(extractReadableDocText('text before <html> tag')).toBe('text before <html> tag');

    // 5. Topic path parsing: whitespace trim, PBS uppercase error, exact 256-char non-truncated, /pve-docs/ non-.html, non-deeplink URLs
    const trimmedApi = await getProxmoxDocTopic(
      cache,
      { docPathOrUrl: '  pve:/nodes  ', offline: false },
      { fetchFn: pubFetch, dnsLookupFn: pubDns }
    );
    expect(trimmedApi.path).toBe('/nodes');

    await expect(
      getProxmoxDocTopic(cache, { docPathOrUrl: 'pbs:/missing', offline: true })
    ).rejects.toThrow(/Proxmox PBS API endpoint/);

    const exact256 = await getProxmoxDocTopic(
      cache,
      { docPathOrUrl: 'maintenance.html', product: 'pbs', maxCharacters: 256 },
      { fetchFn: pubFetch, dnsLookupFn: pubDns }
    );
    expect(exact256.url).toBe('https://pbs.proxmox.com/docs/maintenance.html');
    expect(exact256.truncated).toBe(false);
    expect(exact256.character_count).toBe(256);

    const pveSubdir = await getProxmoxDocTopic(
      cache,
      { docPathOrUrl: '/pve-docs/subdir' },
      { fetchFn: pubFetch, dnsLookupFn: pubDns }
    );
    expect(pveSubdir.kind).toBe('guide');
    expect(pveSubdir.content).toBe('Subdir content');

    const viewerNoHash = await getProxmoxDocTopic(
      cache,
      { docPathOrUrl: 'https://pve.proxmox.com/pve-docs/api-viewer/index.html' },
      { fetchFn: pubFetch, dnsLookupFn: pubDns }
    );
    expect(viewerNoHash.kind).toBe('guide');

    const guideWithHash = await getProxmoxDocTopic(
      cache,
      { docPathOrUrl: 'https://pve.proxmox.com/pve-docs/chapter-qm.html#/anchor' },
      { fetchFn: pubFetch, dnsLookupFn: pubDns }
    );
    expect(guideWithHash.kind).toBe('guide');
  });

  it('REQ-034: kills IPv6 hex-mapped public IP, userinfo, port 443, traversal & redirect depth mutants in externalFetch', async () => {
    // Public hex-mapped IPv6 (1.1.1.1 = 0101:0101), trimmed public IP, public IPv6 with zone
    expect(isBlockedNonPublicIp('::ffff:0101:0101')).toBe(false);
    expect(isBlockedNonPublicIp('  212.224.123.70  ')).toBe(false);
    expect(isBlockedNonPublicIp('2606:4700:4700::1111%eth0')).toBe(false);
    expect(isBlockedNonPublicIp('::ffff:7f00:0001')).toBe(true);

    // Explicit port 443 allowed; user-only & pass-only rejected with CLEARTEXT_SECRET_FORBIDDEN
    expect(
      assertAllowedProxmoxDocUrl('https://pve.proxmox.com:443/pve-docs/chapter-qm.html#top')
        .pathname
    ).toBe('/pve-docs/chapter-qm.html');
    expect(() =>
      assertAllowedProxmoxDocUrl('https://user@pve.proxmox.com/pve-docs/chapter-qm.html')
    ).toThrow(expect.objectContaining({ code: 'CLEARTEXT_SECRET_FORBIDDEN' }));
    expect(() =>
      assertAllowedProxmoxDocUrl('https://:pass@pve.proxmox.com/pve-docs/chapter-qm.html')
    ).toThrow(expect.objectContaining({ code: 'CLEARTEXT_SECRET_FORBIDDEN' }));
    expect(() =>
      assertAllowedProxmoxDocUrl('http://pve.proxmox.com/pve-docs/chapter-qm.html')
    ).toThrow(expect.objectContaining({ code: 'HTTPS_REQUIRED' }));
    expect(() => assertAllowedProxmoxDocUrl('../etc/passwd')).toThrow(
      expect.objectContaining({ code: 'SSRF_BLOCKED' })
    );

    // Redirect mode 'manual' with validator & explicit maxRedirects: 2 succeeds on 2 hops, fails on 3rd
    const url = assertAllowedProxmoxDocUrl('https://pve.proxmox.com/pve-docs/start.html');
    const pubDns = async () => [{ address: '212.224.123.70', family: 4 }];
    let count = 0;
    const seenRedirectModes: Array<string | undefined> = [];
    const twoHops = await safeExternalFetch(url, {
      maxRedirects: 2,
      dnsLookupFn: pubDns,
      allowedRedirectValidator: (next) => assertAllowedProxmoxDocUrl(next, 'pve'),
      fetchFn: async (_u, init) => {
        seenRedirectModes.push(init?.redirect);
        count += 1;
        if (count <= 2) {
          return new Response(null, {
            status: 302,
            headers: { location: `/pve-docs/hop-${count}.html` },
          });
        }
        return new Response('done-2-hops', { status: 200 });
      },
    });
    expect(twoHops).toEqual({ status: 200, body: 'done-2-hops' });
    expect(seenRedirectModes).toEqual(['manual', 'manual', 'manual']);

    let loopCount = 0;
    await expect(
      safeExternalFetch(url, {
        maxRedirects: 2,
        dnsLookupFn: pubDns,
        allowedRedirectValidator: (next) => assertAllowedProxmoxDocUrl(next, 'pve'),
        fetchFn: async () => {
          loopCount += 1;
          return new Response(null, {
            status: 302,
            headers: { location: `/pve-docs/loop-${loopCount}.html` },
          });
        },
      })
    ).rejects.toMatchObject({ code: 'SSRF_BLOCKED' });
  });
});
