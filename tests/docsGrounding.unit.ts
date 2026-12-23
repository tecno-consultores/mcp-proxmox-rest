// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { describe, expect, it, vi } from 'vitest';
import { runDoctorAsync } from '../src/cli/commands.js';
import type { FleetInventory, FleetTarget } from '../src/config/inventory.js';
import { ProxmoxRestClient } from '../src/proxmox/restClient.js';
import { createFullRuntimeHandlers, type RuntimeConfig } from '../src/runtime/bootstrap.js';
import {
  MAX_APIDOC_BYTES,
  PBS_APIDOC_URL,
  PVE_APIDOC_URL,
  assertAllowedApiDocUrl,
  assertAllowedProxmoxDocUrl,
  safeExternalFetch,
} from '../src/security/externalFetch.js';
import { createProxmoxMcpServer } from '../src/server.js';
import {
  DOCS_INDEX_TTL_MS,
  DOCS_NEGATIVE_TTL_MS,
  OFFICIAL_GUIDE_CATALOG,
  OFFLINE_PROXMOX_API_INDEX,
  ProxmoxDocsCache,
  extractApiSchemaJson,
  extractReadableDocText,
  getProxmoxDocTopic,
  parseProxmoxApiDocJs,
  searchProxmoxDocs,
} from '../src/services/docsGrounding.js';
import { PACKAGE_VERSION } from '../src/version.js';
import { SAMPLE_PBS_APIDOC_JS, SAMPLE_PVE_APIDOC_JS } from './fixtures/trimodalFixtures.js';

function toUrlString(input: string | URL | Request): string {
  if (typeof input === 'string') {
    return input;
  }
  return input instanceof URL ? input.toString() : input.url;
}

function makeStreamResponse(
  body: string,
  status = 200,
  headers: Record<string, string> = {}
): Response {
  const bytes = Buffer.from(body, 'utf8');
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(bytes);
      controller.close();
    },
  });
  return new Response(stream, { status, headers });
}

function makeInventoryTarget(id = 'pve-01', kind: 'pve' | 'pbs' = 'pve'): FleetTarget {
  return {
    id,
    name: `Target ${id}`,
    kind,
    host: kind === 'pve' ? 'https://10.10.0.10:8006' : 'https://10.10.0.20:8007',
    port: kind === 'pve' ? 8006 : 8007,
    tokenId: kind === 'pve' ? 'auditor@pve!ro' : 'auditor@pbs!ro',
    tokenSecretEnv: 'TEST_TOKEN_SECRET',
    allowWrites: false,
    tags: ['lab'],
  };
}

describe('REQ-033: Zero-eval apidoc.js parser & multi-source ProxmoxDocsCache', () => {
  it('REQ-033: parses const/var apiSchema JSON arrays with escaped quotes and ]; inside strings', () => {
    const pveEntries = parseProxmoxApiDocJs(SAMPLE_PVE_APIDOC_JS, 'pve');
    expect(pveEntries).toHaveLength(2);
    expect(pveEntries[0]?.path).toBe('/nodes');
    expect(pveEntries[0]?.summary).toContain('["]; still inside string.');
    expect(pveEntries[0]?.url).toBe(
      'https://pve.proxmox.com/pve-docs/api-viewer/index.html#/nodes'
    );
    expect(pveEntries[0]?.methodDetails?.GET?.allowtoken).toBe(true);
    expect(pveEntries[1]?.methods).toEqual(['GET', 'PUT']);

    const pbsEntries = parseProxmoxApiDocJs(SAMPLE_PBS_APIDOC_JS, 'pbs');
    expect(pbsEntries).toHaveLength(2);
    expect(pbsEntries[0]?.url).toBe(
      'https://pbs.proxmox.com/docs/api-viewer/index.html#/admin/datastore'
    );
    expect(pbsEntries[1]?.path).toBe('/admin/datastore/{store}/status');
  });

  it('REQ-033: rejects malformed, unbalanced, or non-array apiSchema payloads fail-closed', () => {
    expect(() => extractApiSchemaJson('const other = [];')).toThrow(/apiSchema/i);
    expect(() => extractApiSchemaJson('const apiSchema;')).toThrow(/apiSchema/i);
    expect(() => extractApiSchemaJson('const apiSchema = ')).toThrow(/apiSchema/i);
    expect(() => extractApiSchemaJson('const apiSchema = [{"unterminated": true')).toThrow(
      /apiSchema/i
    );
    expect(() => extractApiSchemaJson('const apiSchema = [invalid json];')).toThrow(
      /Malformed JSON/i
    );
    expect(() => extractApiSchemaJson('const apiSchema = [')).toThrow(/apiSchema/i);

    // Covers empty description fallback, non-record info value, missing method name, and non-string fields
    const sparseJs = `const apiSchema = [
      {
        "path": "/version",
        "info": {
          "GET": { "name": 123, "description": "" },
          "POST": null
        }
      }
    ];`;
    const sparse = parseProxmoxApiDocJs(sparseJs, 'pve');
    expect(sparse).toHaveLength(1);
    expect(sparse[0]?.summary).toBe('GET /version');
    expect(sparse[0]?.methodDetails?.GET?.name).toBe('get');
  });

  it('REQ-033: enforces 24h positive TTL, 5m negative cooldown, and in-flight coalescing', async () => {
    const cache = new ProxmoxDocsCache();
    let now = 1_000_000;
    const nowMs = () => now;
    const fetchMock = vi.fn<typeof fetch>(async (url) => {
      const s = toUrlString(url);
      return makeStreamResponse(s === PVE_APIDOC_URL ? SAMPLE_PVE_APIDOC_JS : SAMPLE_PBS_APIDOC_JS);
    });

    const pubDns = async () => [{ address: '212.224.123.70', family: 4 }];
    // Coalesce concurrent requests
    const [r1, r2] = await Promise.all([
      searchProxmoxDocs(
        cache,
        { query: 'qemu', product: 'pve' },
        { fetchFn: fetchMock, dnsLookupFn: pubDns, nowMs }
      ),
      searchProxmoxDocs(
        cache,
        { query: 'qemu', product: 'pve' },
        { fetchFn: fetchMock, dnsLookupFn: pubDns, nowMs }
      ),
    ]);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(r1.source).toBe('live');
    expect(r2.source).toBe('live');

    // Subsequent call within 24h uses cache
    now += DOCS_INDEX_TTL_MS - 1;
    const cached = await searchProxmoxDocs(
      cache,
      { query: '/nodes/{node}/qemu/{vmid}/config', product: 'pve', method: 'PUT', maxResults: 3 },
      { fetchFn: fetchMock, dnsLookupFn: pubDns, nowMs }
    );
    expect(cached.source).toBe('cache');
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect((cached.results as Array<{ path: string }>)[0]?.path).toBe(
      '/nodes/{node}/qemu/{vmid}/config'
    );

    // Expired after 24h refetches; HTTP 500 triggers 5m negative cooldown and offline fallback
    now += 2;
    const failingFetch = vi.fn<typeof fetch>(async () => makeStreamResponse('err', 500));
    const fallback1 = await searchProxmoxDocs(
      cache,
      { query: 'cluster', product: 'pve' },
      { fetchFn: failingFetch, dnsLookupFn: pubDns, nowMs }
    );
    expect(fallback1.source).toBe('offline_fallback');
    expect(failingFetch).toHaveBeenCalledTimes(1);

    // Within 5m negative cooldown: does not hammer remote endpoint
    now += DOCS_NEGATIVE_TTL_MS - 1000;
    const fallback2 = await searchProxmoxDocs(
      cache,
      { query: 'cluster', product: 'pve' },
      { fetchFn: failingFetch, dnsLookupFn: pubDns, nowMs }
    );
    expect(fallback2.source).toBe('offline_fallback');
    expect(failingFetch).toHaveBeenCalledTimes(1);

    // After 5m negative cooldown expires, retries fetch
    now += 2000;
    const throwingFetch = vi.fn<typeof fetch>(async () => {
      throw new Error('network down');
    });
    const fallback3 = await searchProxmoxDocs(
      cache,
      { query: 'cluster', product: 'pve' },
      { fetchFn: throwingFetch, dnsLookupFn: pubDns, nowMs }
    );
    expect(fallback3.source).toBe('offline_fallback');
    expect(throwingFetch).toHaveBeenCalledTimes(1);
  });

  it('REQ-033: exposes curated offline API & Admin Guide catalogs', () => {
    expect(OFFLINE_PROXMOX_API_INDEX.length).toBeGreaterThanOrEqual(10);
    expect(OFFICIAL_GUIDE_CATALOG.length).toBeGreaterThanOrEqual(10);
  });
});

describe('REQ-034 & REQ-035: Anti-SSRF external fetch, HTML guide extractor & 28-tool MCP contract', () => {
  it('REQ-034: resolves official relative and absolute PVE/PBS doc URLs and supports safe redirect', async () => {
    expect(assertAllowedApiDocUrl('pve').toString()).toBe(PVE_APIDOC_URL);
    expect(assertAllowedApiDocUrl('pbs').toString()).toBe(PBS_APIDOC_URL);
    expect(assertAllowedProxmoxDocUrl('chapter-pvecm.html', 'pve').toString()).toBe(
      'https://pve.proxmox.com/pve-docs/chapter-pvecm.html'
    );
    expect(assertAllowedProxmoxDocUrl('/pve-docs/chapter-qm.html').toString()).toBe(
      'https://pve.proxmox.com/pve-docs/chapter-qm.html'
    );
    expect(assertAllowedProxmoxDocUrl('///docs/maintenance.html').toString()).toBe(
      'https://pbs.proxmox.com/docs/maintenance.html'
    );
    expect(assertAllowedProxmoxDocUrl('maintenance.html', 'pbs').toString()).toBe(
      'https://pbs.proxmox.com/docs/maintenance.html'
    );

    const seenHeaders: Array<Record<string, string>> = [];
    const fetchMock = vi.fn<typeof fetch>(async (url, init) => {
      seenHeaders.push((init?.headers ?? {}) as Record<string, string>);
      if (toUrlString(url).endsWith('old.html')) {
        return new Response(null, {
          status: 302,
          headers: { location: '/pve-docs/chapter-pvecm.html' },
        });
      }
      return makeStreamResponse('<html><body><p>Corosync Quorum Guide</p></body></html>');
    });

    const res = await safeExternalFetch(
      assertAllowedProxmoxDocUrl('https://pve.proxmox.com/pve-docs/old.html'),
      {
        fetchFn: fetchMock,
        dnsLookupFn: async () => [{ address: '212.224.123.70' }],
        headers: { Authorization: 'Bearer secret', 'X-Custom': 'keep' },
        allowedRedirectValidator: (next) => assertAllowedProxmoxDocUrl(next, 'pve'),
      }
    );
    expect(res.status).toBe(200);
    expect(res.body).toContain('Corosync Quorum Guide');
    expect(seenHeaders[0]?.['accept-encoding']).toBe('gzip');
    expect(seenHeaders[1]?.Authorization).toBeUndefined();
    expect(seenHeaders[1]?.['X-Custom']).toBe('keep');
  });

  it('REQ-035: extracts readable text from HTML docs and handles plain text passthrough', () => {
    expect(extractReadableDocText('Plain markdown text')).toBe('Plain markdown text');
    const html = `<!DOCTYPE html><html><head><title>Hidden</title><style>body{}</style></head>
      <body><script>alert(1)</script><div><h1>Corosync &amp; Quorum</h1><p>Use &quot;pvecm&quot; &lt;status&gt; &#39;ok&#39;&nbsp;now.</p></div></body></html>`;
    const clean = extractReadableDocText(html);
    expect(clean).not.toContain('Hidden');
    expect(clean).not.toContain('alert(1)');
    expect(clean).toContain('Corosync & Quorum');
    expect(clean).toContain('Use "pvecm" <status> \'ok\' now.');

    // Unclosed script tag safety
    const unclosed = '<html><body><p>Before</p><script>unclosed';
    expect(extractReadableDocText(unclosed)).toContain('Before');
  });

  it('REQ-035: resolves API endpoints (prefixed, bare, deep-link) and HTML guides via getProxmoxDocTopic', async () => {
    const cache = new ProxmoxDocsCache();
    const fetchMock = vi.fn<typeof fetch>(async (url) => {
      const s = toUrlString(url);
      if (s === PVE_APIDOC_URL) {
        return makeStreamResponse(SAMPLE_PVE_APIDOC_JS);
      }
      if (s === PBS_APIDOC_URL) {
        return makeStreamResponse(SAMPLE_PBS_APIDOC_JS);
      }
      if (s.endsWith('chapter-pvecm.html')) {
        return makeStreamResponse(
          `<!doctype html><html><body><p>${'Corosync '.repeat(60)}</p></body></html>`
        );
      }
      return makeStreamResponse('missing', 404);
    });

    // Deep-link API resolution (PVE + PBS)
    const apiDoc = await getProxmoxDocTopic(
      cache,
      {
        docPathOrUrl:
          'https://pve.proxmox.com/pve-docs/api-viewer/index.html#/nodes/{node}/qemu/{vmid}/config',
        method: 'GET',
      },
      { fetchFn: fetchMock, dnsLookupFn: async () => [{ address: '212.224.123.70' }] }
    );
    expect(apiDoc.kind).toBe('api');
    expect(apiDoc.product).toBe('pve');
    expect(apiDoc.methods).toEqual(['GET']);

    const pbsDeepLink = await getProxmoxDocTopic(
      cache,
      {
        docPathOrUrl: 'https://pbs.proxmox.com/docs/api-viewer/index.html#/admin/datastore',
      },
      { fetchFn: fetchMock, dnsLookupFn: async () => [{ address: '212.224.123.70' }] }
    );
    expect(pbsDeepLink.product).toBe('pbs');

    const pubDns = async () => [{ address: '212.224.123.70', family: 4 }];
    // Bare PBS path inference (/admin/...)
    const pbsDoc = await getProxmoxDocTopic(
      cache,
      { docPathOrUrl: '/admin/datastore' },
      { fetchFn: fetchMock, dnsLookupFn: pubDns }
    );
    expect(pbsDoc.kind).toBe('api');
    expect(pbsDoc.product).toBe('pbs');

    // Prefixed pbs:/ path + non-existent method filter
    const emptyMethod = await getProxmoxDocTopic(
      cache,
      { docPathOrUrl: 'pbs:/admin/datastore', method: 'DELETE' },
      { fetchFn: fetchMock, dnsLookupFn: pubDns }
    );
    expect(emptyMethod.methods).toEqual([]);

    // Prefixed pve:/ path
    const pvePrefixed = await getProxmoxDocTopic(
      cache,
      { docPathOrUrl: 'pve:/nodes' },
      { fetchFn: fetchMock, dnsLookupFn: pubDns }
    );
    expect(pvePrefixed.path).toBe('/nodes');

    // Missing endpoint rejects cleanly
    await expect(
      getProxmoxDocTopic(
        cache,
        { docPathOrUrl: 'pve:/does/not/exist' },
        { fetchFn: fetchMock, dnsLookupFn: pubDns }
      )
    ).rejects.toThrow(/was not found/i);

    // HTML guide fetch + clamping to 256..32000 (truncated and non-truncated)
    const guide = await getProxmoxDocTopic(
      cache,
      { docPathOrUrl: 'chapter-pvecm.html', maxCharacters: 100 },
      { fetchFn: fetchMock, dnsLookupFn: pubDns }
    );
    expect(guide.kind).toBe('guide');
    expect(guide.truncated).toBe(true);
    expect(guide.character_count).toBe(256);

    const guideFull = await getProxmoxDocTopic(
      cache,
      { docPathOrUrl: 'chapter-pvecm.html' },
      { fetchFn: fetchMock, dnsLookupFn: pubDns }
    );
    expect(guideFull.truncated).toBe(false);

    // Non-200 guide rejects cleanly
    await expect(
      getProxmoxDocTopic(
        cache,
        { docPathOrUrl: 'chapter-missing.html' },
        { fetchFn: fetchMock, dnsLookupFn: pubDns }
      )
    ).rejects.toThrow(/HTTP 404/i);

    // Empty search query rejects
    await expect(
      searchProxmoxDocs(cache, { query: '   ' }, { fetchFn: fetchMock, dnsLookupFn: pubDns })
    ).rejects.toThrow(/non-empty/i);

    // Prefix ranking match & Guide-only search filter
    const prefixMatch = await searchProxmoxDocs(
      cache,
      { query: '/nodes/{node}/qemu', product: 'all', kind: 'all' },
      { fetchFn: fetchMock, dnsLookupFn: pubDns }
    );
    expect(prefixMatch.total_returned).toBeGreaterThanOrEqual(1);

    const guideOnly = await searchProxmoxDocs(
      cache,
      { query: 'Corosync', kind: 'guide', product: 'pve' },
      { fetchFn: fetchMock, dnsLookupFn: pubDns }
    );
    expect(guideOnly.total_returned).toBeGreaterThanOrEqual(1);
    expect((guideOnly.results as Array<{ kind: string }>)[0]?.kind).toBe('guide');
  });

  it('REQ-035 & REQ-036: wires proxmox_search_docs and proxmox_get_doc_topic end-to-end with local node air-gap grounding', async () => {
    const inventory: FleetInventory = {
      targets: [makeInventoryTarget('pve-01', 'pve'), makeInventoryTarget('pbs-01', 'pbs')],
    };
    const restFetch = vi.fn(async (url: string) => {
      if (url.endsWith('/pve-docs/api-viewer/apidoc.js')) {
        return { status: 200, ok: true, text: async () => SAMPLE_PVE_APIDOC_JS };
      }
      return { status: 404, ok: false, text: async () => 'not found' };
    });

    const config: RuntimeConfig = {
      inventory,
      toolsetProfile: 'full',
      allowWrites: false,
      approvalMode: 'code-only',
      offline: true,
      planSigningSecret: 'secret-12345678901234567890123456789012',
      httpHost: '127.0.0.1',
      httpPort: 0,
    };
    const handlers = createFullRuntimeHandlers(config, {
      env: { TEST_TOKEN_SECRET: 'token-value-1234567890' },
      clientOptions: { fetchFn: restFetch },
    });
    const server = createProxmoxMcpServer({ inventory, toolsetProfile: 'full', handlers });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'docs-e2e', version: PACKAGE_VERSION });
    await server.connect(st);
    await client.connect(ct);
    try {
      // Offline mode automatically pulls PVE apidoc.js from authorized local PVE target
      const searchRes = await client.callTool({
        name: 'proxmox_search_docs',
        arguments: {
          query: 'qemu',
          product: 'pve',
          kind: 'api',
          target_id: 'pve-01',
          max_results: 5,
        },
      });
      const sData = (searchRes.structuredContent as { data: Record<string, unknown> }).data;
      expect(sData.source).toBe('local_node');
      expect(sData.total_returned).toBeGreaterThanOrEqual(1);

      // Fetch API topic from cached local schema via params bag
      const topicRes = await client.callTool({
        name: 'proxmox_get_doc_topic',
        arguments: {
          target_id: 'pve-01',
          params: {
            doc_path_or_url: '/nodes/{node}/qemu/{vmid}/config',
            product: 'pve',
            method: 'PUT',
          },
        },
      });
      const tData = (topicRes.structuredContent as { data: Record<string, unknown> }).data;
      expect(tData.kind).toBe('api');
      expect(tData.source).toBe('cache');
      expect(tData.methods).toEqual(['PUT']);

      // PBS target cannot serve PVE local schema -> degrades gracefully to offline_fallback
      const pbsOffline = await client.callTool({
        name: 'proxmox_search_docs',
        arguments: { query: 'datastore', product: 'pbs', target_id: 'pbs-01' },
      });
      const pData = (pbsOffline.structuredContent as { data: Record<string, unknown> }).data;
      expect(pData.source).toBe('offline_fallback');
      expect(pData.total_returned).toBeGreaterThanOrEqual(1);

      // HTML public guide fetch is blocked fail-closed when PROXMOX_OFFLINE=true
      await expect(
        handlers.proxmox_get_doc_topic!(
          { doc_path_or_url: 'chapter-pvecm.html', max_characters: 512 },
          { inventory, toolsetProfile: 'full', allowWrites: false }
        )
      ).rejects.toThrow(/PROXMOX_OFFLINE=true/i);

      // Online liveRoHandlers path (offline=false, no target_id, docsFetchFn provided)
      const onlineHandlers = createFullRuntimeHandlers(
        { ...config, offline: false },
        {
          env: { TEST_TOKEN_SECRET: 'token-value-1234567890' },
          docsDnsLookupFn: async () => [{ address: '212.224.123.70', family: 4 }],
          docsFetchFn: async (url) =>
            makeStreamResponse(
              toUrlString(url) === PVE_APIDOC_URL ? SAMPLE_PVE_APIDOC_JS : SAMPLE_PBS_APIDOC_JS
            ),
        }
      );
      const liveEnv = await onlineHandlers.proxmox_search_docs!(
        { query: 'nodes', product: 'all', kind: 'all' },
        { inventory, toolsetProfile: 'full', allowWrites: false }
      );
      expect(liveEnv.ok).toBe(true);
      expect(liveEnv.data.source).toBe('live');

      // Invalid product/kind strings gracefully fall back to defaults without crashing
      const fallbackFilters = await onlineHandlers.proxmox_search_docs!(
        { params: { query: 'nodes', product: 'unknown', kind: 'unknown' } },
        { inventory: { targets: [] }, toolsetProfile: 'full', allowWrites: false }
      );
      expect(fallbackFilters.ok).toBe(true);
    } finally {
      await client.close();
      await server.close();
    }
  });

  it('REQ-036: ProxmoxRestClient.getText enforces maxBytes, non-OK errors, and degrades gracefully on local fetch error', async () => {
    const target = makeInventoryTarget('pve-local', 'pve');
    const oversizedClient = new ProxmoxRestClient(target, 'secret', {
      fetchFn: async () => ({ status: 200, ok: true, text: async () => 'x'.repeat(200) }),
    });
    await expect(oversizedClient.getText('/pve-docs/api-viewer/apidoc.js', 100)).rejects.toThrow(
      /exceeded 100 bytes/i
    );

    const errClient = new ProxmoxRestClient(target, 'secret', {
      fetchFn: async () => ({ status: 503, ok: false, text: async () => 'unavailable' }),
    });
    await expect(errClient.getText('/pve-docs/api-viewer/apidoc.js')).rejects.toThrow(/HTTP 503/i);

    // Local schema fetch failure degrades cleanly to offline_fallback
    const cache = new ProxmoxDocsCache();
    const res = await searchProxmoxDocs(
      cache,
      { query: 'cluster', product: 'pve', offline: true },
      {
        localSchemaFetcher: async () => {
          throw new Error('local node unreachable');
        },
      }
    );
    expect(res.source).toBe('offline_fallback');
    expect(res.total_returned).toBeGreaterThanOrEqual(1);
  });
});

describe('REQ-037 & REQ-041: CLI doctor docs_reachable, SKILL.md & 1.2.0 manifest parity', () => {
  it('REQ-037: reports docs_reachable (true, false, skipped_offline) in doctor --live', async () => {
    const tmpDir = fs.mkdtempSync(path.join('/tmp', 'mcp-pve-doc-cli-'));
    const invPath = path.join(tmpDir, 'inv.yaml');
    fs.writeFileSync(
      invPath,
      [
        'targets:',
        '  - id: pve-01',
        '    name: PVE 01',
        '    kind: pve',
        '    host: https://10.10.0.10:8006',
        '    token_id: auditor@pve!ro',
        '    token_secret_env: PVE_01_SECRET',
        '    allow_writes: false',
      ].join('\n'),
      { mode: 0o600 }
    );
    try {
      const okClient = {
        fetchFn: async () => ({
          status: 200,
          ok: true,
          text: async () => '{"data":{"version":"8.3"}}',
        }),
      };
      const out1: string[] = [];
      const code1 = await runDoctorAsync(
        ['--live'],
        { stdout: (s) => out1.push(s), stderr: () => undefined },
        { PROXMOX_INVENTORY_FILE: invPath, PVE_01_SECRET: 'sec-123' },
        {
          clientOptions: okClient,
          docsDnsLookupFn: async () => [{ address: '212.224.123.70', family: 4 }],
          docsFetchFn: async () => makeStreamResponse(SAMPLE_PVE_APIDOC_JS, 200),
        }
      );
      expect(code1).toBe(0);
      expect(JSON.parse(out1.join('')).docs_reachable).toBe(true);

      const out2: string[] = [];
      const code2 = await runDoctorAsync(
        ['--live', '--offline'],
        { stdout: (s) => out2.push(s), stderr: () => undefined },
        { PROXMOX_INVENTORY_FILE: invPath, PVE_01_SECRET: 'sec-123' },
        { clientOptions: okClient }
      );
      expect(code2).toBe(0);
      expect(JSON.parse(out2.join('')).docs_reachable).toBe('skipped_offline');

      const out3: string[] = [];
      await runDoctorAsync(
        ['--live'],
        { stdout: (s) => out3.push(s), stderr: () => undefined },
        { PROXMOX_INVENTORY_FILE: invPath, PVE_01_SECRET: 'sec-123' },
        {
          clientOptions: okClient,
          docsFetchFn: async () => {
            throw new Error('offline');
          },
        }
      );
      expect(JSON.parse(out3.join('')).docs_reachable).toBe(false);

      // 3-arg runDoctorAsync with --offline omits 4th options arg cleanly
      const out4: string[] = [];
      await runDoctorAsync(
        ['--live', '--offline'],
        { stdout: (s) => out4.push(s), stderr: () => undefined },
        { PROXMOX_INVENTORY_FILE: invPath, PVE_01_SECRET: 'sec-123' }
      );
      expect(JSON.parse(out4.join('')).docs_reachable).toBe('skipped_offline');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('REQ-041: verifies 1.2.0 version parity across package.json, server.json, CALM, SKILL.md & Graphify script', () => {
    const root = process.cwd();
    const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')) as {
      version: string;
    };
    const srv = JSON.parse(fs.readFileSync(path.join(root, 'server.json'), 'utf8')) as {
      version: string;
      description: string;
      packages: Array<{ version: string }>;
    };
    const calm = JSON.parse(
      fs.readFileSync(path.join(root, 'architecture/mcp-proxmox-rest.calm.json'), 'utf8')
    ) as {
      metadata: Array<{ 'qa-11x': { version: string } }>;
      nodes: Array<{ 'unique-id': string }>;
    };
    const skill = fs.readFileSync(path.join(root, 'assets/SKILL.md'), 'utf8');

    expect(PACKAGE_VERSION).toBe(pkg.version);
    expect(pkg.version).toMatch(/^\d+\.\d+\.\d+$/);
    expect(srv.version).toBe(pkg.version);
    expect(srv.description).toContain('28 tools');
    expect(srv.packages[0]?.version).toBe(pkg.version);
    expect(calm.metadata[0]?.['qa-11x'].version).toBe(pkg.version);
    expect(calm.nodes.some((n) => n['unique-id'] === 'proxmox-docs-portal')).toBe(true);
    expect(skill).toContain('proxmox_search_docs');
    expect(skill).toContain('proxmox_get_doc_topic');
    expect(MAX_APIDOC_BYTES).toBe(8 * 1024 * 1024);
  });

  it('REQ-033..REQ-036: kills docsGrounding boundary, ranking, cache TTL, local key & clamping mutants', async () => {
    // Escaped backslash immediately before closing quote inside string literal
    const escapedBackslashJs = `const apiSchema = [{"path": " /nodes ", "info": {"get": {"name": "idx", "description": "trail \\\\", "permissions": {"user": "all"}, "parameters": {"type": "object"}, "returns": {"type": "array"}}}, "children": [["nested-array"], {"path": "", "info": {"GET": {}}}, {"path": "/no-info"}]}];`;
    const parsed = parseProxmoxApiDocJs(escapedBackslashJs, 'pve');
    expect(parsed).toHaveLength(1);
    const entry = parsed[0]!;
    expect(entry.id).toBe('pve:/nodes');
    expect(entry.path).toBe('/nodes');
    expect(entry.methodDetails?.GET?.method).toBe('GET');
    expect(entry.methodDetails?.GET?.permissions).toEqual({ user: 'all' });
    expect(entry.methodDetails?.GET?.parameters).toEqual({ type: 'object' });
    expect(entry.methodDetails?.GET?.returns).toEqual({ type: 'array' });

    // Exact TTL boundary expiration (now - fetchedAt === DOCS_INDEX_TTL_MS must expire)
    const cache = new ProxmoxDocsCache();
    cache.set('pve', parsed, 'live', 1000);
    expect(cache.get('pve', 1000 + DOCS_INDEX_TTL_MS - 1)).not.toBeNull();
    expect(cache.get('pve', 1000 + DOCS_INDEX_TTL_MS)).toBeNull();
    cache.recordFailure('pbs', 2000);
    expect(cache.isInNegativeCooldown('pbs', 2000 + DOCS_NEGATIVE_TTL_MS - 1)).toBe(true);
    expect(cache.isInNegativeCooldown('pbs', 2000 + DOCS_NEGATIVE_TTL_MS)).toBe(false);

    // Offline product isolation (pve returns only pve, pbs returns only pbs)
    const pveOnlyOff = await searchProxmoxDocs(cache, {
      query: 'cluster',
      product: 'pve',
      kind: 'api',
      offline: true,
      maxResults: 10,
    });
    expect(
      (pveOnlyOff.results as Array<{ product: string }>).every((r) => r.product === 'pve')
    ).toBe(true);
    const pbsOnlyOff = await searchProxmoxDocs(cache, {
      query: 'admin',
      product: 'pbs',
      kind: 'api',
      offline: true,
      maxResults: 10,
    });
    expect(
      (pbsOnlyOff.results as Array<{ product: string }>).every((r) => r.product === 'pbs')
    ).toBe(true);

    // Local fetcher preferred for pve with targetId even when offline=false, NOT called for pbs
    const localFetcher = vi.fn(async () => SAMPLE_PVE_APIDOC_JS);
    const publicFetch = vi.fn<typeof fetch>(async () => makeStreamResponse(SAMPLE_PBS_APIDOC_JS));
    const pubDns = async () => [{ address: '212.224.123.70', family: 4 }];
    const localPve = await searchProxmoxDocs(
      new ProxmoxDocsCache(),
      { query: 'QEMU', product: 'pve', targetId: 'node-a', offline: false },
      { localSchemaFetcher: localFetcher, fetchFn: publicFetch, dnsLookupFn: pubDns }
    );
    expect(localPve.source).toBe('local_node');
    expect(localFetcher).toHaveBeenCalledTimes(1);
    expect(publicFetch).not.toHaveBeenCalled();

    const pbsWithLocal = await searchProxmoxDocs(
      new ProxmoxDocsCache(),
      { query: 'datastore', product: 'pbs', targetId: 'node-a', offline: false },
      { localSchemaFetcher: localFetcher, fetchFn: publicFetch, dnsLookupFn: pubDns }
    );
    expect(pbsWithLocal.source).toBe('live');
    expect(localFetcher).toHaveBeenCalledTimes(1);
    expect(publicFetch).toHaveBeenCalledTimes(1);

    // Ranking order: exact path match beats prefix match beats token match; maxResults clamping
    const rankCache = new ProxmoxDocsCache();
    const ranked = await searchProxmoxDocs(rankCache, {
      query: '/nodes/{node}/status',
      product: 'pve',
      kind: 'api',
      offline: true,
      maxResults: 99,
    });
    const rankedItems = ranked.results as Array<{ path: string }>;
    expect(rankedItems[0]?.path).toBe('/nodes/{node}/status');
    expect(rankedItems.length).toBeLessThanOrEqual(10);

    const clampedMin = await searchProxmoxDocs(rankCache, {
      query: 'nodes',
      product: 'pve',
      offline: true,
      maxResults: 0,
    });
    expect(clampedMin.total_returned).toBe(1);

    // Guide upper clamp (32000) & multi-block HTML newline preservation
    const hugeGuide = `<!DOCTYPE HTML><HTML><HEAD><TITLE>T</TITLE></HEAD><BODY><SCRIPT>x</SCRIPT><STYLE>y</STYLE><p>LineA</p><div>LineB</div><li>LineC</li><p>${'Z'.repeat(35_000)}</p></BODY></HTML>`;
    const clampedMax = await getProxmoxDocTopic(
      rankCache,
      { docPathOrUrl: 'chapter-qm.html', maxCharacters: 99_999 },
      {
        fetchFn: async () => makeStreamResponse(hugeGuide, 200),
        dnsLookupFn: pubDns,
      }
    );
    expect(clampedMax.truncated).toBe(true);
    expect(clampedMax.character_count).toBe(32_000);
    expect(String(clampedMax.content)).toContain('LineA\nLineB\nLineC');
  });
});
