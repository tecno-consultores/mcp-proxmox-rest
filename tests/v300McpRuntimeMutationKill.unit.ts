// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Targeted mutation-killing unit suite for Stryker mcp-runtime shard (REQ-120):
// blastRadius.ts, cveMatcher.ts, httpTransport.ts.

import * as fs from 'node:fs';
import * as http from 'node:http';
import type { AddressInfo } from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { createStreamableHttpServer } from '../src/mcp/httpTransport.js';
import { ProxmoxSecurityError } from '../src/security/errors.js';
import {
  createNdjsonAuditSink,
  HttpSlidingWindowRateLimiter,
} from '../src/security/httpSecurity.js';
import { evaluateChangeBlastRadius, type BlastRadiusInput } from '../src/services/blastRadius.js';
import {
  checkFleetCves,
  compareDpkgVersions,
  createSafeNvdFetchFn,
  parseNvdV2Payload,
} from '../src/services/cveMatcher.js';

const TEMP_DIRS: string[] = [];
const TOKEN = 'FAKE_TEST_ONLY_HTTP_TOKEN_0123456789ABCDEF';

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  TEMP_DIRS.push(dir);
  return dir;
}

function requestInfoToUrl(u: string | URL | { readonly url: string }): string {
  if (typeof u === 'string') {
    return u;
  }
  return u instanceof URL ? u.href : u.url;
}

function captureSecErr(fn: () => unknown): ProxmoxSecurityError {
  try {
    fn();
  } catch (err) {
    if (err instanceof ProxmoxSecurityError) {
      return err;
    }
    throw err;
  }
  throw new Error('Expected ProxmoxSecurityError');
}

function rawHttpRequest(
  port: number,
  opts: { method: string; path: string; headers?: Record<string, string | string[]> },
  body?: string
): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { hostname: '127.0.0.1', port, method: opts.method, path: opts.path, headers: opts.headers },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () =>
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          })
        );
      }
    );
    req.on('error', reject);
    if (body !== undefined) {
      req.write(body);
    }
    req.end();
  });
}

afterEach(() => {
  while (TEMP_DIRS.length > 0) {
    const dir = TEMP_DIRS.pop();
    if (dir !== undefined) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('REQ-120 MCP-Runtime Shard Mutation Kill Suite', () => {
  it('kills blastRadius.ts & cveMatcher.ts survived + NoCoverage mutants', async () => {
    // 1. blastRadius.ts: single-node, zero remaining RAM, exact 0.85 boundary, blockers/recommendations & all 6 numeric validations
    const safeInput: BlastRadiusInput = {
      action: 'evacuate_node',
      totalVotingNodes: 3,
      onlineVotingNodes: 3,
      nodesRemovedByAction: 1,
      clusterRamTotalGb: 200,
      clusterRamUsedGb: 85,
      targetNodeRamTotalGb: 100,
      cephDegraded: false,
    };
    const exactSafe = evaluateChangeBlastRadius(safeInput);
    expect(exactSafe.quorumSurvives).toBe(true);
    expect(exactSafe.nPlusOneSafe).toBe(true);
    expect(exactSafe.blockers).toEqual([]);
    expect(exactSafe.recommendations).toEqual([]);

    // 85.1 / 100 > 0.85 -> nPlusOneSafe=false
    const overSafe = evaluateChangeBlastRadius({ ...safeInput, clusterRamUsedGb: 85.1 });
    expect(overSafe.nPlusOneSafe).toBe(false);
    expect(overSafe.blockers.length).toBeGreaterThan(0);

    // Single-node cluster: removing 0 survives, removing 1 loses quorum
    expect(
      evaluateChangeBlastRadius({
        ...safeInput,
        totalVotingNodes: 1,
        onlineVotingNodes: 1,
        nodesRemovedByAction: 0,
      }).quorumSurvives
    ).toBe(true);
    expect(
      evaluateChangeBlastRadius({
        ...safeInput,
        totalVotingNodes: 1,
        onlineVotingNodes: 1,
        nodesRemovedByAction: 1,
      }).quorumSurvives
    ).toBe(false);

    // Zero remaining RAM (targetNodeRamTotalGb === clusterRamTotalGb) -> nPlusOneSafe=false
    expect(
      evaluateChangeBlastRadius({
        ...safeInput,
        clusterRamTotalGb: 64,
        targetNodeRamTotalGb: 64,
        clusterRamUsedGb: 10,
      }).nPlusOneSafe
    ).toBe(false);

    // IaC + protected tag recommendations exact strings
    const tagged = evaluateChangeBlastRadius({
      ...safeInput,
      workloadTags: ['managed-by:opentofu', 'prod'],
    });
    expect(tagged.recommendations).toContain(
      'Emit bpg/proxmox HCL snippet via OpenTofu to avoid IaC state drift.'
    );
    expect(tagged.recommendations).toContain(
      'Require explicit maintenance approval and pre-change snapshot.'
    );

    // Every one of the 6 numeric fields throws INVALID_CONFIG with exact field name
    const numericFields: ReadonlyArray<keyof BlastRadiusInput> = [
      'totalVotingNodes',
      'onlineVotingNodes',
      'nodesRemovedByAction',
      'clusterRamTotalGb',
      'clusterRamUsedGb',
      'targetNodeRamTotalGb',
    ];
    for (const field of numericFields) {
      const errNeg = captureSecErr(() => evaluateChangeBlastRadius({ ...safeInput, [field]: -1 }));
      expect(errNeg.code).toBe('INVALID_CONFIG');
      expect(errNeg.message).toContain(field);
      const errNan = captureSecErr(() =>
        evaluateChangeBlastRadius({ ...safeInput, [field]: Number.NaN })
      );
      expect(errNan.code).toBe('INVALID_CONFIG');
    }

    // 2. cveMatcher.ts: epochs, trimming, revisions, non-array descriptions, fallback keyword & HTTP 429 empty array
    expect(compareDpkgVersions('0:8.2.1', '8.2.1')).toBe(0);
    expect(compareDpkgVersions('1:8.2.1', '0:9.9.9')).toBeGreaterThan(0);
    expect(compareDpkgVersions('2:1.0-1', '1:9.0-9')).toBeGreaterThan(0);
    expect(compareDpkgVersions('  8.2.1-2  ', '8.2.1-2')).toBe(0);
    expect(compareDpkgVersions('8.2.1', '8.2.1-1')).toBeLessThan(0);
    expect(compareDpkgVersions('8.2.1-10', '8.2.1-2')).toBeGreaterThan(0);
    expect(compareDpkgVersions('1a', '1')).toBeGreaterThan(0);

    // Non-array descriptions in NVD payload does not crash and still extracts advisory
    const noDescAdvisories = parseNvdV2Payload(
      JSON.stringify({
        vulnerabilities: [
          {
            cve: {
              id: 'CVE-2026-9991',
              descriptions: null,
              configurations: [
                {
                  nodes: [
                    {
                      cpeMatch: [
                        {
                          vulnerable: true,
                          criteria: 'cpe:2.3:a:proxmox:proxmox_ve:*',
                          versionEndExcluding: '8.3.0',
                        },
                      ],
                    },
                  ],
                },
              ],
            },
          },
        ],
      })
    );
    expect(noDescAdvisories).toHaveLength(1);

    // Fallback keyword ('proxmox'), custom cpeName/resultsPerPage preservation & 429 returning empty []
    const requestedUrls: string[] = [];
    const customNvdFetch = createSafeNvdFetchFn({
      dnsLookupFn: async () => [{ address: '93.184.216.34' }],
      fetchFn: async (u) => {
        requestedUrls.push(requestInfoToUrl(u));
        return new Response('{}', { status: 429 });
      },
    });
    const res429 = await customNvdFetch(
      'https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName=cpe:2.3:a:proxmox:pve&resultsPerPage=10',
      new AbortController().signal
    );
    expect(res429).toEqual([]);
    expect(requestedUrls[0]).toContain('resultsPerPage=10');
    expect(requestedUrls[0]).not.toContain('keywordSearch=');

    const fallbackUrls: string[] = [];
    const fallbackFetch = createSafeNvdFetchFn({
      dnsLookupFn: async () => [{ address: '93.184.216.34' }],
      fetchFn: async (u) => {
        fallbackUrls.push(requestInfoToUrl(u));
        return new Response('{"vulnerabilities":[]}', { status: 200 });
      },
    });
    await checkFleetCves([{ component: 'unknown-pkg' as never, version: '1.0.0' }], {
      offlineMode: false,
      fetchNvdFn: fallbackFetch,
    });
    expect(fallbackUrls[0]).toContain('keywordSearch=proxmox');
    expect(fallbackUrls[0]).toContain('resultsPerPage=50');

    // Preserve explicit cpeName & resultsPerPage through checkFleetCves URL builder + header trim
    const seenCustomUrls: string[] = [];
    const seenHeaders: Array<Record<string, string>> = [];
    const headerFetch = createSafeNvdFetchFn({
      nvdApiKey: '   ',
      dnsLookupFn: async () => [{ address: '93.184.216.34' }],
      fetchFn: async (u, init) => {
        seenCustomUrls.push(requestInfoToUrl(u));
        seenHeaders.push((init?.headers ?? {}) as Record<string, string>);
        return new Response('{"vulnerabilities":[]}', { status: 200 });
      },
    });
    await checkFleetCves([{ component: 'pve-manager', version: '8.2.0' }], {
      offlineMode: false,
      nvdBaseUrl:
        'https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName=cpe:2.3:a:proxmox:pve&resultsPerPage=10',
      fetchNvdFn: headerFetch,
    });
    expect(seenCustomUrls[0]).toContain('resultsPerPage=10');
    expect(seenCustomUrls[0]).not.toContain('keywordSearch=');
    expect(seenHeaders[0]?.apiKey).toBeUndefined();
    expect(seenHeaders[0]?.accept).toBe('application/json');
  });

  it('kills httpTransport.ts survived + NoCoverage mutants (publicOrigin, rate-limit 429, audit errors metric, XFF hops & Host)', async () => {
    const dir = makeTempDir('mcp-http-mk-');
    const badAuditDir = path.join(dir, 'audit-is-a-dir');
    fs.mkdirSync(badAuditDir);
    const badAuditSink = createNdjsonAuditSink(badAuditDir);

    const server = createStreamableHttpServer({
      auth: { bearerToken: TOKEN, defaultRole: 'secops' },
      publicOrigin: 'https://console.internal/mcp///',
      allowedHosts: ['MCP.INTERNAL', '[::1]', '127.0.0.1'],
      allowedClientCidrs: ['198.51.100.0/24', '127.0.0.1/32'],
      trustedProxies: ['10.0.0.1/32', '127.0.0.1/32'],
      rateLimiter: new HttpSlidingWindowRateLimiter({ maxRequests: 6, windowMs: 60_000 }),
      auditSink: badAuditSink,
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address() as AddressInfo;

    try {
      // 1. /.well-known/oauth-protected-resource strips trailing slashes and /mcp cleanly
      const meta = await rawHttpRequest(port, {
        method: 'GET',
        path: '/.well-known/oauth-protected-resource',
        headers: {
          Host: '  mcp.internal:8787  ',
          Origin: 'https://console.internal',
        },
      });
      expect(meta.status).toBe(200);
      expect(meta.headers['content-type']).toBe('application/json; charset=utf-8');
      expect(meta.headers['cache-control']).toBe('no-store');
      expect((JSON.parse(meta.body) as { resource: string }).resource).toBe(
        'https://console.internal/mcp'
      );

      // 2. IPv6 Host & Origin + malformed bracket Host=403
      const v6Ok = await rawHttpRequest(port, {
        method: 'GET',
        path: '/healthz',
        headers: { Host: '[::1]:8787', Origin: 'http://[::1]:8787' },
      });
      expect(v6Ok.status).toBe(200);

      const badBracket = await rawHttpRequest(port, {
        method: 'GET',
        path: '/healthz',
        headers: { Host: '[::1' },
      });
      expect(badBracket.status).toBe(403);

      // 3. Multi-header X-Forwarded-For with 2 trusted proxies (2nd matches 127.0.0.1) resolves 198.51.100.7
      const xffOk = await rawHttpRequest(port, {
        method: 'GET',
        path: '/metrics',
        headers: {
          Host: 'mcp.internal',
          Authorization: `Bearer ${TOKEN}`,
          'X-Forwarded-For': ['198.51.100.7', '127.0.0.1'],
        },
      });
      expect(xffOk.status).toBe(200);
      // Earlier requests triggered failing badAuditSink -> mcp_proxmox_audit_errors_total MUST be >= 1!
      expect(xffOk.body).toContain('# HELP mcp_proxmox_audit_errors_total');
      expect(xffOk.body).toContain('# TYPE mcp_proxmox_audit_errors_total counter');
      const errMatch = /mcp_proxmox_audit_errors_total (\d+)/.exec(xffOk.body);
      expect(Number(errMatch?.[1] ?? '0')).toBeGreaterThanOrEqual(1);
      const durMatch = /mcp_proxmox_http_request_duration_ms_sum ([0-9.]+)/.exec(xffOk.body);
      expect(Number(durMatch?.[1] ?? '-1')).toBeGreaterThanOrEqual(0);
    } finally {
      await badAuditSink.close?.();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }

    // 4. Dedicated rate-limit 429 + Retry-After: 60 + TOO_MANY_REQUESTS JSON envelope
    const rlServer = createStreamableHttpServer({
      auth: { bearerToken: TOKEN, defaultRole: 'secops' },
      allowedHosts: ['127.0.0.1'],
      rateLimiter: new HttpSlidingWindowRateLimiter({ maxRequests: 1, windowMs: 60_000 }),
    });
    await new Promise<void>((resolve) => rlServer.listen(0, '127.0.0.1', resolve));
    const rlPort = (rlServer.address() as AddressInfo).port;
    try {
      const r1 = await rawHttpRequest(rlPort, {
        method: 'GET',
        path: '/metrics',
        headers: { Host: `127.0.0.1:${rlPort}`, Authorization: `Bearer ${TOKEN}` },
      });
      expect(r1.status).toBe(200);

      const r2 = await rawHttpRequest(rlPort, {
        method: 'GET',
        path: '/metrics',
        headers: { Host: `127.0.0.1:${rlPort}`, Authorization: `Bearer ${TOKEN}` },
      });
      expect(r2.status).toBe(429);
      expect(r2.headers['retry-after']).toBe('60');
      expect(JSON.parse(r2.body)).toEqual({ error: 'TOO_MANY_REQUESTS' });
    } finally {
      await new Promise<void>((resolve) => rlServer.close(() => resolve()));
    }
  });
});
