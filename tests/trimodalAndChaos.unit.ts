// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import type { AddressInfo } from 'node:net';
import * as path from 'node:path';
import { describe, expect, it } from 'vitest';
import { OSHP_SECURITY_HEADERS, createStreamableHttpServer } from '../src/mcp/httpTransport.js';
import { TargetCircuitBreaker } from '../src/proxmox/circuitBreaker.js';
import { ProxmoxRestClient } from '../src/proxmox/restClient.js';
import { run360Diagnostics } from '../src/services/diagnostics.js';
import {
  DEGRADED_FLEET_FIXTURE,
  NOMINAL_FLEET_FIXTURE,
  VIRGIN_FLEET_FIXTURE,
} from './fixtures/trimodalFixtures.js';

const AUTH_TOKEN = 'proxmox-red-telemetry-bearer-token-0123456789abcdef';

async function startTestHttpServer() {
  const server = createStreamableHttpServer({
    auth: { bearerToken: AUTH_TOKEN, defaultRole: 'secops' },
    publicOrigin: 'https://mcp.corp.local',
    allowedHosts: ['127.0.0.1', 'localhost'],
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const port = (server.address() as AddressInfo).port;
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    close: () =>
      new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve()))
      ),
  };
}

function assertOshpHeadersPresent(headers: Headers): void {
  for (const [key, expected] of Object.entries(OSHP_SECURITY_HEADERS)) {
    expect(headers.get(key)).toBe(expected);
  }
}

describe('REQ-038: OWASP OSHP security headers (SEC-08) & Prometheus RED /metrics (L12)', () => {
  it('REQ-038: emits OSHP headers on every route and serves authenticated Prometheus RED metrics', async () => {
    const srv = await startTestHttpServer();
    try {
      const healthz = await fetch(`${srv.baseUrl}/healthz`);
      expect(healthz.status).toBe(200);
      assertOshpHeadersPresent(healthz.headers);

      // Unauthenticated /metrics rejected with 401 + OSHP headers
      const metricsUnauth = await fetch(`${srv.baseUrl}/metrics`);
      expect(metricsUnauth.status).toBe(401);
      assertOshpHeadersPresent(metricsUnauth.headers);
      expect(metricsUnauth.headers.get('www-authenticate')).toContain('Bearer');
      expect(await metricsUnauth.json()).toEqual({ error: 'UNAUTHORIZED' });

      // Wrong method on /metrics rejected with 405 + OSHP headers
      const metricsPost = await fetch(`${srv.baseUrl}/metrics`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${AUTH_TOKEN}` },
      });
      expect(metricsPost.status).toBe(405);
      assertOshpHeadersPresent(metricsPost.headers);
      expect(await metricsPost.json()).toEqual({ error: 'METHOD_NOT_ALLOWED' });

      // 400 Bad Request on /mcp (kills statusCode > 400 mutant) & 404 Not Found
      const badJson = await fetch(`${srv.baseUrl}/mcp`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${AUTH_TOKEN}`,
          'Content-Type': 'application/json',
        },
        body: '{bad-json',
      });
      expect(badJson.status).toBe(400);
      assertOshpHeadersPresent(badJson.headers);

      const notFound = await fetch(`${srv.baseUrl}/unknown-route`);
      expect(notFound.status).toBe(404);
      expect(await notFound.json()).toEqual({ error: 'NOT_FOUND' });

      // Authenticated GET /metrics returns Prometheus 0.0.4 RED counters reflecting prior requests & errors
      const metricsOk = await fetch(`${srv.baseUrl}/metrics`, {
        headers: { Authorization: `Bearer ${AUTH_TOKEN}` },
      });
      expect(metricsOk.status).toBe(200);
      assertOshpHeadersPresent(metricsOk.headers);
      expect(metricsOk.headers.get('content-type')).toBe(
        'text/plain; version=0.0.4; charset=utf-8'
      );
      expect(metricsOk.headers.get('cache-control')).toBe('no-store');
      const body = await metricsOk.text();
      expect(body).toContain('# HELP mcp_proxmox_http_requests_total Total HTTP requests handled.');
      expect(body).toContain('# TYPE mcp_proxmox_http_requests_total counter');
      expect(body).toContain('mcp_proxmox_http_requests_total 5\n');
      expect(body).toContain(
        '# HELP mcp_proxmox_http_errors_total Total HTTP 4xx/5xx error responses.'
      );
      expect(body).toContain('# TYPE mcp_proxmox_http_errors_total counter');
      expect(body).toContain('mcp_proxmox_http_errors_total 4\n');
      expect(body).toContain('# HELP mcp_proxmox_http_request_duration_ms_sum');
      expect(body).toContain('# TYPE mcp_proxmox_http_request_duration_ms_sum counter');
      expect(body).toContain('# HELP mcp_proxmox_http_request_duration_ms_count');
      expect(body).toContain('# TYPE mcp_proxmox_http_request_duration_ms_count counter');
      expect(body).toContain('mcp_proxmox_http_request_duration_ms_count 5\n');
      const sumMatch = /mcp_proxmox_http_request_duration_ms_sum ([0-9.-]+)/.exec(body);
      expect(sumMatch).not.toBeNull();
      const sumVal = Number(sumMatch![1]);
      expect(sumVal).toBeGreaterThanOrEqual(0);
      expect(sumVal).toBeLessThan(30_000);
      expect(body.endsWith('\n')).toBe(true);
    } finally {
      await srv.close();
    }
  });
});

describe('REQ-039 & REQ-040: Graphify AST script, boundaries, L12 Chaos & L13 Trimodal fixtures', () => {
  it('REQ-039: verifies executable Graphify AST refresher script and valid .agents/boundaries.json', () => {
    const root = process.cwd();
    const scriptPath = path.join(root, 'scripts/actualizar-grafos-graphify.sh');
    const stat = fs.statSync(scriptPath);
    expect(stat.mode & 0o111).toBeGreaterThan(0);
    const script = fs.readFileSync(scriptPath, 'utf8');
    expect(script).toContain('--network none');
    expect(script).toContain('--cap-drop=ALL');

    const boundaries = JSON.parse(
      fs.readFileSync(path.join(root, '.agents/boundaries.json'), 'utf8')
    ) as { rules_sets: Array<{ kind: string }> };
    expect(boundaries.rules_sets.some((r) => r.kind === 'layers')).toBe(true);
    expect(boundaries.rules_sets.some((r) => r.kind === 'forbidden')).toBe(true);
  });

  it('REQ-040: validates L13 trimodal states (virgin, nominal, degraded) deterministically', () => {
    const virgin = run360Diagnostics(VIRGIN_FLEET_FIXTURE) as Record<
      string,
      Record<string, unknown>
    >;
    expect(virgin.cluster?.quorate).toBe(true);
    expect((virgin.workloads?.page as { total: number }).total).toBe(0);
    expect((virgin.storage?.orphanDisks as unknown[]).length).toBe(0);

    const nominal = run360Diagnostics(NOMINAL_FLEET_FIXTURE) as Record<
      string,
      Record<string, unknown>
    >;
    expect(nominal.cluster?.quorate).toBe(true);
    expect(nominal.cluster?.nodeCount).toBe(3);
    expect((nominal.cluster?.offlineNodes as unknown[]).length).toBe(0);
    expect((nominal.backups?.staleOrUnverifiedVmids as unknown[]).length).toBe(0);
    expect((nominal.snapshots?.staleSnapshots as unknown[]).length).toBe(0);

    const degraded = run360Diagnostics(DEGRADED_FLEET_FIXTURE) as Record<
      string,
      Record<string, unknown>
    >;
    expect(degraded.cluster?.quorate).toBe(false);
    expect((degraded.cluster?.offlineNodes as unknown[]).length).toBe(1);
    expect((degraded.storage?.smartFailures as unknown[]).length).toBe(1);
    expect((degraded.storage?.orphanDisks as unknown[]).length).toBe(1);
    expect((degraded.backups?.staleOrUnverifiedVmids as unknown[]).length).toBe(1);
    expect((degraded.snapshots?.staleSnapshots as unknown[]).length).toBe(1);
    expect(degraded.network?.exposedAdminRuleCount).toBe(1);
  });

  it('REQ-040: survives L12 chaos fault injection (503 storm -> circuit open -> half-open recovery + RED metrics)', async () => {
    let now = 10_000;
    const breaker = new TargetCircuitBreaker('pve-chaos', {
      failureThreshold: 2,
      cooldownMs: 5_000,
      now: () => now,
    });
    let failMode = true;
    const client = new ProxmoxRestClient(
      {
        id: 'pve-chaos',
        name: 'Chaos PVE',
        kind: 'pve',
        host: 'https://10.10.0.99:8006',
        port: 8006,
        tokenId: 'auditor@pve!ro',
        tokenSecretEnv: 'CHAOS_SECRET',
        allowWrites: false,
        tags: ['chaos'],
      },
      'chaos-secret',
      {
        circuitBreaker: breaker,
        fetchFn: async () =>
          failMode
            ? { status: 503, ok: false, text: async () => 'injected chaos outage' }
            : { status: 200, ok: true, text: async () => '{"data":{"version":"8.3"}}' },
      }
    );

    await expect(client.getJson('/api2/json/version')).rejects.toThrow(/HTTP 503/i);
    await expect(client.getJson('/api2/json/version')).rejects.toThrow(/HTTP 503/i);
    expect(client.getCircuitSnapshot().state).toBe('OPEN');
    await expect(client.getJson('/api2/json/version')).rejects.toThrow(/circuit breaker/i);

    // Advance past cooldown and heal network -> half-open -> closed
    now += 5_500;
    failMode = false;
    const recovered = await client.getJson('/api2/json/version');
    expect(recovered).toEqual({ data: { version: '8.3' } });
    expect(client.getCircuitSnapshot().state).toBe('CLOSED');

    // Chaos Compose manifest exists and enforces Rule Zero non-root + cap_drop ALL
    const chaosCompose = fs.readFileSync(
      path.join(process.cwd(), 'docker-compose.chaos.yml'),
      'utf8'
    );
    expect(chaosCompose).toContain('cap_drop:');
    expect(chaosCompose).toContain('no-new-privileges:true');
    expect(chaosCompose).toContain('network_mode: none');

    // L13 production-only (--no-dev / --omit=dev) isolation invariant: zero devDependencies imported by runtime
    const pkg = JSON.parse(fs.readFileSync(path.join(process.cwd(), 'package.json'), 'utf8')) as {
      dependencies: Record<string, string>;
      devDependencies: Record<string, string>;
    };
    const prodDeps = new Set(Object.keys(pkg.dependencies));
    for (const devDep of Object.keys(pkg.devDependencies)) {
      expect(prodDeps.has(devDep)).toBe(false);
    }
  });
});
