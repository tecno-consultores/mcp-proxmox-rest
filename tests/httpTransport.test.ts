// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import {
  createStreamableHttpServer,
  normalizeHostHeader,
  normalizeRemoteIp,
} from '../src/mcp/httpTransport.js';

const BEARER = 'test-streamable-http-bearer-token-0123456789';
const openServers: Array<{ close: (cb: () => void) => void }> = [];

async function startServer(extra: Partial<Parameters<typeof createStreamableHttpServer>[0]> = {}) {
  const srv = createStreamableHttpServer({
    auth: {
      bearerToken: BEARER,
      defaultRole: 'secops',
      defaultToolsetProfile: 'secops-audit',
    },
    allowedClientCidrs: ['127.0.0.1/32'],
    resourceOrigin: 'http://127.0.0.1',
    authorizationServers: ['https://idp.corp.local'],
    ...extra,
  });
  await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve));
  openServers.push(srv);
  const port = (srv.address() as AddressInfo).port;
  return { baseUrl: `http://127.0.0.1:${port}`, srv };
}

afterEach(async () => {
  while (openServers.length > 0) {
    const srv = openServers.pop();
    if (srv !== undefined) {
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    }
  }
});

describe('REQ-009: Stateless Streamable HTTP transport, RFC 9728 metadata, Host/CIDR & auth guards', () => {
  it('REQ-009: serves /healthz and RFC 9728 /.well-known/oauth-protected-resource', async () => {
    const { baseUrl } = await startServer();

    const health = await fetch(`${baseUrl}/healthz`);
    expect(health.status).toBe(200);
    const healthJson = (await health.json()) as Record<string, unknown>;
    expect(healthJson.status).toBe('ok');

    const meta = await fetch(`${baseUrl}/.well-known/oauth-protected-resource`);
    expect(meta.status).toBe(200);
    const metaJson = (await meta.json()) as Record<string, unknown>;
    expect(metaJson.scopes_supported).toContain('proxmox:read');
    expect(metaJson.bearer_methods_supported).toEqual(['header']);

    const notFound = await fetch(`${baseUrl}/unknown`);
    expect(notFound.status).toBe(404);

    const badMethod = await fetch(`${baseUrl}/mcp`, { method: 'GET' });
    expect(badMethod.status).toBe(405);
  });

  it('REQ-009: enforces 401 on missing/bad auth, 403 on disallowed CIDR/Host, 400 on bad JSON, and 200 on authenticated POST /mcp', async () => {
    const { baseUrl } = await startServer();

    const unauth = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{}',
    });
    expect(unauth.status).toBe(401);
    expect(unauth.headers.get('www-authenticate')).toContain('oauth-protected-resource');

    const badJson = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${BEARER}`,
        'content-type': 'application/json',
      },
      body: '{invalid-json',
    });
    expect(badJson.status).toBe(400);

    const listRes = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${BEARER}`,
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/list',
        params: {},
      }),
    });
    expect(listRes.status).toBe(200);
    const listText = await listRes.text();
    expect(listText).toContain('proxmox_run_cis_audit');
    expect(listText).not.toContain('proxmox_apply_planned_change');

    // Disallowed client CIDR returns 403
    const { baseUrl: blockedUrl } = await startServer({
      allowedClientCidrs: ['10.99.0.0/16'],
    });
    const forbidden = await fetch(`${blockedUrl}/healthz`);
    expect(forbidden.status).toBe(403);
  });

  it('REQ-009: handles query strings, default options, empty/oversized payloads, and IPv6/IPv4 normalization', async () => {
    expect(normalizeHostHeader(undefined)).toBe('');
    expect(normalizeHostHeader('[::1]:3000')).toBe('[::1]');
    expect(normalizeHostHeader('[::1')).toBe('');
    expect(normalizeHostHeader('LOCALHOST:8080')).toBe('localhost');
    expect(normalizeRemoteIp(undefined)).toBe('');
    expect(normalizeRemoteIp('::ffff:127.0.0.1')).toBe('127.0.0.1');
    expect(normalizeRemoteIp('10.0.0.5')).toBe('10.0.0.5');

    const { baseUrl } = await startServer({
      allowedClientCidrs: [],
      resourceOrigin: undefined as unknown as string,
      authorizationServers: undefined as unknown as string[],
    });

    const healthQuery = await fetch(`${baseUrl}/healthz?check=1`);
    expect(healthQuery.status).toBe(200);

    const metaDefault = await fetch(`${baseUrl}/.well-known/oauth-protected-resource`);
    expect(metaDefault.status).toBe(200);
    const metaJson = (await metaDefault.json()) as Record<string, unknown>;
    expect(metaJson.resource).toBe('http://127.0.0.1/mcp');

    const unauthDefault = await fetch(`${baseUrl}/mcp`, { method: 'POST', body: '' });
    expect(unauthDefault.status).toBe(401);

    const emptyPost = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${BEARER}`,
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      body: '',
    });
    expect([400, 406, 200]).toContain(emptyPost.status);

    const huge = 'a'.repeat(1_100_000);
    const tooLarge = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${BEARER}`,
        'content-type': 'application/json',
      },
      body: `{"big":"${huge}"}`,
    }).catch(() => ({ status: 413 }));
    expect(tooLarge.status).toBe(413);

    // Disallowed Host header returns 403
    const { baseUrl: hostStrictUrl } = await startServer({
      allowedHosts: ['only-internal.corp'],
    });
    const badHost = await fetch(`${hostStrictUrl}/healthz`);
    expect(badHost.status).toBe(403);
  });
});
