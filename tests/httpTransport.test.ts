// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { execFileSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as https from 'node:https';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { Agent, fetch as undiciFetch } from 'undici';
import { afterEach, describe, expect, it } from 'vitest';
import {
  createStreamableHttpServer,
  normalizeHostHeader,
  normalizeRemoteIp,
} from '../src/mcp/httpTransport.js';
import { SemaphoreRestClient } from '../src/semaphore/client.js';

const BEARER = 'test-streamable-http-bearer-token-0123456789';
const openServers: Array<{ close: (cb: () => void) => void; closeAllConnections?: () => void }> =
  [];
const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-proxmox-http-'));
  tempDirs.push(dir);
  return dir;
}

async function startServer(
  extra: Partial<Parameters<typeof createStreamableHttpServer>[0]> = {},
  listenHost = '127.0.0.1'
) {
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
  await new Promise<void>((resolve) => srv.listen(0, listenHost, resolve));
  openServers.push(srv);
  const port = (srv.address() as net.AddressInfo).port;
  const urlHost = listenHost.includes(':') ? `[${listenHost}]` : listenHost;
  return { baseUrl: `http://${urlHost}:${port}`, port, srv };
}

function rawHttpPost(
  port: number,
  reqPath: string,
  headers: Record<string, string>,
  body: string
): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { hostname: '127.0.0.1', port, method: 'POST', path: reqPath, headers },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () =>
          resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') })
        );
      }
    );
    req.on('error', reject);
    req.write(body);
    req.end();
  });
}

function signRs256Jwt(payload: Record<string, unknown>, privateKey: crypto.KeyObject): string {
  const h = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.sign('sha256', Buffer.from(`${h}.${p}`), privateKey);
  return `${h}.${p}.${sig.toString('base64url')}`;
}

afterEach(async () => {
  while (openServers.length > 0) {
    const srv = openServers.pop();
    if (srv !== undefined) {
      srv.closeAllConnections?.();
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    }
  }
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('REQ-009 & REQ-075: Stateless Streamable HTTP transport, RFC 9728, real socket limits, IPv6, JWT & TLS Semaphore', () => {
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

    // Disallowed client CIDR returns 403 on /mcp while direct loopback /healthz remains reachable (REQ-112)
    const { baseUrl: blockedUrl } = await startServer({
      allowedClientCidrs: ['10.99.0.0/16'],
    });
    expect((await fetch(`${blockedUrl}/healthz`)).status).toBe(200);
    const forbidden = await fetch(`${blockedUrl}/mcp`, {
      method: 'POST',
      headers: { authorization: `Bearer ${BEARER}`, 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
    });
    expect(forbidden.status).toBe(403);
  });

  it('REQ-009 & REQ-075: enforces exact 1 MiB body limit (pass at 1 MiB, real HTTP 413 at 1 MiB+1) and Host validation', async () => {
    expect(normalizeHostHeader(undefined)).toBe('');
    expect(normalizeHostHeader('[::1]:3000')).toBe('[::1]');
    expect(normalizeHostHeader('[::1')).toBe('');
    expect(normalizeHostHeader('LOCALHOST:8080')).toBe('localhost');
    expect(normalizeRemoteIp(undefined)).toBe('');
    expect(normalizeRemoteIp('::ffff:127.0.0.1')).toBe('127.0.0.1');
    expect(normalizeRemoteIp('10.0.0.5')).toBe('10.0.0.5');

    const { baseUrl, port } = await startServer({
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

    // Exact empty POST -> deterministic 400 Invalid JSON-RPC
    const emptyPost = await rawHttpPost(
      port,
      '/mcp',
      {
        host: `127.0.0.1:${port}`,
        authorization: `Bearer ${BEARER}`,
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      ''
    );
    expect(emptyPost.status).toBe(400);

    // Exact 1 MiB (1_048_576 bytes) MUST pass body-size check (NOT 413!)
    const prefix = '{"jsonrpc":"2.0","id":1,"method":"ping","params":{"p":"';
    const suffix = '"}}';
    const exact1MiB = `${prefix}${'a'.repeat(1_048_576 - prefix.length - suffix.length)}${suffix}`;
    expect(Buffer.byteLength(exact1MiB, 'utf8')).toBe(1_048_576);
    const okAtLimit = await rawHttpPost(
      port,
      '/mcp',
      {
        host: `127.0.0.1:${port}`,
        authorization: `Bearer ${BEARER}`,
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      exact1MiB
    );
    expect(okAtLimit.status).not.toBe(413);

    // Exact 1 MiB + 1 byte (1_048_577 bytes) MUST return real HTTP 413 PAYLOAD_TOO_LARGE (no .catch!)
    const over1MiB = `${prefix}${'a'.repeat(1_048_577 - prefix.length - suffix.length)}${suffix}`;
    expect(Buffer.byteLength(over1MiB, 'utf8')).toBe(1_048_577);
    const tooLarge = await rawHttpPost(
      port,
      '/mcp',
      {
        host: `127.0.0.1:${port}`,
        authorization: `Bearer ${BEARER}`,
        'content-type': 'application/json',
      },
      over1MiB
    );
    expect(tooLarge.status).toBe(413);
    expect(JSON.parse(tooLarge.body)).toEqual({ error: 'PAYLOAD_TOO_LARGE' });

    // Disallowed Host header returns 403 on /mcp (direct loopback /healthz stays 200 per REQ-112)
    const { baseUrl: hostStrictUrl } = await startServer({
      allowedHosts: ['only-internal.corp'],
    });
    expect((await fetch(`${hostStrictUrl}/healthz`)).status).toBe(200);
    const badHost = await fetch(`${hostStrictUrl}/mcp`, {
      method: 'POST',
      headers: { authorization: `Bearer ${BEARER}`, 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/list', params: {} }),
    });
    expect(badHost.status).toBe(403);
  });

  it('REQ-075: closes Slowloris partial-header (408) and idle keep-alive sockets within configured timeouts', async () => {
    const { port } = await startServer({
      allowedClientCidrs: [],
      headersTimeoutMs: 150,
      keepAliveTimeoutMs: 120,
    });

    // Real Slowloris partial-header socket gets HTTP 408 and closes within headersTimeoutMs (150ms)
    const slowlorisResult = await new Promise<{ closed: boolean; response: string }>(
      (resolve, reject) => {
        let received = '';
        const sock = net.connect({ host: '127.0.0.1', port }, () => {
          sock.write('GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: ');
        });
        const guard = setTimeout(() => {
          sock.destroy();
          reject(new Error('Slowloris socket was not closed within timeout'));
        }, 2_000);
        sock.on('data', (chunk: Buffer) => {
          received += chunk.toString('utf8');
        });
        sock.on('close', () => {
          clearTimeout(guard);
          resolve({ closed: true, response: received });
        });
        sock.on('error', () => {
          clearTimeout(guard);
          resolve({ closed: true, response: received });
        });
      }
    );
    expect(slowlorisResult.closed).toBe(true);
    expect(slowlorisResult.response).toContain('408');

    // Real idle keep-alive socket closed by keepAliveTimeoutMs (120ms)
    const keepAliveClosed = await new Promise<boolean>((resolve, reject) => {
      const sock = net.connect({ host: '127.0.0.1', port }, () => {
        sock.write('GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n');
      });
      sock.resume();
      const guard = setTimeout(() => {
        sock.destroy();
        reject(new Error('Keep-alive socket was not closed after idle timeout'));
      }, 2_000);
      sock.on('close', () => {
        clearTimeout(guard);
        resolve(true);
      });
      sock.on('error', () => {
        clearTimeout(guard);
        resolve(true);
      });
    });
    expect(keepAliveClosed).toBe(true);
  });

  it('REQ-075: verifies real IPv6 ::1 CIDR, HTTP tools/call with JWT principal & write-gate denial, and real TLS Semaphore apply', async () => {
    // 1. Real IPv6 ::1 client CIDR matching
    const { baseUrl: ipv6OkUrl } = await startServer(
      {
        allowedClientCidrs: ['::1/128'],
        allowedHosts: ['[::1]', 'localhost'],
      },
      '::1'
    );
    expect((await fetch(`${ipv6OkUrl}/healthz`)).status).toBe(200);

    const { baseUrl: ipv6DenyUrl } = await startServer(
      {
        allowedClientCidrs: ['fd00::/8'],
        allowedHosts: ['[::1]', 'localhost'],
      },
      '::1'
    );
    expect((await fetch(`${ipv6DenyUrl}/healthz`)).status).toBe(200);
    expect(
      (
        await fetch(`${ipv6DenyUrl}/mcp`, {
          method: 'POST',
          headers: { authorization: `Bearer ${BEARER}`, 'content-type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'tools/list', params: {} }),
        })
      ).status
    ).toBe(403);

    // 2. Real HTTP POST /mcp tools/call with signed RS256 JWT principal + write-gate denial + redacted handler error
    const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pubPem = rsa.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const nowSec = Math.floor(Date.now() / 1000);
    const adminJwt = signRs256Jwt(
      {
        iss: 'https://idp.example.com',
        aud: 'mcp-proxmox-rest',
        sub: 'admin@corp',
        mcp_role: 'admin',
        scope: 'proxmox:read proxmox:audit proxmox:mutate',
        exp: nowSec + 300,
      },
      rsa.privateKey
    );

    const { port: jwtPort } = await startServer({
      auth: {
        preloadedJwtPublicKeyPem: pubPem,
        jwtAlg: 'RS256',
        jwtIssuer: 'https://idp.example.com',
        jwtAudience: 'mcp-proxmox-rest',
      },
      serverOptions: {
        toolsetProfile: 'full',
        allowWrites: false,
        handlers: {
          proxmox_get_cluster_health: async () => {
            throw new Error('upstream crashed PVEAPIToken=root@pam!x=secret-leak');
          },
        },
      },
    });

    const writeDenied = await rawHttpPost(
      jwtPort,
      '/mcp',
      {
        host: `127.0.0.1:${jwtPort}`,
        authorization: `Bearer ${adminJwt}`,
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: {
          name: 'proxmox_apply_planned_change',
          arguments: { target_id: 'pve-01', params: { plan_id: 'plan_1' } },
        },
      })
    );
    expect(writeDenied.status).toBe(200);
    expect(writeDenied.body).toContain('WRITES_DISABLED');

    const redactedErr = await rawHttpPost(
      jwtPort,
      '/mcp',
      {
        host: `127.0.0.1:${jwtPort}`,
        authorization: `Bearer ${adminJwt}`,
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'proxmox_get_cluster_health', arguments: {} },
      })
    );
    expect(redactedErr.status).toBe(200);
    expect(redactedErr.body).not.toContain('secret-leak');
    expect(redactedErr.body).toContain('[REDACTED]');

    // 3. Real Semaphore --check -> apply -> single-use replay rejection against a real local TLS server
    const dir = makeTempDir();
    const keyPath = path.join(dir, 'sem-key.pem');
    const certPath = path.join(dir, 'sem-cert.pem');
    execFileSync(
      'openssl',
      [
        'req',
        '-x509',
        '-newkey',
        'rsa:2048',
        '-keyout',
        keyPath,
        '-out',
        certPath,
        '-days',
        '1',
        '-nodes',
        '-subj',
        '/CN=127.0.0.1',
        '-addext',
        'subjectAltName=IP:127.0.0.1',
      ],
      { stdio: 'pipe' }
    );
    let nextTaskId = 500;
    const semSrv = https.createServer(
      { key: fs.readFileSync(keyPath, 'utf8'), cert: fs.readFileSync(certPath, 'utf8') },
      (req, res) => {
        if (req.method === 'GET' && req.url === '/api/project/1/tasks/500') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              id: 500,
              template_id: 10,
              status: 'success',
              dry_run: true,
              end: new Date().toISOString(),
            })
          );
          return;
        }
        if (req.method === 'POST' && req.url === '/api/project/1/tasks') {
          const id = nextTaskId;
          nextTaskId += 1;
          res.writeHead(201, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ id, status: 'waiting' }));
          return;
        }
        res.writeHead(404);
        res.end();
      }
    );
    await new Promise<void>((resolve) => semSrv.listen(0, '127.0.0.1', resolve));
    const semPort = (semSrv.address() as net.AddressInfo).port;
    const dispatcher = new Agent({ connect: { rejectUnauthorized: false } });
    try {
      const semClient = new SemaphoreRestClient({
        baseUrl: `https://127.0.0.1:${semPort}`,
        apiToken: 'FAKE_TEST_ONLY_SEM_TOK',
        projectId: 1,
        allowedTemplateIds: [10],
        fetchFn: (url, init) => undiciFetch(url, { ...init, dispatcher }),
      });
      const checkReceipt = await semClient.dispatchTemplate({ templateId: 10, mode: 'check' });
      expect(checkReceipt.taskId).toBe(500);
      const applyReceipt = await semClient.dispatchTemplate({
        templateId: 10,
        mode: 'apply',
        dryRunTaskId: checkReceipt.taskId,
      });
      expect(applyReceipt.taskId).toBe(501);
      await expect(
        semClient.dispatchTemplate({
          templateId: 10,
          mode: 'apply',
          dryRunTaskId: checkReceipt.taskId,
        })
      ).rejects.toThrow(/already consumed/i);
    } finally {
      await dispatcher.close();
      await new Promise<void>((resolve) => semSrv.close(() => resolve()));
    }
  });
});
