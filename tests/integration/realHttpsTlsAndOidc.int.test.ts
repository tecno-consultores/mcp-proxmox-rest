// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { execFileSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as https from 'node:https';
import type { AddressInfo } from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  HttpSlidingWindowRateLimiter,
  createNdjsonAuditSink,
} from '../../src/security/httpSecurity.js';
import { OidcJwksVerifier } from '../../src/security/oidcJwks.js';
import { createRuntimeSecurityState } from '../../src/runtime/securityState.js';
import {
  ProxmoxRestClient,
  createStreamableHttpServer,
  startMcpRuntime,
  type FleetTarget,
  type RuntimeConfig,
} from '../../src/index.js';
import { Agent, fetch as undiciFetch } from 'undici';

const tempDirs: string[] = [];
function makeTmpDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-proxmox-tls-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

function generateSelfSignedCert(dir: string): {
  readonly keyPem: string;
  readonly certPem: string;
  readonly sha256Hex: string;
} {
  const keyPath = path.join(dir, 'server.key');
  const certPath = path.join(dir, 'server.crt');
  execFileSync('openssl', [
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
    'subjectAltName=IP:127.0.0.1,DNS:localhost',
  ]);
  const keyPem = fs.readFileSync(keyPath, 'utf8');
  const certPem = fs.readFileSync(certPath, 'utf8');
  const x509 = new crypto.X509Certificate(certPem);
  const sha256Hex = x509.fingerprint256.replaceAll(':', '').toLowerCase();
  return { keyPem, certPem, sha256Hex };
}

function signEs256Jwt(
  payload: Record<string, unknown>,
  privateKey: crypto.KeyObject,
  kid: string
): string {
  const h = Buffer.from(JSON.stringify({ alg: 'ES256', typ: 'JWT', kid })).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const input = `${h}.${p}`;
  const sig = crypto.sign('sha256', Buffer.from(input), {
    key: privateKey,
    dsaEncoding: 'ieee-p1363',
  });
  return `${input}.${sig.toString('base64url')}`;
}

describe('REQ-045 REQ-046 Real HTTPS TLS 1.3 + Real OIDC JWKS Cache + Streamable HTTP Hardening (Anti-Silo, Zero fetchFn Mocks)', () => {
  it('communicates over real TLS 1.3 with SHA-256 cert pinning, caches OIDC JWKS once across 3 requests, logs 0600 NDJSON and enforces 415/429', async () => {
    const dir = makeTmpDir();
    const { keyPem, certPem, sha256Hex } = generateSelfSignedCert(dir);
    const ecPair = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const ecJwk = { ...ecPair.publicKey.export({ format: 'jwk' }), kid: 'live-ec-1' };

    let jwksHits = 0;
    const mockServer = https.createServer({ key: keyPem, cert: certPem }, (req, res) => {
      if (req.url === '/.well-known/jwks.json') {
        jwksHits += 1;
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ keys: [ecJwk] }));
        return;
      }
      if (req.url === '/api2/json/version') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ data: { version: '8.3.2', release: '8.3' } }));
        return;
      }
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'not-found' }));
    });
    await new Promise<void>((resolve) => mockServer.listen(0, '127.0.0.1', resolve));
    const mockPort = (mockServer.address() as AddressInfo).port;

    const pinnedDispatcher = new Agent({
      connect: { ca: certPem, rejectUnauthorized: true },
    });

    try {
      // 1. Real ProxmoxRestClient over real TLS 1.3 with SHA-256 fingerprint pin (ZERO fetchFn mocks)
      const liveTarget: FleetTarget = {
        id: 'pve-live-tls',
        name: 'Real TLS PVE',
        kind: 'pve',
        host: `https://127.0.0.1:${mockPort}`,
        port: mockPort,
        tokenId: 'mcp@pve!live',
        tokenSecretEnv: 'FAKE_TEST_ONLY_PVE_SECRET',
        allowWrites: false,
        tlsFingerprintSha256: sha256Hex,
        tags: ['lab'],
      };
      const liveClient = new ProxmoxRestClient(liveTarget, 'FAKE_TEST_ONLY_PVE_SECRET');
      const ver = (await liveClient.getJson('/api2/json/version')) as { data: { version: string } };
      expect(ver.data.version).toBe('8.3.2');

      // Wrong TLS pin MUST fail closed over real TLS socket
      const wrongPinClient = new ProxmoxRestClient(
        { ...liveTarget, tlsFingerprintSha256: 'f'.repeat(64) },
        'FAKE_TEST_ONLY_PVE_SECRET'
      );
      await expect(wrongPinClient.getJson('/api2/json/version')).rejects.toThrow();

      // 2. Real startMcpRuntime({ mode: 'http' }) with singleton OidcJwksVerifier hitting real TLS JWKS
      const nowSec = Math.floor(Date.now() / 1000);
      const token = signEs256Jwt(
        {
          iss: 'https://127.0.0.1',
          aud: 'mcp-proxmox-rest',
          sub: 'sre@live',
          mcp_role: 'secops',
          scope: 'proxmox:read proxmox:audit',
          exp: nowSec + 300,
        },
        ecPair.privateKey,
        'live-ec-1'
      );
      const jwksVerifier = new OidcJwksVerifier({
        jwksUrl: `https://127.0.0.1:${mockPort}/.well-known/jwks.json`,
        issuer: 'https://127.0.0.1',
        audience: 'mcp-proxmox-rest',
        expectedAlg: 'ES256',
        urlPolicy: { allowedHosts: ['127.0.0.1'] },
        fetchFn: (url, init) =>
          undiciFetch(url, {
            method: 'GET',
            redirect: 'error',
            signal: init.signal,
            dispatcher: pinnedDispatcher,
          }),
      });
      const auditPath = path.join(dir, 'runtime-audit.ndjson');
      const securityState = createRuntimeSecurityState({
        httpAuth: { oidcJwksVerifier: jwksVerifier },
        auditLogFile: auditPath,
        rateLimit: { maxRequests: 10, windowMs: 60_000 },
      });
      const runtimeConfig: RuntimeConfig = {
        inventory: { targets: [liveTarget] },
        toolsetProfile: 'sre-ro',
        allowWrites: false,
        approvalMode: 'code-only',
        offline: false,
        planSigningSecret: 'FAKE_TEST_ONLY_PROXMOX_SIGNING_SECRET_32CHARS',
        httpHost: '127.0.0.1',
        httpPort: 0,
        httpAuth: { oidcJwksVerifier: jwksVerifier },
      };
      const runtime = await startMcpRuntime({
        mode: 'http',
        config: runtimeConfig,
        deps: { securityState, env: { FAKE_TEST_ONLY_PVE_SECRET: 'FAKE_TEST_ONLY_PVE_SECRET' } },
      });

      try {
        // Real /healthz probe
        const healthRes = await fetch(`http://127.0.0.1:${runtime.port}/healthz`);
        expect(healthRes.status).toBe(200);

        // 3 authenticated /metrics calls MUST trigger only 1 remote JWKS fetch (proves SEG-05 cache fix)
        for (let i = 0; i < 3; i += 1) {
          const mRes = await fetch(`http://127.0.0.1:${runtime.port}/metrics`, {
            headers: { Authorization: `Bearer ${token}` },
          });
          expect(mRes.status).toBe(200);
        }
        expect(jwksHits).toBe(1);

        // POST /mcp with wrong Content-Type MUST return 415
        const badCt = await fetch(`http://127.0.0.1:${runtime.port}/mcp`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'text/plain' },
          body: '{}',
        });
        expect(badCt.status).toBe(415);

        // Audit file exists with 0600 permissions and logged principal
        expect(fs.statSync(auditPath).mode & 0o777).toBe(0o600);
        expect(fs.readFileSync(auditPath, 'utf8')).toContain('sre@live');
      } finally {
        await runtime.close();
      }

      // 3. Dedicated rate-limit (429) & Slowloris timeout configuration check
      const loggedErrors: string[] = [];
      const tinyServer = createStreamableHttpServer({
        auth: { bearerToken: 'FAKE_TEST_ONLY_BEARER_TOKEN_0123456789ABCDEF' },
        rateLimiter: new HttpSlidingWindowRateLimiter({ maxRequests: 1, windowMs: 60_000 }),
        auditSink: createNdjsonAuditSink(path.join(dir, 'tiny-audit.ndjson')),
        errorLogger: (msg) => loggedErrors.push(msg),
      });
      expect(tinyServer.headersTimeout).toBe(10_000);
      expect(tinyServer.requestTimeout).toBe(30_000);
      await new Promise<void>((resolve) => tinyServer.listen(0, '127.0.0.1', resolve));
      const tinyPort = (tinyServer.address() as AddressInfo).port;
      try {
        // /healthz is exempt from rate-limiting (REQ-068); non-health routes enforce 429
        const h1 = await fetch(`http://127.0.0.1:${tinyPort}/healthz`);
        const h2 = await fetch(`http://127.0.0.1:${tinyPort}/healthz`);
        expect(h1.status).toBe(200);
        expect(h2.status).toBe(200);

        const r1 = await fetch(`http://127.0.0.1:${tinyPort}/metrics`);
        const r2 = await fetch(`http://127.0.0.1:${tinyPort}/metrics`);
        expect(r1.status).toBe(401);
        expect(r2.status).toBe(429);
        expect(loggedErrors).toHaveLength(0);
      } finally {
        await new Promise<void>((resolve) => tinyServer.close(() => resolve()));
      }
    } finally {
      await pinnedDispatcher.close();
      await new Promise<void>((resolve) => mockServer.close(() => resolve()));
    }
  });
});
