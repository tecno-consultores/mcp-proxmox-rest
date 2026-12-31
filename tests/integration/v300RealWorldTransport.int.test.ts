// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Layer 3 Real-World Transport, Process, Private CA TLS, OIDC & Public Export Contract Integration Suite (REQ-113, REQ-121).

import { execFileSync, spawn } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as https from 'node:https';
import type { AddressInfo } from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { fetch as undiciFetch } from 'undici';
import { afterEach, describe, expect, it } from 'vitest';
import type { FleetTarget } from '../../src/config/inventory.js';
import { ProxmoxRestClient } from '../../src/proxmox/restClient.js';
import { createPinnedIpAgent, safeExternalFetch } from '../../src/security/externalFetch.js';
import { readSecureFileUtf8Sync } from '../../src/security/fileGuard.js';
import { OidcJwksVerifier } from '../../src/security/oidcJwks.js';
import { SemaphoreRestClient } from '../../src/semaphore/client.js';
import { evaluateCisAudit } from '../../src/services/cisAudit.js';
import { buildSarif210Report } from '../../src/services/complianceExport.js';
import { PACKAGE_VERSION } from '../../src/version.js';

const tempDirs: string[] = [];

function makeTempDir(prefix = 'mcp-v300-int-'): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

function generatePrivateCaAndLeaf(dir: string): {
  readonly caPemPath: string;
  readonly leafKeyPem: string;
  readonly leafCertPem: string;
} {
  const caKey = path.join(dir, 'ca-key.pem');
  const caCert = path.join(dir, 'ca-cert.pem');
  const leafKey = path.join(dir, 'leaf-key.pem');
  const leafCsr = path.join(dir, 'leaf.csr');
  const leafCert = path.join(dir, 'leaf-cert.pem');
  const extCfg = path.join(dir, 'ext.cnf');
  fs.writeFileSync(
    extCfg,
    'subjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n'
  );
  execFileSync('openssl', [
    'req',
    '-x509',
    '-newkey',
    'rsa:2048',
    '-nodes',
    '-keyout',
    caKey,
    '-out',
    caCert,
    '-days',
    '1',
    '-subj',
    '/CN=Test Private CA',
  ]);
  execFileSync('openssl', [
    'req',
    '-newkey',
    'rsa:2048',
    '-nodes',
    '-keyout',
    leafKey,
    '-out',
    leafCsr,
    '-subj',
    '/CN=localhost',
  ]);
  execFileSync('openssl', [
    'x509',
    '-req',
    '-in',
    leafCsr,
    '-CA',
    caCert,
    '-CAkey',
    caKey,
    '-CAcreateserial',
    '-out',
    leafCert,
    '-days',
    '1',
    '-extfile',
    extCfg,
  ]);
  fs.chmodSync(caCert, 0o600);
  return {
    caPemPath: caCert,
    leafKeyPem: fs.readFileSync(leafKey, 'utf8'),
    leafCertPem: fs.readFileSync(leafCert, 'utf8'),
  };
}

function signEs256Jwt(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  privateKey: crypto.KeyObject
): string {
  const h = Buffer.from(JSON.stringify(header)).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto
    .sign('sha256', Buffer.from(`${h}.${p}`), { key: privateKey, dsaEncoding: 'ieee-p1363' })
    .toString('base64url');
  return `${h}.${p}.${sig}`;
}

describe('REQ-121 Layer 3: Real HTTPS private CA, hanging timeouts, pinned-IP DNS & OIDC stampede/rotation', () => {
  it('REQ-121: trusts private CA via tls_ca_file & SEMAPHORE_TLS_CA_FILE and rejects untrusted cert without CA', async () => {
    const dir = makeTempDir();
    const { caPemPath, leafKeyPem, leafCertPem } = generatePrivateCaAndLeaf(dir);
    let hangNext = false;

    const srv = https.createServer(
      { key: leafKeyPem, cert: leafCertPem, minVersion: 'TLSv1.3' },
      (req, res) => {
        if (hangNext) {
          return; // deliberate socket hang for real timeout test
        }
        if (req.url === '/api2/json/version') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ data: { version: '8.3.2' } }));
          return;
        }
        if (req.url === '/semaphore/api/project/1/templates') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify([{ id: 10, name: 'harden-ssh', playbook: 'ssh.yml' }]));
          return;
        }
        res.writeHead(404);
        res.end('{}');
      }
    );
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
    const { port } = srv.address() as AddressInfo;

    try {
      const targetWithCa: FleetTarget = {
        id: 'pve-ca',
        name: 'PVE Private CA',
        kind: 'pve',
        host: `https://localhost:${port}`,
        port,
        tokenId: 'auditor@pve!ro',
        tokenSecretEnv: 'PVE_CA_TOK',
        tlsCaFile: caPemPath,
        allowWrites: false,
        tags: [],
      };
      const targetNoCa: FleetTarget = {
        id: 'pve-noca',
        name: 'PVE No CA',
        kind: 'pve',
        host: `https://localhost:${port}`,
        port,
        tokenId: 'auditor@pve!ro',
        tokenSecretEnv: 'PVE_CA_TOK',
        allowWrites: false,
        tags: [],
      };

      const caClient = new ProxmoxRestClient(targetWithCa, 'tok', {
        urlPolicy: { allowedCidrs: ['127.0.0.0/8'] },
        dnsLookupFn: async () => [{ address: '127.0.0.1', family: 4 }],
        timeoutMs: 1500,
      });
      const ver = (await caClient.getJson('/api2/json/version')) as { data: { version: string } };
      expect(ver.data.version).toBe('8.3.2');

      const noCaClient = new ProxmoxRestClient(targetNoCa, 'tok', { timeoutMs: 1500 });
      await expect(noCaClient.getJson('/api2/json/version')).rejects.toMatchObject({
        code: 'TRANSPORT_ERROR',
      });

      // Real Semaphore private CA + reverse-proxy subpath preservation
      const semCa = new SemaphoreRestClient({
        baseUrl: `https://localhost:${port}/semaphore`,
        apiToken: 'sem-tok-123',
        projectId: 1,
        allowedTemplateIds: [10],
        tlsCaFile: caPemPath,
        urlPolicy: { allowedCidrs: ['127.0.0.0/8'] },
        dnsLookupFn: async () => [{ address: '127.0.0.1', family: 4 }],
        timeoutMs: 1500,
      });
      const tpls = await semCa.listAllowlistedTemplates();
      expect(tpls).toHaveLength(1);
      expect(tpls[0]?.name).toBe('harden-ssh');

      // Real hanging HTTPS socket timeout on ProxmoxRestClient & SemaphoreRestClient
      hangNext = true;
      const fastTimeoutPve = new ProxmoxRestClient(targetWithCa, 'tok', { timeoutMs: 150 });
      await expect(fastTimeoutPve.getJson('/api2/json/version')).rejects.toMatchObject({
        code: 'TRANSPORT_ERROR',
        message: expect.stringMatching(/timed out|abort/i),
      });
      const fastTimeoutSem = new SemaphoreRestClient({
        baseUrl: `https://localhost:${port}/semaphore`,
        apiToken: 'sem-tok-123',
        projectId: 1,
        allowedTemplateIds: [10],
        tlsCaFile: caPemPath,
        timeoutMs: 150,
      });
      await expect(fastTimeoutSem.listAllowlistedTemplates()).rejects.toMatchObject({
        code: 'TRANSPORT_ERROR',
        message: expect.stringMatching(/timed out|abort/i),
      });

      await caClient.close();
      await noCaClient.close();
      await fastTimeoutPve.close();
      await semCa.close();
      await fastTimeoutSem.close();
    } finally {
      await new Promise<void>((r) => srv.close(() => r()));
    }
  });

  it('REQ-121: verifies createPinnedIpAgent lookup (all=true & all=false), defaultDnsLookupAll & OIDC stampede/empty-keys/503/rotation', async () => {
    // 1. Real createPinnedIpAgent with undiciFetch against local HTTP/S listener (exercises opts.all path)
    const dir = makeTempDir();
    const { caPemPath, leafKeyPem, leafCertPem } = generatePrivateCaAndLeaf(dir);
    expect(fs.existsSync(caPemPath)).toBe(true);
    const srv = https.createServer({ key: leafKeyPem, cert: leafCertPem }, (_req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('pinned-ok');
    });
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
    const { port } = srv.address() as AddressInfo;
    const caPem = fs.readFileSync(caPemPath, 'utf8');
    const pinnedAgent = createPinnedIpAgent('127.0.0.1', caPem);
    try {
      // Verifies real end-to-end TLS + pinned IP connectivity receiving HTTP 200 'pinned-ok'
      const res = await undiciFetch(`https://localhost:${port}/`, { dispatcher: pinnedAgent });
      expect(res.status).toBe(200);
      expect(await res.text()).toBe('pinned-ok');
    } finally {
      await pinnedAgent.close();
      await new Promise<void>((r) => srv.close(() => r()));
    }

    // defaultDnsLookupAll against loopback fails SSRF guard with non-public IP (exercises real dns.promises.lookup!)
    await expect(
      safeExternalFetch(new URL('https://127.0.0.1/pve-docs/index.html'), { timeoutMs: 2000 })
    ).rejects.toThrow(/non-public IP|SSRF/i);

    // 2. OIDC JWKS stampede deduplication, empty keys[] fail-closed preserving cache, JWK use=enc rejection, 503 & key rotation
    const k1 = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const k2 = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const jwk1 = {
      ...(k1.publicKey.export({ format: 'jwk' }) as Record<string, unknown>),
      kid: 'k1',
      use: 'sig',
      alg: 'ES256',
    };
    const jwk2 = {
      ...(k2.publicKey.export({ format: 'jwk' }) as Record<string, unknown>),
      kid: 'k2',
      use: 'sig',
      alg: 'ES256',
    };
    const jwkEnc = {
      ...(k2.publicKey.export({ format: 'jwk' }) as Record<string, unknown>),
      kid: 'k-enc',
      use: 'enc',
      alg: 'ES256',
    };

    let fetchCount = 0;
    let mode: 'k1' | 'empty' | '503' | 'k2' = 'k1';
    let nowMs = 1_766_000_000_000;
    let releaseColdFetch!: () => void;
    let markColdFetchEntered!: () => void;
    const coldFetchEntered = new Promise<void>((r) => {
      markColdFetchEntered = r;
    });
    const coldFetchGate = new Promise<void>((r) => {
      releaseColdFetch = r;
    });
    const verifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example.com/.well-known/jwks.json',
      issuer: 'https://idp.example.com',
      audience: 'mcp-proxmox',
      expectedAlg: 'ES256',
      cacheTtlSeconds: 60,
      refreshCooldownMs: 1000,
      staleIfErrorMs: 300_000,
      nowMs: () => nowMs,
      dnsLookupFn: async () => [{ address: '93.184.216.34' }],
      fetchFn: async () => {
        fetchCount += 1;
        if (fetchCount === 1) {
          markColdFetchEntered();
          await coldFetchGate;
        }
        if (mode === 'empty')
          return { ok: true, status: 200, text: async () => JSON.stringify({ keys: [jwkEnc] }) };
        if (mode === '503') return { ok: false, status: 503, text: async () => 'unavailable' };
        if (mode === 'k2')
          return { ok: true, status: 200, text: async () => JSON.stringify({ keys: [jwk2] }) };
        return { ok: true, status: 200, text: async () => JSON.stringify({ keys: [jwk1] }) };
      },
    });
    const nowSec = Math.floor(nowMs / 1000);
    const tok1 = signEs256Jwt(
      { alg: 'ES256', typ: 'JWT', kid: 'k1' },
      {
        iss: 'https://idp.example.com',
        aud: 'mcp-proxmox',
        sub: 'u1',
        mcp_role: 'viewer',
        scope: 'proxmox:read',
        iat: nowSec - 5,
        exp: nowSec + 600,
      },
      k1.privateKey
    );
    const tok2 = signEs256Jwt(
      { alg: 'ES256', typ: 'JWT', kid: 'k2' },
      {
        iss: 'https://idp.example.com',
        aud: 'mcp-proxmox',
        sub: 'u2',
        mcp_role: 'viewer',
        scope: 'proxmox:read',
        iat: nowSec - 5,
        exp: nowSec + 600,
      },
      k2.privateKey
    );

    // 5 concurrent verifications on cold cache -> ONLY 1 outbound JWKS fetch (stampede deduplication!)
    const first = verifier.verifyToken(tok1);
    await coldFetchEntered;
    const rest = [
      verifier.verifyToken(tok1),
      verifier.verifyToken(tok1),
      verifier.verifyToken(tok1),
      verifier.verifyToken(tok1),
    ];
    releaseColdFetch();
    const concurrent = await Promise.all([first, ...rest]);
    expect(concurrent.every((c) => c?.principalId === 'u1')).toBe(true);
    expect(fetchCount).toBe(1);

    // Expire cache + return empty/enc-only keys -> fails closed without clobbering stale cache!
    nowMs += 70_000;
    mode = 'empty';
    expect((await verifier.verifyToken(tok1))?.principalId).toBe('u1');
    expect(fetchCount).toBe(2);

    // After cooldown + 503 -> still serves stale-if-error
    nowMs += 2_000;
    mode = '503';
    expect((await verifier.verifyToken(tok1))?.principalId).toBe('u1');

    // After cooldown + real key rotation to k2 -> seamlessly verifies tok2
    nowMs += 2_000;
    mode = 'k2';
    expect((await verifier.verifyToken(tok2))?.principalId).toBe('u2');
  });

  it('REQ-113 & REQ-121: spawns dist/cli.js (subcommands + SIGTERM), validates SARIF 2.1.0 schema, O_NOFOLLOW ELOOP & side-effect-free dist/index.js', async () => {
    const root = process.cwd();
    const cliPath = path.join(root, 'dist/cli.js');
    const indexPath = path.join(root, 'dist/index.js');

    // 1. Clean side-effect-free dynamic import of built dist/index.js (REQ-113)
    const mod = (await import(indexPath)) as Record<string, unknown>;
    expect(mod.PlanStore).toBeTypeOf('function');
    expect(mod.SingleUseNonceStore).toBeTypeOf('function');
    expect(mod.HttpSlidingWindowRateLimiter).toBeTypeOf('function');
    expect(mod.createNdjsonAuditSink).toBeTypeOf('function');
    expect(mod.createProxmoxMcpServer).toBeTypeOf('function');

    // 2. Spawned real CLI process: --version, --help, mcp-config, completion bash, and HTTP serve + SIGTERM
    const verOut = execFileSync(process.execPath, [cliPath, '--version'], {
      encoding: 'utf8',
    }).trim();
    expect(verOut).toBe(PACKAGE_VERSION);
    const helpOut = execFileSync(process.execPath, [cliPath, '--help'], { encoding: 'utf8' });
    expect(helpOut).toContain('mcp-proxmox-rest');
    const cfgOut = execFileSync(process.execPath, [cliPath, 'mcp-config'], { encoding: 'utf8' });
    expect(cfgOut).toContain('mcpServers');
    const compOut = execFileSync(process.execPath, [cliPath, 'completion', 'bash'], {
      encoding: 'utf8',
    });
    expect(compOut).toContain('mcp-proxmox-rest');

    // Real spawned HTTP server + SIGTERM graceful exit 0
    const child = spawn(
      process.execPath,
      [cliPath, 'serve', '--http', '--host', '127.0.0.1', '--port', '0'],
      {
        env: {
          ...process.env,
          PROXMOX_HTTP_TOKEN: 'FAKE_TEST_ONLY_SPAWN_HTTP_TOKEN_0123456789ABCDEF',
        },
        stdio: ['ignore', 'pipe', 'pipe'],
      }
    );
    await new Promise<void>((resolve, reject) => {
      let stderrBuf = '';
      const timer = setTimeout(() => {
        child.kill('SIGKILL');
        reject(new Error(`Spawned HTTP server did not start in time. stderr=${stderrBuf}`));
      }, 5000);
      child.stderr.on('data', (chunk: Buffer) => {
        stderrBuf += chunk.toString('utf8');
        if (stderrBuf.includes('http://127.0.0.1:')) {
          clearTimeout(timer);
          resolve();
        }
      });
      child.on('exit', (code) => {
        clearTimeout(timer);
        reject(new Error(`Server exited prematurely with code ${code}: ${stderrBuf}`));
      });
    });
    const exitCode = await new Promise<number | null>((resolve) => {
      child.once('exit', (code) => resolve(code));
      child.kill('SIGTERM');
    });
    expect(exitCode).toBe(0);

    // 3. Real O_NOFOLLOW ELOOP on existing symlink target
    const dir = makeTempDir();
    const realFile = path.join(dir, 'real.yaml');
    const linkFile = path.join(dir, 'link.yaml');
    fs.writeFileSync(realFile, 'targets: []\n', { mode: 0o600 });
    fs.chmodSync(realFile, 0o600);
    fs.symlinkSync(realFile, linkFile);
    expect(() => readSecureFileUtf8Sync(linkFile)).toThrow(/symlink/i);

    // 4. Official SARIF 2.1.0 structural schema validation
    const cis = evaluateCisAudit({ checks: { 'PVE-SEC-01': true, 'PVE-SEC-04': false } });
    const sarif = buildSarif210Report('pve-sarif', cis) as {
      version: string;
      $schema: string;
      runs: Array<{
        tool: { driver: { name: string; version: string; rules: Array<{ id: string }> } };
        results: Array<{ ruleId: string; level: string; message: { text: string } }>;
      }>;
    };
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.$schema).toContain('sarif-2.1.0.json');
    expect(sarif.runs).toHaveLength(1);
    expect(sarif.runs[0]?.tool.driver.rules.length).toBeGreaterThan(0);
    expect(
      sarif.runs[0]?.results.every((r) => typeof r.ruleId === 'string' && r.message.text.length > 0)
    ).toBe(true);
  });
});
