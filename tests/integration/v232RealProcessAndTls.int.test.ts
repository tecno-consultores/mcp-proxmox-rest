// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { execFile, execFileSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as https from 'node:https';
import type { AddressInfo } from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { promisify } from 'node:util';
import { Agent, fetch as undiciFetch } from 'undici';
import { afterEach, describe, expect, it } from 'vitest';
import { buildPinnedTlsConnectOptions } from '../../src/proxmox/restClient.js';
import { EXIT_GUARDRAIL } from '../../src/security/errors.js';

const execFileAsync = promisify(execFile);
const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function createSelfSignedCert(
  cn: string,
  san: string
): {
  readonly keyPem: string;
  readonly certPem: string;
  readonly fingerprint256: string;
} {
  const dir = makeTempDir('mcp-pve-cert-');
  const keyPath = path.join(dir, 'key.pem');
  const certPath = path.join(dir, 'cert.pem');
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
      `/CN=${cn}`,
      '-addext',
      `subjectAltName=${san}`,
    ],
    { stdio: 'pipe' }
  );
  const keyPem = fs.readFileSync(keyPath, 'utf8');
  const certPem = fs.readFileSync(certPath, 'utf8');
  const x509 = new crypto.X509Certificate(certPem);
  return { keyPem, certPem, fingerprint256: x509.fingerprint256 };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('REQ-098, REQ-100 & REQ-105: Real HTTPS TLS, spawned CLI & script execution integration', () => {
  it('REQ-098: unpinned TLS connect options reject a real HTTPS server with mismatched CN/SAN (CWE-297)', async () => {
    const unpinned = buildPinnedTlsConnectOptions();
    expect(unpinned.minVersion).toBe('TLSv1.2');
    expect(unpinned.rejectUnauthorized).toBe(true);
    expect(unpinned.checkServerIdentity).toBeUndefined();

    const cert = createSelfSignedCert('wrong-host.invalid', 'DNS:wrong-host.invalid');
    const server = https.createServer({ key: cert.keyPem, cert: cert.certPem }, (_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ data: { version: '8.3.1' } }));
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address() as AddressInfo;

    const dispatcher = new Agent({
      connect: {
        ...unpinned,
        ca: cert.certPem,
      },
    });
    try {
      await expect(
        undiciFetch(`https://127.0.0.1:${port}/api2/json/version`, { dispatcher })
      ).rejects.toThrow();
    } finally {
      await dispatcher.close();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('REQ-100: rejects cleartext secret CLI flags on spawned doctor --live and export-compliance', () => {
    const cliEntry = path.resolve('dist/cli.js');
    for (const argv of [
      [cliEntry, 'doctor', '--live', '--password=leak'],
      [cliEntry, 'export-compliance', '--output-dir', '/tmp/unused', '--token-secret', 'leak'],
    ]) {
      let exitStatus = 0;
      let stderrText = '';
      try {
        execFileSync(process.execPath, argv, { encoding: 'utf8', stdio: 'pipe' });
      } catch (err) {
        const e = err as { status?: number; stderr?: string };
        exitStatus = e.status ?? 0;
        stderrText = e.stderr ?? '';
      }
      expect(exitStatus).toBe(EXIT_GUARDRAIL);
      expect(stderrText).toMatch(/forbidden/i);
    }
  });

  it('REQ-105: capturar-fixtures-worker enforces real post-connect TLS pinning and PBS colon auth header', async () => {
    const cert = createSelfSignedCert('localhost', 'IP:127.0.0.1,DNS:localhost');
    const seenAuthHeaders: string[] = [];
    const server = https.createServer({ key: cert.keyPem, cert: cert.certPem }, (req, res) => {
      seenAuthHeaders.push(String(req.headers.authorization ?? ''));
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ data: [] }));
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address() as AddressInfo;

    const workDir = makeTempDir('mcp-cap-worker-');
    const tokenPath = path.join(workDir, 'pbs.token');
    const outDir = path.join(workDir, 'out');
    fs.mkdirSync(outDir, { mode: 0o700 });
    fs.writeFileSync(tokenPath, 'auditor@pbs!ro:my-pbs-secret\n', { mode: 0o600 });

    const workerScript = path.resolve('scripts/capturar-fixtures-worker.mjs');
    try {
      await expect(
        execFileAsync(process.execPath, [workerScript], {
          encoding: 'utf8',
          env: {
            ...process.env,
            CAPTURE_KIND: 'pbs',
            CAPTURE_BASE_URL: `https://127.0.0.1:${port}`,
            CAPTURE_FINGERPRINT: '00'.repeat(32),
            CAPTURE_TOKEN_FILE: tokenPath,
            CAPTURE_OUT_DIR: outDir,
          },
        })
      ).rejects.toThrow(/fingerprint mismatch/i);
      expect(seenAuthHeaders).toHaveLength(0);

      const okOut = await execFileAsync(process.execPath, [workerScript], {
        encoding: 'utf8',
        env: {
          ...process.env,
          CAPTURE_KIND: 'pbs',
          CAPTURE_BASE_URL: `https://127.0.0.1:${port}`,
          CAPTURE_FINGERPRINT: cert.fingerprint256,
          CAPTURE_TOKEN_FILE: tokenPath,
          CAPTURE_OUT_DIR: outDir,
        },
      });
      expect(JSON.parse(okOut.stdout).kind).toBe('pbs');
      expect(seenAuthHeaders.length).toBeGreaterThan(0);
      expect(seenAuthHeaders[0]).toBe('PBSAPIToken=auditor@pbs!ro:my-pbs-secret');
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('REQ-105: sanear-capturas redacts firstname/lastname PII & token names, and Docker/env hygiene files are hardened', () => {
    const tmpDir = makeTempDir('mcp-san-p0-');
    const rawDir = path.join(tmpDir, 'raw');
    const outDir = path.join(tmpDir, 'out');
    fs.mkdirSync(path.join(rawDir, 'pve'), { recursive: true });
    fs.writeFileSync(
      path.join(rawDir, 'pve', 'users.json'),
      JSON.stringify({
        path: '/api2/json/access/users?full=1',
        status: 200,
        body: {
          data: [
            {
              userid: 'jdoe@pve!prod-secret-token',
              firstname: 'AliceRealName',
              lastname: 'SmithRealSurname',
            },
          ],
        },
      })
    );
    execFileSync(process.execPath, [path.resolve('scripts/sanear-capturas.mjs'), rawDir, outDir], {
      encoding: 'utf8',
      stdio: 'pipe',
    });
    const sanitized = fs.readFileSync(
      path.join(outDir, 'pve', 'api2__json__access__users__q__full__eq__1.json'),
      'utf8'
    );
    expect(sanitized).not.toContain('AliceRealName');
    expect(sanitized).not.toContain('SmithRealSurname');
    expect(sanitized).not.toContain('prod-secret-token');

    const dockerignore = fs.readFileSync(path.resolve('.dockerignore'), 'utf8');
    expect(dockerignore).toMatch(/^config\/?$/m);
    const composeE2e = fs.readFileSync(path.resolve('docker-compose.e2e.yml'), 'utf8');
    expect(composeE2e).toContain('env_file: !override []');
    const envExample = fs.readFileSync(path.resolve('.env.example'), 'utf8');
    expect(envExample).not.toMatch(/^PROXMOX_HTTP_TOKEN=REPLACE_/m);
  });
});
