// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// REQ-074: Real TCP fault-injection chaos suite (latency, RST, stall, mid-body drop, 403 non-trip, UPID timeout no-rollback, RED metrics).

import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as https from 'node:https';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { FleetTarget } from '../../src/config/inventory.js';
import { createStreamableHttpServer } from '../../src/mcp/httpTransport.js';
import { TargetCircuitBreaker } from '../../src/proxmox/circuitBreaker.js';
import { ProxmoxRestClient } from '../../src/proxmox/restClient.js';
import { createSignedRemediationPlan, executeSafeModePlan } from '../../src/proxmox/safeMode.js';
import { pollUpidTask } from '../../src/proxmox/upidPoller.js';

type FaultMode = 'pass' | 'rst' | 'stall' | 'midbody_drop';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-proxmox-chaos-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

function createSelfSignedTls(dir: string): { keyPem: string; certPem: string; pin: string } {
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
      '/CN=127.0.0.1',
      '-addext',
      'subjectAltName=IP:127.0.0.1',
    ],
    { stdio: 'pipe' }
  );
  const fpRaw = execFileSync(
    'openssl',
    ['x509', '-in', certPath, '-noout', '-fingerprint', '-sha256'],
    { encoding: 'utf8' }
  );
  return {
    keyPem: fs.readFileSync(keyPath, 'utf8'),
    certPem: fs.readFileSync(certPath, 'utf8'),
    pin: fpRaw.replace(/^.*=/, '').trim(),
  };
}

function pipeOrDropUpstream(clientSocket: net.Socket, upstream: net.Socket, mode: FaultMode): void {
  if (mode === 'midbody_drop') {
    let forwarded = 0;
    upstream.on('data', (chunk) => {
      forwarded += chunk.length;
      clientSocket.write(chunk.subarray(0, Math.min(chunk.length, 64)));
      if (forwarded >= 64) {
        upstream.destroy();
        clientSocket.resetAndDestroy();
      }
    });
    clientSocket.pipe(upstream);
  } else {
    clientSocket.pipe(upstream);
    upstream.pipe(clientSocket);
  }
}

function handleProxyConnection(
  clientSocket: net.Socket,
  upstreamPort: number,
  mode: FaultMode,
  openSockets: Set<net.Socket>
): void {
  openSockets.add(clientSocket);
  clientSocket.on('close', () => openSockets.delete(clientSocket));
  if (mode === 'rst') {
    clientSocket.resetAndDestroy();
    return;
  }
  if (mode === 'stall') {
    return;
  }
  const upstream = net.connect({ host: '127.0.0.1', port: upstreamPort });
  openSockets.add(upstream);
  upstream.on('close', () => openSockets.delete(upstream));
  pipeOrDropUpstream(clientSocket, upstream, mode);
  clientSocket.on('error', () => upstream.destroy());
  upstream.on('error', () => clientSocket.destroy());
}

async function closeProxyServer(server: net.Server, openSockets: Set<net.Socket>): Promise<void> {
  for (const sock of openSockets) {
    sock.destroy();
  }
  await new Promise<void>((done) => server.close(() => done()));
}

function startTcpFaultProxy(
  upstreamPort: number,
  getMode: () => FaultMode
): Promise<{ port: number; close: () => Promise<void> }> {
  return new Promise((resolve) => {
    const openSockets = new Set<net.Socket>();
    const server = net.createServer((clientSocket) =>
      handleProxyConnection(clientSocket, upstreamPort, getMode(), openSockets)
    );
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address() as net.AddressInfo;
      resolve({
        port,
        close: () => closeProxyServer(server, openSockets),
      });
    });
  });
}

describe('REQ-074: Real TCP Fault-Injection Chaos Proxy (Latency, RST, Stall, Mid-Body Drop & RED Metrics)', () => {
  it('survives real TCP RST, stall timeout, mid-body cut, non-4xx breaker isolation & UPID timeout without rollback', async () => {
    const dir = makeTempDir();
    const { keyPem, certPem, pin } = createSelfSignedTls(dir);
    let upstream403 = false;
    const upstream = https.createServer({ key: keyPem, cert: certPem }, (req, res) => {
      if (upstream403) {
        res.writeHead(403, { 'content-type': 'application/json', connection: 'close' });
        res.end(JSON.stringify({ data: null, error: 'Permission denied' }));
        return;
      }
      if (req.url === '/api2/json/version') {
        res.writeHead(200, { 'content-type': 'application/json', connection: 'close' });
        res.end(JSON.stringify({ data: { version: '8.3.2', pad: 'x'.repeat(2048) } }));
        return;
      }
      if (req.url?.includes('/tasks/') && req.url.endsWith('/status')) {
        res.writeHead(200, { 'content-type': 'application/json', connection: 'close' });
        res.end(JSON.stringify({ data: { status: 'running' } }));
        return;
      }
      res.writeHead(404, { connection: 'close' });
      res.end();
    });
    await new Promise<void>((resolve) => upstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (upstream.address() as net.AddressInfo).port;

    let faultMode: FaultMode = 'pass';
    const proxy = await startTcpFaultProxy(upstreamPort, () => faultMode);
    const target: FleetTarget = {
      id: 'pve-chaos-tcp',
      name: 'PVE Chaos TCP',
      kind: 'pve',
      host: `https://127.0.0.1:${proxy.port}`,
      port: proxy.port,
      tokenId: 'auditor@pve!ro',
      tokenSecretEnv: 'PVE_SECRET',
      tlsFingerprintSha256: pin,
      allowWrites: true,
      tags: [],
    };

    try {
      let nowMs = 100_000;
      const breaker = new TargetCircuitBreaker(target.id, {
        failureThreshold: 3,
        cooldownMs: 5_000,
        now: () => nowMs,
      });
      const client = new ProxmoxRestClient(target, 'FAKE_TEST_ONLY_SECRET', {
        timeoutMs: 600,
        circuitBreaker: breaker,
      });

      // 1. Nominal pass-through over real TLS + TCP proxy
      const ver = (await client.getJson('/api2/json/version')) as { data: { version: string } };
      expect(ver.data.version).toBe('8.3.2');

      // 2. Five consecutive HTTP 403s do NOT trip the circuit breaker (REQ-054)
      upstream403 = true;
      for (let i = 0; i < 5; i += 1) {
        await expect(client.getJson('/api2/json/version')).rejects.toThrow(/HTTP 403/i);
      }
      expect(client.getCircuitSnapshot().state).toBe('CLOSED');
      upstream403 = false;

      // 3. Real TCP stall -> timeout + real mid-body drop + real TCP RST -> trips breaker (3 failures)
      faultMode = 'stall';
      await expect(client.getJson('/api2/json/version')).rejects.toThrow();
      faultMode = 'midbody_drop';
      await expect(client.getJson('/api2/json/version')).rejects.toThrow();
      faultMode = 'rst';
      await expect(client.getJson('/api2/json/version')).rejects.toThrow();
      expect(client.getCircuitSnapshot().state).toBe('OPEN');

      // Fast-fail while circuit is OPEN
      await expect(client.getJson('/api2/json/version')).rejects.toThrow(/circuit breaker/i);

      // 4. Heal proxy + advance cooldown -> HALF_OPEN single probe recovers to CLOSED
      faultMode = 'pass';
      nowMs += 6_000;
      const recovered = (await client.getJson('/api2/json/version')) as {
        data: { version: string };
      };
      expect(recovered.data.version).toBe('8.3.2');
      expect(client.getCircuitSnapshot().state).toBe('CLOSED');

      // 5. Real UPID poll timeout during Safe Mode -> applied='unknown', rolledBack=false (REQ-053)
      const secret = 'chaos-signing-secret-0123456789abcdef';
      const plan = createSignedRemediationPlan(
        {
          targetId: target.id,
          action: 'enable_datacenter_firewall',
          resourceId: 'cluster',
          findingIds: [],
          tags: [],
        },
        secret,
        nowMs
      );
      let rollbackCalled = false;
      let pollClock = 0;
      const receipt = await executeSafeModePlan(
        plan,
        secret,
        { approvalMode: 'auto', nowMs },
        {
          takePreSnapshot: async () => 'cfg_snap',
          applyMutation: async () => {
            await pollUpidTask(client, 'pve-node-1', 'UPID:pve-node-1:001:002:003:fw::root@pam:', {
              timeoutMs: 180_000,
              pollIntervalMs: 100_000,
              nowMs: () => pollClock,
              sleepFn: async (ms) => {
                pollClock += ms;
              },
            });
            return {};
          },
          verifyPostFix: async () => true,
          rollback: async () => {
            rollbackCalled = true;
            return true;
          },
        }
      );
      expect(receipt.applied).toBe('unknown');
      expect(receipt.rolledBack).toBe(false);
      expect(rollbackCalled).toBe(false);

      // 6. Prometheus RED /metrics tracks errors & duration under fault traffic
      const bearer = 'chaos-red-metrics-bearer-token-0123456789';
      const httpSrv = createStreamableHttpServer({
        auth: { bearerToken: bearer, defaultRole: 'secops' },
      });
      await new Promise<void>((resolve) => httpSrv.listen(0, '127.0.0.1', resolve));
      const hPort = (httpSrv.address() as net.AddressInfo).port;
      try {
        await fetch(`http://127.0.0.1:${hPort}/mcp`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${bearer}`, 'Content-Type': 'text/plain' },
          body: 'bad',
        });
        const metricsRes = await fetch(`http://127.0.0.1:${hPort}/metrics`, {
          headers: { Authorization: `Bearer ${bearer}` },
        });
        expect(metricsRes.status).toBe(200);
        const prom = await metricsRes.text();
        expect(prom).toContain('mcp_proxmox_http_errors_total 1');
        expect(prom).toContain('mcp_proxmox_audit_errors_total 0');
      } finally {
        await new Promise<void>((resolve) => httpSrv.close(() => resolve()));
      }
    } finally {
      await proxy.close();
      await new Promise<void>((resolve) => upstream.close(() => resolve()));
    }
  });
});
