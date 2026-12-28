// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { execFileSync, spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as https from 'node:https';
import type { AddressInfo } from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { parseServeFlags, runCli } from '../src/cli.js';
import { CLI_SUBCOMMANDS, runInitInventory } from '../src/cli/commands.js';
import { parseFleetInventoryContent, type FleetTarget } from '../src/config/inventory.js';
import { TargetCircuitBreaker } from '../src/proxmox/circuitBreaker.js';
import {
  collectLiveCisInput,
  collectLiveFleetSnapshot,
  collectLiveTaskLogs,
  TargetClientPool,
} from '../src/proxmox/liveCollector.js';
import { ProxmoxRestClient, type RestFetchFn } from '../src/proxmox/restClient.js';
import { createSignedRemediationPlan, executeSafeModePlan } from '../src/proxmox/safeMode.js';
import {
  DEFAULT_TASK_TIMEOUT_MS,
  MIN_TASK_TIMEOUT_MS,
  extractNodeFromUpid,
  isWarningExitStatus,
  pollUpidTask,
  resolveTaskTimeoutMs,
} from '../src/proxmox/upidPoller.js';
import { loadRuntimeConfigFromEnv } from '../src/runtime/bootstrap.js';
import { EXIT_CONFIG, EXIT_SUCCESS, ProxmoxSecurityError } from '../src/security/errors.js';
import { assertAllowedNvdUrl } from '../src/security/externalFetch.js';
import { evaluateCisAudit } from '../src/services/cisAudit.js';
import { createSafeNvdFetchFn, parseNvdV2Payload } from '../src/services/cveMatcher.js';
import { PACKAGE_VERSION } from '../src/version.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-proxmox-wavea-'));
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

function createSelfSignedCert(dir: string): { keyPem: string; certPem: string; pin: string } {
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
    {
      encoding: 'utf8',
    }
  );
  const pin = fpRaw.replace(/^.*=/, '').trim();
  return {
    keyPem: fs.readFileSync(keyPath, 'utf8'),
    certPem: fs.readFileSync(certPath, 'utf8'),
    pin,
  };
}

describe('Wave A (REQ-049..REQ-056): Core Functional Fixes', () => {
  it('REQ-049: honours inventory port against a real TLS server even when host omits :port, rejects duplicate IDs & conflicting ports', async () => {
    const dir = makeTempDir();
    const { keyPem, certPem, pin } = createSelfSignedCert(dir);
    let hitCount = 0;
    const srv = https.createServer({ key: keyPem, cert: certPem }, (req, res) => {
      if (req.url === '/api2/json/version') {
        hitCount += 1;
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ data: { version: '8.3.0' } }));
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', () => resolve()));
    const { port } = srv.address() as AddressInfo;

    try {
      const inv = parseFleetInventoryContent(`
targets:
  - id: pve-noport
    kind: pve
    host: https://127.0.0.1
    port: ${port}
    token_id: auditor@pve!ro
    token_secret_env: PVE_SECRET
    tls_fingerprint_sha256: "${pin}"
`);
      const target = inv.targets[0]!;
      const client = new ProxmoxRestClient(target, 'FAKE_TEST_ONLY_SECRET');
      const payload = (await client.getJson('/api2/json/version')) as { data: { version: string } };
      expect(hitCount).toBe(1);
      expect(payload.data.version).toBe('8.3.0');
    } finally {
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    }

    // Reject duplicate IDs
    expect(() =>
      parseFleetInventoryContent(`
targets:
  - id: dup-01
    kind: pve
    host: https://10.10.0.10:8006
    token_id: auditor@pve!ro
    token_secret_env: PVE_SECRET
  - id: dup-01
    kind: pve
    host: https://10.10.0.11:8006
    token_id: auditor@pve!ro
    token_secret_env: PVE_SECRET
`)
    ).toThrow(/duplicate/i);

    // Reject conflicting explicit URL port vs port field
    expect(() =>
      parseFleetInventoryContent(`
targets:
  - id: conflict-01
    kind: pve
    host: https://10.10.0.10:9000
    port: 8006
    token_id: auditor@pve!ro
    token_secret_env: PVE_SECRET
`)
    ).toThrow(/port/i);
  });

  it('REQ-050 & REQ-051: declares packageArguments in server.json and executes via symlinked .bin entrypoint', async () => {
    const srvJson = JSON.parse(fs.readFileSync(path.resolve('server.json'), 'utf8')) as {
      packages: Array<{ packageArguments?: Array<{ value?: string; name?: string }> }>;
    };
    const pkgArgs = srvJson.packages[0]?.packageArguments ?? [];
    expect(pkgArgs.length).toBeGreaterThanOrEqual(2);
    expect(JSON.stringify(pkgArgs)).toContain('serve');
    expect(JSON.stringify(pkgArgs)).toContain('--stdio');

    const distCliPath = fs.existsSync(path.resolve('dist/cli.js'))
      ? path.resolve('dist/cli.js')
      : path.resolve('../../dist/cli.js');
    const dir = makeTempDir();
    const binLink = path.join(dir, 'mcp-proxmox-rest');
    fs.symlinkSync(distCliPath, binLink);
    const out = execFileSync(process.execPath, [binLink, '--version'], { encoding: 'utf8' }).trim();
    expect(out).toBe(PACKAGE_VERSION);

    // Bare non-TTY invocation via symlink starts MCP stdio and responds to JSON-RPC initialize
    const child = spawn(process.execPath, [binLink], { stdio: ['pipe', 'pipe', 'pipe'] });
    const responseLine = await new Promise<string>((resolve, reject) => {
      const timer = setTimeout(() => {
        child.kill('SIGTERM');
        reject(new Error('Timed out waiting for stdio initialize response'));
      }, 5000);
      let buf = '';
      child.stdout.on('data', (chunk: Buffer) => {
        buf += chunk.toString('utf8');
        if (buf.includes('\n')) {
          clearTimeout(timer);
          resolve(buf.split('\n')[0] ?? '');
        }
      });
      child.on('exit', (code) => {
        clearTimeout(timer);
        if (!buf.includes('\n')) {
          reject(new Error(`Child exited early with code ${String(code)}`));
        }
      });
      const initReq = JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'wavea-test', version: '1.0.0' },
        },
      });
      child.stdin.write(`${initReq}\n`);
    });
    child.kill('SIGTERM');
    expect(responseLine).toContain('"result"');
    expect(responseLine).toContain('@sinfallas/mcp-proxmox-rest');
  });

  it('REQ-052: validates --port, lists print-config, requires --force on overwrite, and prevents TTY serve hang', () => {
    expect(CLI_SUBCOMMANDS).toContain('print-config');
    expect(() => parseServeFlags(['--http', '--port', 'not-a-port'])).toThrow(ProxmoxSecurityError);

    const dir = makeTempDir();
    const invFile = path.join(dir, 'proxmox.yaml');
    fs.writeFileSync(invFile, 'existing', { mode: 0o600 });
    let err = '';
    const io = {
      isTTY: true,
      stdout: () => undefined,
      stderr: (c: string) => {
        err += c;
      },
    };
    expect(runInitInventory(['--output', invFile], io)).toBe(EXIT_CONFIG);
    expect(err).toMatch(/exists|--force/i);
    expect(fs.readFileSync(invFile, 'utf8')).toBe('existing');

    expect(runInitInventory(['--output', invFile, '--force'], io)).toBe(EXIT_SUCCESS);
    expect(fs.readFileSync(invFile, 'utf8')).toContain('targets:');

    // Interactive TTY bare 'serve' without --stdio or --http shows help instead of hanging
    let helpOut = '';
    const code = runCli(['serve'], {
      isTTY: true,
      stdout: (c) => {
        helpOut += c;
      },
      stderr: () => undefined,
    });
    expect(code).toBe(EXIT_SUCCESS);
    expect(helpOut).toContain('Usage:');
  });

  it('REQ-053: extracts node from UPID, treats WARNINGS as success, and NEVER rolls back on UPID poll timeout', async () => {
    const target: FleetTarget = {
      id: 'pve-01',
      name: 'PVE 01',
      kind: 'pve',
      host: 'https://10.10.0.10:8006',
      port: 8006,
      tokenId: 'auditor@pve!ro',
      tokenSecretEnv: 'PVE_SECRET',
      allowWrites: true,
      tags: [],
    };
    const seenUrls: string[] = [];
    const fetchFn: RestFetchFn = async (url) => {
      seenUrls.push(url);
      if (url.includes('/status')) {
        return {
          status: 200,
          ok: true,
          text: async () =>
            JSON.stringify({ data: { status: 'stopped', exitstatus: 'WARNINGS: 2' } }),
        };
      }
      return {
        status: 200,
        ok: true,
        text: async () => JSON.stringify({ data: [{ t: 'WARN: thin pool >80%' }] }),
      };
    };
    const client = new ProxmoxRestClient(target, 'tok', { fetchFn });
    const upid = 'UPID:pve-node-3:00001234:00005678:67681234:vzdump:101:root@pam:';
    const pollRes = await pollUpidTask(client, 'wrong-fallback-node', upid, {
      sleepFn: async () => undefined,
    });
    expect(pollRes.node).toBe('pve-node-3');
    expect(pollRes.exitstatus).toBe('WARNINGS: 2');
    expect(seenUrls[0]).toContain('/nodes/pve-node-3/tasks/');

    // Timeout MUST NOT trigger rollback in executeSafeModePlan
    const secret = 'FAKE_TEST_ONLY_SIGNING_SECRET_0123456789ABCDEF';
    const plan = createSignedRemediationPlan(
      {
        targetId: 'pve-01',
        action: 'enable_cluster_firewall',
        resourceId: 'cluster',
        findingIds: ['PVE-SEC-04'],
        tags: [],
      },
      secret,
      1_000
    );
    let rollbackCalled = false;
    const timeoutClient = new ProxmoxRestClient(target, 'tok', {
      fetchFn: async () => ({
        status: 200,
        ok: true,
        text: async () => JSON.stringify({ data: { status: 'running' } }),
      }),
    });
    const receipt = await executeSafeModePlan(
      plan,
      secret,
      { approvalMode: 'auto', nowMs: 1_500 },
      {
        takePreSnapshot: async () => 'snap-1',
        applyMutation: async () => {
          await pollUpidTask(timeoutClient, 'pve-node-3', upid, {
            maxPolls: 2,
            pollIntervalMs: 0,
            sleepFn: async () => undefined,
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
    expect(rollbackCalled).toBe(false);
    expect(receipt.rolledBack).toBe(false);
    expect(receipt.warnings.some((w) => /timeout|running/i.test(w))).toBe(true);
  });

  it('REQ-054: breaker ignores 4xx, serializes HALF_OPEN probe, and liveCisCollector surfaces CIRCUIT_OPEN as FAIL_CLOSED', async () => {
    const target: FleetTarget = {
      id: 'pve-403',
      name: 'PVE 403',
      kind: 'pve',
      host: 'https://10.10.0.10:8006',
      port: 8006,
      tokenId: 'auditor@pve!ro',
      tokenSecretEnv: 'PVE_SECRET',
      allowWrites: false,
      tags: [],
    };
    const client403 = new ProxmoxRestClient(target, 'tok', {
      fetchFn: async () => ({ status: 403, ok: false, text: async () => 'Permission denied' }),
    });
    for (let i = 0; i < 5; i += 1) {
      await expect(client403.getJson('/api2/json/access/acl')).rejects.toThrow(/HTTP 403/);
    }
    expect(client403.getCircuitSnapshot().state).toBe('CLOSED');
    expect(client403.getCircuitSnapshot().consecutiveFailures).toBe(0);

    // HALF_OPEN single-probe gate
    let clock = 1_000;
    const breaker = new TargetCircuitBreaker('pve-half', {
      failureThreshold: 1,
      cooldownMs: 1_000,
      now: () => clock,
    });
    breaker.recordFailure();
    clock = 2_500;
    breaker.assertCanExecute(); // first probe allowed
    expect(() => breaker.assertCanExecute()).toThrow(/CIRCUIT_OPEN|cooldown|probe/i); // second concurrent blocked

    // liveCisCollector marks CIRCUIT_OPEN as forbidden / FAIL_CLOSED
    const openBreaker = new TargetCircuitBreaker('pve-403', {
      failureThreshold: 1,
      cooldownMs: 60_000,
    });
    openBreaker.recordFailure();
    const pool = new TargetClientPool({
      env: { PVE_SECRET: 'tok' },
      clientOptions: { circuitBreaker: openBreaker },
    });
    const cisInput = await collectLiveCisInput(pool.getClient(target), target);
    expect(cisInput.circuitOpenEndpoints?.length ?? 0).toBeGreaterThan(0);
    const evaluated = evaluateCisAudit(cisInput);
    expect(
      evaluated.results.some(
        (r) => r.status === 'FAIL_CLOSED' && r.reason.includes('Circuit breaker OPEN')
      )
    ).toBe(true);
  });

  it('REQ-056: ProxmoxRestClient enforces streaming response cap incrementally via ReadableStream', async () => {
    const target: FleetTarget = {
      id: 'pve-stream',
      name: 'PVE Stream',
      kind: 'pve',
      host: 'https://10.10.0.10:8006',
      port: 8006,
      tokenId: 'auditor@pve!ro',
      tokenSecretEnv: 'PVE_SECRET',
      allowWrites: false,
      tags: [],
    };
    let chunksPulled = 0;
    const hugeStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        chunksPulled += 1;
        controller.enqueue(new Uint8Array(64 * 1024));
        if (chunksPulled > 200) {
          controller.close();
        }
      },
    });
    const client = new ProxmoxRestClient(target, 'tok', {
      fetchFn: async () => ({
        status: 200,
        ok: true,
        body: hugeStream,
        text: async () => {
          throw new Error('Should stream incrementally instead of calling text()');
        },
      }),
    });
    await expect(client.getText('/api2/json/version', 128 * 1024)).rejects.toThrow(/exceeded/i);
    expect(chunksPulled).toBeLessThan(10);
  });

  it('REQ-053 & REQ-055: tests NVD opt-in allowlist/parser, task timeout clamping, exponential backoff, 24h failed tasks & UPID node discovery', async () => {
    expect(resolveTaskTimeoutMs(undefined)).toBe(DEFAULT_TASK_TIMEOUT_MS);
    expect(resolveTaskTimeoutMs('5000')).toBe(MIN_TASK_TIMEOUT_MS);
    expect(() => resolveTaskTimeoutMs('not-a-number')).toThrow(ProxmoxSecurityError);
    expect(resolveTaskTimeoutMs('240000')).toBe(240_000);
    expect(extractNodeFromUpid('not-a-upid')).toBeNull();
    expect(isWarningExitStatus('WARNINGS: 3')).toBe(true);
    expect(isWarningExitStatus('ERROR')).toBe(false);

    // Default runtime config keeps NVD opt-in disabled
    expect(loadRuntimeConfigFromEnv({}).nvdEnabled).toBe(false);
    expect(loadRuntimeConfigFromEnv({ PROXMOX_NVD_ENABLED: 'true' }).nvdEnabled).toBe(true);

    // NVD URL allowlist rejects non-NIST hosts and HTTP
    expect(() => assertAllowedNvdUrl('https://evil.example.com/rest/json/cves/2.0')).toThrow(
      /not allowlisted/i
    );
    expect(() => assertAllowedNvdUrl('http://services.nvd.nist.gov/rest/json/cves/2.0')).toThrow(
      /HTTPS/i
    );
    expect(assertAllowedNvdUrl('https://services.nvd.nist.gov/rest/json/cves/2.0').hostname).toBe(
      'services.nvd.nist.gov'
    );
    expect(() => parseServeFlags(['--http', '--port'])).toThrow(/Invalid --port/i);
    expect(typeof createSafeNvdFetchFn()).toBe('function');

    // NVD v2 payload parser + safeExternalFetch wiring
    const nvdBody = JSON.stringify({
      vulnerabilities: [
        {
          cve: {
            id: 'CVE-2026-1001',
            metrics: { cvssMetricV31: [{ cvssData: { baseSeverity: 'CRITICAL' } }] },
            configurations: [
              {
                nodes: [
                  {
                    cpeMatch: [
                      {
                        vulnerable: true,
                        criteria: 'cpe:2.3:a:proxmox:proxmox_backup_server:*:*:*:*:*:*:*:*',
                        versionEndExcluding: '3.3.0',
                      },
                    ],
                  },
                ],
              },
            ],
            descriptions: [{ lang: 'en', value: 'Proxmox Backup Server issue' }],
          },
        },
        {
          cve: {
            id: 'CVE-2026-1002',
            severity: 'UNKNOWN',
            configurations: [
              {
                nodes: [
                  {
                    cpeMatch: [
                      {
                        vulnerable: true,
                        criteria: 'cpe:2.3:a:proxmox:proxmox_ve:*:*:*:*:*:*:*:*',
                        versionEndExcluding: '8.4.0',
                      },
                    ],
                  },
                ],
              },
            ],
            descriptions: [{ lang: 'en', value: 'Proxmox VE API flaw' }],
          },
        },
        {
          cve: {
            id: 'CVE-2026-1003',
            metrics: { cvssMetricV31: [{ cvssData: { baseSeverity: 'HIGH' } }] },
            configurations: [
              {
                nodes: [
                  {
                    cpeMatch: [
                      {
                        vulnerable: true,
                        criteria: 'cpe:2.3:a:qemu:qemu:*:*:*:*:*:*:*:*',
                        versionEndExcluding: '9.2.0',
                      },
                    ],
                  },
                ],
              },
            ],
            descriptions: [{ lang: 'en', value: 'QEMU device bug' }],
          },
        },
        {
          cve: {
            id: 'CVE-2026-1004',
            metrics: { cvssMetricV30: [{ cvssData: { baseSeverity: 'LOW' } }] },
            configurations: [
              {
                nodes: [
                  {
                    cpeMatch: [
                      {
                        vulnerable: true,
                        criteria: 'cpe:2.3:a:ceph:ceph:*:*:*:*:*:*:*:*',
                        versionEndIncluding: '19.1.0',
                      },
                    ],
                  },
                ],
              },
            ],
            descriptions: [{ lang: 'en', value: 'Ceph monitor bug' }],
          },
        },
        {
          cve: {
            id: 'CVE-2026-9997',
            descriptions: [{ lang: 'en', value: 'Proxmox advisory lacking version range' }],
          },
        },
        {
          cve: {
            id: 'CVE-2026-9999',
            descriptions: [{ lang: 'en', value: 'Unrelated software' }],
          },
        },
        { cve: { id: 'CVE-2026-9998', descriptions: 'not-an-array' } },
        { cve: { id: '', descriptions: [] } },
        { cve: 'not-an-object' },
        null,
      ],
    });
    expect(parseNvdV2Payload('not-json')).toEqual([]);
    expect(parseNvdV2Payload(JSON.stringify({ vulnerabilities: 'nope' }))).toEqual([]);
    const parsed = parseNvdV2Payload(nvdBody);
    expect(parsed.map((p) => `${p.cveId}:${p.component}:${p.severity}`)).toEqual([
      'CVE-2026-1001:proxmox-backup-server:CRITICAL',
      'CVE-2026-1002:pve-manager:MEDIUM',
      'CVE-2026-1003:qemu:HIGH',
      'CVE-2026-1004:ceph:LOW',
    ]);

    const nvdFetch = createSafeNvdFetchFn({
      dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchFn: async () => new Response(nvdBody, { status: 200 }),
    });
    const liveAdvisories = await nvdFetch(
      'https://services.nvd.nist.gov/rest/json/cves/2.0',
      AbortSignal.timeout(5_000)
    );
    expect(liveAdvisories).toHaveLength(4);

    const nvdFailFetch = createSafeNvdFetchFn({
      dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchFn: async () => new Response('err', { status: 503 }),
    });
    expect(
      await nvdFailFetch(
        'https://services.nvd.nist.gov/rest/json/cves/2.0',
        AbortSignal.timeout(5_000)
      )
    ).toEqual([]);

    // Exponential backoff & clock-based timeout in pollUpidTask
    const target: FleetTarget = {
      id: 'pve-backoff',
      name: 'PVE Backoff',
      kind: 'pve',
      host: 'https://10.10.0.10:8006',
      port: 8006,
      tokenId: 'auditor@pve!ro',
      tokenSecretEnv: 'PVE_SECRET',
      allowWrites: false,
      tags: [],
    };
    const sleeps: number[] = [];
    let fakeClock = 0;
    const runningClient = new ProxmoxRestClient(target, 'tok', {
      fetchFn: async () => ({
        status: 200,
        ok: true,
        text: async () => JSON.stringify({ data: { status: 'running' } }),
      }),
    });
    await expect(
      pollUpidTask(runningClient, 'pve1', 'UPID:pve1:1:slow', {
        maxPolls: 5,
        timeoutMs: 3_500,
        nowMs: () => fakeClock,
        sleepFn: async (ms) => {
          sleeps.push(ms);
          fakeClock += ms;
        },
      })
    ).rejects.toThrow(/timed out/i);
    expect(sleeps).toEqual([1000, 2000, 4000]);

    // countFailedTasks ignores WARNINGS and >24h old tasks; collectLiveTaskLogs extracts UPID node or discovers /nodes
    const nowMs = 1_766_000_000_000;
    const oldSec = Math.floor((nowMs - 48 * 3_600_000) / 1000);
    const recentSec = Math.floor((nowMs - 3_600_000) / 1000);
    const snapPool = new TargetClientPool({
      env: { PVE_SECRET: 'tok' },
      clientOptions: {
        fetchFn: async (url) => {
          if (url.endsWith('/cluster/tasks')) {
            return {
              status: 200,
              ok: true,
              text: async () =>
                JSON.stringify({
                  data: [
                    { status: 'OK', endtime: recentSec },
                    { status: 'WARNINGS: 1', endtime: recentSec },
                    { status: 'ERROR: stale', endtime: oldSec },
                    { status: 'ERROR: recent', endtime: recentSec },
                  ],
                }),
            };
          }
          if (url.endsWith('/nodes')) {
            return {
              status: 200,
              ok: true,
              text: async () =>
                JSON.stringify({ data: [{ node: 'discovered-01', status: 'online' }] }),
            };
          }
          return { status: 200, ok: true, text: async () => JSON.stringify({ data: [] }) };
        },
      },
    });
    const snap = await collectLiveFleetSnapshot(snapPool.getClient(target), target, nowMs);
    expect(snap.failedTaskCount).toBe(1);

    const upidLogs = await collectLiveTaskLogs(snapPool.getClient(target), target, {
      upid: 'UPID:upid-node-7:00001:00002:00003:vzdump:101:root@pam:',
    });
    expect(upidLogs.node).toBe('upid-node-7');

    const discoveredLogs = await collectLiveTaskLogs(snapPool.getClient(target), target);
    expect(discoveredLogs.node).toBe('discovered-01');
  });
});
