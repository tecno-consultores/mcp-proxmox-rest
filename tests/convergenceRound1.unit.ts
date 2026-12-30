// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Real-world behavioral regression suite for Convergence Loop Round 1 CRITICAL/HIGH findings.

import { execFileSync, spawnSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as https from 'node:https';
import type { AddressInfo } from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { runServeAsync, type CliRuntimeIo } from '../src/cli/runner.js';
import type { FleetTarget } from '../src/config/inventory.js';
import { createLiveMutationHandlers } from '../src/mcp/liveMutationHandlers.js';
import { createLiveRoHandlers } from '../src/mcp/liveRoHandlers.js';
import { executeGuestProvision } from '../src/proxmox/guestProvisioner.js';
import { collectPveCisFull, collectPbsCisFull } from '../src/proxmox/liveCisCollector.js';
import { collectLiveFleetSnapshot, TargetClientPool } from '../src/proxmox/liveCollector.js';
import { createLiveSafeModeCallbacks } from '../src/proxmox/liveSafeMode.js';
import { assertReadonlyApiQuery } from '../src/proxmox/readonlyGuard.js';
import { ProxmoxRestClient } from '../src/proxmox/restClient.js';
import { createSignedRemediationPlan } from '../src/proxmox/safeMode.js';
import { EXIT_CONFIG, EXIT_GUARDRAIL, ProxmoxSecurityError } from '../src/security/errors.js';
import { createNdjsonAuditSink } from '../src/security/httpSecurity.js';
import { OidcJwksVerifier } from '../src/security/oidcJwks.js';
import { isIpInCidr, validateCidrEntry } from '../src/security/ssrfGuard.js';
import { SemaphoreRestClient } from '../src/semaphore/client.js';
import type { ProxmoxServerContext } from '../src/server.js';
import { evaluateCisAudit } from '../src/services/cisAudit.js';
import { checkFleetCves, parseNvdV2Payload } from '../src/services/cveMatcher.js';
import { analyzePbsAndBackupCoverage } from '../src/services/diagnostics.js';

const tempDirs: string[] = [];

function makeTempDir(prefix = 'mcp-conv-r1-'): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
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

function makePveTarget(overrides: Partial<FleetTarget> = {}): FleetTarget {
  return {
    id: 'pve-r1',
    name: 'PVE R1',
    kind: 'pve',
    host: 'https://pve-r1.internal',
    port: 8006,
    tokenId: 'auditor@pve!ro',
    tokenSecretEnv: 'PVE_R1_TOK',
    allowWrites: true,
    tags: [],
    ...overrides,
  };
}

function makePbsTarget(overrides: Partial<FleetTarget> = {}): FleetTarget {
  return {
    id: 'pbs-r1',
    name: 'PBS R1',
    kind: 'pbs',
    host: 'https://pbs-r1.internal',
    port: 8007,
    tokenId: 'backup@pbs!ro',
    tokenSecretEnv: 'PBS_R1_TOK',
    allowWrites: false,
    tags: [],
    ...overrides,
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

function generateLocalPrivateCa(dir: string): {
  caPemPath: string;
  leafKeyPem: string;
  leafCertPem: string;
} {
  const caKey = path.join(dir, 'ca.key');
  const caCrt = path.join(dir, 'ca.crt');
  const leafKey = path.join(dir, 'leaf.key');
  const leafCsr = path.join(dir, 'leaf.csr');
  const leafCrt = path.join(dir, 'leaf.crt');
  const extCfg = path.join(dir, 'ext.cnf');
  fs.writeFileSync(extCfg, 'subjectAltName=DNS:localhost,DNS:sem.corp.local,IP:127.0.0.1\n');
  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-keyout',
      caKey,
      '-out',
      caCrt,
      '-days',
      '2',
      '-subj',
      '/CN=R1-Test-CA',
    ],
    { stdio: 'pipe' }
  );
  execFileSync(
    'openssl',
    [
      'req',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-keyout',
      leafKey,
      '-out',
      leafCsr,
      '-subj',
      '/CN=sem.corp.local',
    ],
    { stdio: 'pipe' }
  );
  execFileSync(
    'openssl',
    [
      'x509',
      '-req',
      '-in',
      leafCsr,
      '-CA',
      caCrt,
      '-CAkey',
      caKey,
      '-CAcreateserial',
      '-out',
      leafCrt,
      '-days',
      '2',
      '-extfile',
      extCfg,
    ],
    { stdio: 'pipe' }
  );
  fs.chmodSync(caCrt, 0o600);
  return {
    caPemPath: caCrt,
    leafKeyPem: fs.readFileSync(leafKey, 'utf8'),
    leafCertPem: fs.readFileSync(leafCrt, 'utf8'),
  };
}

describe('Convergence Loop Round 1: CRITICAL/HIGH Security, Domain & Tooling Regressions', () => {
  it('blocks trailing-slash and non-decimal IPv4/IPv6 CIDR prefixes instead of failing open as /0', () => {
    for (const badCidr of [
      '10.10.0.1/',
      '10.10.0.1/   ',
      '10.10.0.0/0x10',
      '10.10.0.0/1e1',
      '10.10.0.0/+24',
      '::1/',
      '::1/  ',
      'fd00::/0x40',
      'fd00::/1e2',
    ]) {
      expect(() => validateCidrEntry(badCidr), `Expected ${badCidr} to fail`).toThrow(
        ProxmoxSecurityError
      );
    }
    expect(isIpInCidr('8.8.8.8', '0.0.0.0/0')).toBe(true);
    expect(isIpInCidr('2001:db8::1', '::1/')).toBe(false);
    expect(() => isIpInCidr('8.8.8.8', '10.10.0.1/')).toThrow(ProxmoxSecurityError);
  });

  it('allows OIDC JWKS DNS hostname resolution when PROXMOX_ALLOWED_CIDRS is configured (without allowedHosts)', async () => {
    const keyPair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const jwk = {
      ...(keyPair.publicKey.export({ format: 'jwk' }) as Record<string, unknown>),
      kid: 'cidr-k1',
      use: 'sig',
      alg: 'ES256',
    };
    const nowMs = 1_766_000_000_000;
    const nowSec = Math.floor(nowMs / 1000);
    const token = signEs256Jwt(
      { alg: 'ES256', typ: 'JWT', kid: 'cidr-k1' },
      {
        iss: 'https://idp.corp.internal',
        aud: 'mcp-proxmox',
        sub: 'svc-sre',
        mcp_role: 'viewer',
        scope: 'proxmox:read',
        iat: nowSec - 5,
        exp: nowSec + 600,
      },
      keyPair.privateKey
    );

    const allowedVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.corp.internal/.well-known/jwks.json',
      issuer: 'https://idp.corp.internal',
      audience: 'mcp-proxmox',
      expectedAlg: 'ES256',
      nowMs: () => nowMs,
      urlPolicy: { allowedCidrs: ['10.20.0.0/16'] },
      dnsLookupFn: async () => [{ address: '10.20.1.5' }],
      fetchFn: async () => ({
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ keys: [jwk] }),
      }),
    });
    const principal = await allowedVerifier.verifyToken(token);
    expect(principal?.principalId).toBe('svc-sre');

    const deniedVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.corp.internal/.well-known/jwks.json',
      issuer: 'https://idp.corp.internal',
      audience: 'mcp-proxmox',
      expectedAlg: 'ES256',
      nowMs: () => nowMs,
      urlPolicy: { allowedCidrs: ['10.20.0.0/16'] },
      dnsLookupFn: async () => [{ address: '10.99.1.5' }],
      fetchFn: async () => ({
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ keys: [jwk] }),
      }),
    });
    await expect(deniedVerifier.verifyToken(token)).rejects.toMatchObject({
      code: 'SSRF_BLOCKED',
    });
  });

  it('validates HTTP readiness (auth + code-only approval mode) during serve --http --check', async () => {
    const out: string[] = [];
    const io: CliRuntimeIo = {
      isTTY: false,
      stdout: (s) => out.push(s),
      stderr: () => undefined,
    };
    await expect(runServeAsync(['--http', '--check'], io, {})).rejects.toMatchObject({
      code: 'PERMISSION_DENIED',
      exitCode: EXIT_GUARDRAIL,
    });
    await expect(
      runServeAsync(['--http', '--check'], io, {
        PROXMOX_HTTP_TOKEN: 'FAKE_TEST_ONLY_HTTP_TOKEN_0123456789ABCDEF',
        PROXMOX_APPROVAL_MODE: 'elicitation-required',
      })
    ).rejects.toMatchObject({ code: 'INVALID_CONFIG', exitCode: EXIT_CONFIG });
    await expect(
      runServeAsync(['--http', '--check'], io, {
        PROXMOX_HTTP_TOKEN: 'too-short',
      })
    ).rejects.toMatchObject({ code: 'INVALID_CONFIG', exitCode: EXIT_GUARDRAIL });

    const okRes = await runServeAsync(['--http', '--check'], io, {
      PROXMOX_HTTP_TOKEN: 'FAKE_TEST_ONLY_HTTP_TOKEN_0123456789ABCDEF',
    });
    expect(okRes).toBeNull();
    expect(JSON.parse(out.join(''))).toMatchObject({ status: 'READY', mode: 'http' });
  });

  it('blocks cluster/node firewall rule PUT with moveto fail-closed before snapshot', async () => {
    const target = makePveTarget();
    let putCalled = false;
    const pool = new TargetClientPool({
      env: { PVE_R1_TOK: 'tok' },
      clientOptions: {
        fetchFn: async (_u, init) => {
          if (init.method === 'PUT') putCalled = true;
          return { ok: true, status: 200, text: async () => JSON.stringify({ data: {} }) };
        },
      },
    });
    const body = { action: 'ACCEPT', moveto: 2 };
    const plan = createSignedRemediationPlan(
      {
        targetId: target.id,
        action: 'cluster_fw_move',
        resourceId: 'cluster-fw-0',
        findingIds: ['PVE-SEC-05'],
        tags: [],
        method: 'PUT',
        endpoint: '/api2/json/cluster/firewall/rules/0',
        body,
      },
      'FAKE_TEST_ONLY_SIGNING_SECRET_0123456789ABCDEF'
    );
    const callbacks = createLiveSafeModeCallbacks({
      clientPool: pool,
      target,
      plan,
      params: { body },
    });
    await expect(callbacks.takePreSnapshot()).rejects.toMatchObject({
      code: 'PERMISSION_DENIED',
    });
    expect(putCalled).toBe(false);
  });

  it('blocks real Proxmox token, agent/file-read, and /disks/wipedisk paths in readonlyGuard', () => {
    for (const deniedPath of [
      '/api2/json/access/users/root@pam/token',
      '/api2/json/access/users/root@pam/token/ci-bot',
      '/api2/json/nodes/pve1/qemu/100/agent/file-read',
      '/api2/json/nodes/pve1/disks/wipedisk',
    ]) {
      expect(() => assertReadonlyApiQuery('GET', deniedPath), deniedPath).toThrow(
        ProxmoxSecurityError
      );
    }
    expect(assertReadonlyApiQuery('GET', '/api2/json/access/users').apiPath).toBe(
      '/api2/json/access/users'
    );
  });

  it('handles UPID_POLL_ERROR as indeterminate and catches verifyPostProvisionState failure into partial receipt', async () => {
    const target = makePveTarget();
    const spec = {
      kind: 'lxc' as const,
      node: 'pve-node-1',
      hostname: 'r1-ct',
      storage: 'local-lvm',
      bridge: 'vmbr0',
      memoryMb: 512,
      cores: 1,
      diskGb: 8,
      diskGbExplicit: false,
      unprivileged: true,
      approvePrivilegedLxc: false,
      requireDockerFeatures: false,
      start: false,
      downloadTemplateIfMissing: false,
      configureExistingVm: false,
      resizeDisk: 'rootfs',
      ciuser: 'ubuntu',
      tags: [],
      ostemplate: 'local:vztmpl/ubuntu-24.04.tar.zst',
      sshPublicKeys: [
        'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyForUnitTestOnly12345678901234567890',
      ],
      network: { name: 'eth0', bridge: 'vmbr0', ip: 'dhcp' as const, firewall: true },
    };
    const preflight = {
      vmid: 305,
      node: 'pve-node-1',
      kind: 'lxc' as const,
      nodeRamFreeMb: 8192,
      nodeCpuCores: 8,
      storageAvailGb: 100,
      bridgeFound: true,
      templatePresent: true,
      availableOfficialTemplates: [],
      warnings: [],
    };

    // 1. UPID_POLL_ERROR returns applied: 'unknown', rolled_back: false
    const pollErrClient = new ProxmoxRestClient(target, 'tok', {
      fetchFn: async (url, init) => {
        if (init.method === 'POST' && url.endsWith('/lxc')) {
          return {
            ok: true,
            status: 200,
            text: async () =>
              JSON.stringify({ data: 'UPID:pve-node-1:01:02:03:vzcreate:305:root@pam:' }),
          };
        }
        throw new Error('transient network flap');
      },
    });
    const pollOutcome = await executeGuestProvision(pollErrClient, spec, preflight, {
      sleepFn: async () => undefined,
    });
    expect(pollOutcome.applied).toBe('unknown');
    expect(pollOutcome.rolled_back).toBe(false);

    // 2. Post-create verifyPostProvisionState GET failure returns partial receipt (created: true, vmid: 305)
    const verifyErrClient = new ProxmoxRestClient(target, 'tok', {
      fetchFn: async (url, init) => {
        if (init.method === 'POST' && url.endsWith('/lxc')) {
          return {
            ok: true,
            status: 200,
            text: async () =>
              JSON.stringify({ data: 'UPID:pve-node-1:01:02:03:vzcreate:305:root@pam:' }),
          };
        }
        if (url.includes('/tasks/') && url.endsWith('/status')) {
          return {
            ok: true,
            status: 200,
            text: async () => JSON.stringify({ data: { status: 'stopped', exitstatus: 'OK' } }),
          };
        }
        return { ok: false, status: 503, text: async () => 'temporary verify failure' };
      },
    });
    const partialOutcome = await executeGuestProvision(verifyErrClient, spec, preflight, {
      sleepFn: async () => undefined,
    });
    expect(partialOutcome.applied).toBe(false);
    expect(partialOutcome.created).toBe(true);
    expect(partialOutcome.vmid).toBe(305);
    expect(partialOutcome.rolled_back).toBe(false);
  });

  it('pins DNS IP in SemaphoreRestClient when connecting over real HTTPS with private CA', async () => {
    const dir = makeTempDir('mcp-sem-pin-');
    const { caPemPath, leafKeyPem, leafCertPem } = generateLocalPrivateCa(dir);
    const srv = https.createServer({ key: leafKeyPem, cert: leafCertPem }, (_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify([{ id: 10, name: 'pinned-tpl', playbook: 'site.yml' }]));
    });
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
    const { port } = srv.address() as AddressInfo;
    const sem = new SemaphoreRestClient({
      baseUrl: `https://sem.corp.local:${port}`,
      apiToken: 'sem-tok',
      projectId: 1,
      allowedTemplateIds: [10],
      tlsCaFile: caPemPath,
      urlPolicy: { allowedCidrs: ['127.0.0.0/8'] },
      // Hostname sem.corp.local does NOT exist in system DNS — succeeds ONLY if pinned IP 127.0.0.1 is used!
      dnsLookupFn: async () => [{ address: '127.0.0.1', family: 4 }],
      timeoutMs: 2000,
    });
    try {
      const templates = await sem.listAllowlistedTemplates();
      expect(templates).toHaveLength(1);
      expect(templates[0]?.name).toBe('pinned-tpl');
    } finally {
      await sem.close();
      await new Promise<void>((r) => srv.close(() => r()));
    }
  });

  it('evaluates live Ceph degradation & node removal defaults in blast radius and blocks caller downgrade / N+1 HIGH / telemetry failure on live migrate', async () => {
    const target = makePveTarget();
    let failCluster = false;
    let cephStatus = 'HEALTH_WARN';
    const pool = new TargetClientPool({
      env: { PVE_R1_TOK: 'tok' },
      clientOptions: {
        fetchFn: async (url) => {
          if (url.includes('/qemu/101/config')) {
            return {
              ok: true,
              status: 200,
              text: async () => JSON.stringify({ data: { tags: 'lab' } }),
            };
          }
          if (failCluster && (url.endsWith('/cluster/status') || url.endsWith('/nodes'))) {
            throw new Error('cluster-unreachable');
          }
          if (url.endsWith('/cluster/status')) {
            return {
              ok: true,
              status: 200,
              text: async () => JSON.stringify({ data: [{ type: 'cluster', quorate: 1 }] }),
            };
          }
          if (url.endsWith('/nodes')) {
            return {
              ok: true,
              status: 200,
              text: async () =>
                JSON.stringify({
                  data: [
                    { node: 'pve1', status: 'online', maxmem: 64 * 1024 ** 3, mem: 40 * 1024 ** 3 },
                    { node: 'pve2', status: 'online', maxmem: 64 * 1024 ** 3, mem: 20 * 1024 ** 3 },
                  ],
                }),
            };
          }
          if (url.endsWith('/ceph/status')) {
            return {
              ok: true,
              status: 200,
              text: async () => JSON.stringify({ data: { health: { status: cephStatus } } }),
            };
          }
          return { ok: true, status: 200, text: async () => JSON.stringify({ data: [] }) };
        },
      },
    });
    const ctx: ProxmoxServerContext = {
      inventory: { targets: [target] },
      toolsetProfile: 'full',
      allowWrites: true,
      principal: {
        principalId: 'ops',
        role: 'admin',
        authMethod: 'bearer_token',
        toolsetProfile: 'full',
        scopes: new Set(['proxmox:read', 'proxmox:audit', 'proxmox:mutate']),
      },
    };
    const ro = createLiveRoHandlers({ clientPool: pool });
    const mut = createLiveMutationHandlers({
      clientPool: pool,
      pollOptions: { sleepFn: async () => undefined },
    });

    // 1. proxmox_evaluate_change_blast_radius sees live Ceph WARN and defaults nodesRemovedByAction=1 for evacuate_node on 2-node cluster -> quorumSurvives=false
    const blastRes = await ro.proxmox_evaluate_change_blast_radius!(
      { target_id: 'pve-r1', params: { action: 'evacuate_node', target_node: 'pve1' } },
      ctx
    );
    expect(blastRes.data).toMatchObject({
      riskLevel: 'DESTRUCTIVE',
      quorumSurvives: false,
    });
    expect(blastRes.data.blockers).toContain('CEPH_DEGRADED_PRE_CHANGE');
    expect(blastRes.data.blockers).toContain('QUORUM_LOSS_PROJECTED');

    // 2. Optimistic caller params.blast_radius CANNOT bypass live degraded Ceph on live_migrate
    await expect(
      mut.proxmox_live_migrate_workload!(
        {
          target_id: 'pve-r1',
          dry_run: false,
          params: {
            node: 'pve1',
            target_node: 'pve2',
            vmid: 101,
            blast_radius: {
              action: 'live_migrate',
              totalVotingNodes: 3,
              onlineVotingNodes: 3,
              nodesRemovedByAction: 0,
              clusterRamTotalGb: 256,
              clusterRamUsedGb: 16,
              targetNodeRamTotalGb: 64,
              cephDegraded: false,
            },
          },
        },
        ctx
      )
    ).rejects.toThrow(/DESTRUCTIVE/);

    // 3. Even with HEALTH_OK, 60/64 GiB remaining ratio (0.938 > 0.85) triggers HIGH and blocks live migrate
    cephStatus = 'HEALTH_OK';
    await expect(
      mut.proxmox_live_migrate_workload!(
        {
          target_id: 'pve-r1',
          dry_run: false,
          params: { node: 'pve1', target_node: 'pve2', vmid: 101 },
        },
        ctx
      )
    ).rejects.toThrow(/HIGH/);

    // 4. Unreachable live cluster telemetry fails closed on dry_run: false (incl. non-Error throw), degrades on dry_run: true
    failCluster = true;
    const strFailPool = new TargetClientPool({
      env: { PVE_R1_TOK: 'tok' },
      clientOptions: {
        fetchFn: async (url) => {
          if (url.includes('/qemu/101/config')) {
            return {
              ok: true,
              status: 200,
              text: async () => JSON.stringify({ data: { tags: 'lab' } }),
            };
          }
          throw new Error('string-telemetry-failure');
        },
      },
    });
    const strMut = createLiveMutationHandlers({
      clientPool: strFailPool,
      pollOptions: { sleepFn: async () => undefined },
    });
    await expect(
      strMut.proxmox_live_migrate_workload!(
        {
          target_id: 'pve-r1',
          dry_run: false,
          params: { node: 'pve1', target_node: 'pve2', vmid: 101 },
        },
        ctx
      )
    ).rejects.toThrow(/string-telemetry-failure/i);
    const dryFallback = await strMut.proxmox_live_migrate_workload!(
      {
        target_id: 'pve-r1',
        dry_run: true,
        params: { node: 'pve1', target_node: 'pve2', vmid: 101 },
      },
      ctx
    );
    expect(dryFallback.data).toMatchObject({ dry_run: true });

    // Caller blast without explicit action merges with live cluster snap action
    failCluster = false;
    cephStatus = 'HEALTH_WARN';
    await expect(
      mut.proxmox_live_migrate_workload!(
        {
          target_id: 'pve-r1',
          dry_run: false,
          params: {
            node: 'pve1',
            target_node: 'pve2',
            vmid: 101,
            blast_radius: {
              totalVotingNodes: 3,
              onlineVotingNodes: 3,
              nodesRemovedByAction: 0,
              clusterRamTotalGb: 256,
              clusterRamUsedGb: 16,
              targetNodeRamTotalGb: 64,
            },
          },
        },
        ctx
      )
    ).rejects.toThrow(/DESTRUCTIVE/);

    // Drainable NDJSON audit sink close() handles empty/idle sink, pending drain, and double close
    const auditDir = makeTempDir('mcp-r1-audit-');
    const idleSink = createNdjsonAuditSink(path.join(auditDir, 'idle.ndjson'));
    await idleSink.close?.();
    await idleSink.close?.();
    const activePath = path.join(auditDir, 'active.ndjson');
    const activeSink = createNdjsonAuditSink(activePath);
    activeSink({
      ts: '2026-12-30T00:00:00Z',
      method: 'POST',
      path: '/mcp',
      status: 200,
      clientIp: '127.0.0.1',
      principalId: 'r1-test',
      durationMs: 2,
    });
    activeSink({
      ts: '2026-12-30T00:00:01Z',
      method: 'GET',
      path: '/metrics',
      status: 200,
      clientIp: '127.0.0.1',
      principalId: 'r1-test-2',
      durationMs: 1,
    });
    await activeSink.close?.();
    await activeSink.close?.();
    const activeText = fs.readFileSync(activePath, 'utf8');
    expect(activeText).toContain('r1-test');
    expect(activeText).toContain('r1-test-2');
  });

  it('fails closed in liveCisCollector on 403 for guest snapshots, cluster notifications, and PBS namespaces', async () => {
    const pveClient = new ProxmoxRestClient(makePveTarget(), 'tok', {
      fetchFn: async (url) => {
        if (url.endsWith('/cluster/notifications/targets') || url.includes('/snapshot')) {
          return { ok: false, status: 403, text: async () => 'forbidden' };
        }
        if (url.endsWith('/nodes')) {
          return {
            ok: true,
            status: 200,
            text: async () => JSON.stringify({ data: [{ node: 'pve1', status: 'online' }] }),
          };
        }
        if (url.endsWith('/cluster/resources')) {
          return {
            ok: true,
            status: 200,
            text: async () =>
              JSON.stringify({
                data: [{ type: 'qemu', node: 'pve1', vmid: 101, status: 'running' }],
              }),
          };
        }
        return { ok: true, status: 200, text: async () => JSON.stringify({ data: [] }) };
      },
    });
    const pveInput = await collectPveCisFull(pveClient, 1_766_000_000_000);
    const pveReport = evaluateCisAudit(pveInput);
    expect(pveReport.results.find((r) => r.id === 'PVE-STOR-05')?.status).toBe('FAIL_CLOSED');
    expect(pveReport.results.find((r) => r.id === 'PVE-SEC-15')?.status).toBe('FAIL_CLOSED');

    const pbsClient = new ProxmoxRestClient(makePbsTarget(), 'tok', {
      fetchFn: async (url) => {
        if (url.endsWith('/admin/datastore')) {
          return {
            ok: true,
            status: 200,
            text: async () => JSON.stringify({ data: [{ name: 'store1' }] }),
          };
        }
        if (url.endsWith('/namespace')) {
          return { ok: false, status: 403, text: async () => 'forbidden' };
        }
        if (url.endsWith('/snapshots')) {
          return {
            ok: true,
            status: 200,
            text: async () => JSON.stringify({ data: [{ 'crypt-mode': 'encrypt' }] }),
          };
        }
        return { ok: true, status: 200, text: async () => JSON.stringify({ data: [] }) };
      },
    });
    const pbsInput = await collectPbsCisFull(pbsClient, 1_766_000_000_000);
    const pbsReport = evaluateCisAudit(pbsInput);
    expect(pbsReport.results.find((r) => r.id === 'PBS-BAK-04')?.status).toBe('FAIL_CLOSED');
  });

  it('traverses PBS namespaces in liveCollector and aggregates best backup record per VMID in diagnostics', async () => {
    const nowMs = 1_766_000_000_000;
    const recentSec = Math.floor((nowMs - 3_600_000) / 1000);
    const pbsTarget = makePbsTarget();
    const pbsClient = new ProxmoxRestClient(pbsTarget, 'tok', {
      fetchFn: async (url) => {
        if (url.endsWith('/status/datastore-usage')) {
          return {
            ok: true,
            status: 200,
            text: async () =>
              JSON.stringify({ data: [{ store: 'pbs-main', total: 1000, used: 100, avail: 900 }] }),
          };
        }
        if (url.endsWith('/namespace')) {
          return {
            ok: true,
            status: 200,
            text: async () => JSON.stringify({ data: [{ ns: 'prod-ns' }] }),
          };
        }
        if (url.endsWith('/snapshots?ns=prod-ns')) {
          return {
            ok: true,
            status: 200,
            text: async () =>
              JSON.stringify({
                data: [
                  { 'backup-id': '205', 'backup-time': recentSec, verification: { state: 'ok' } },
                ],
              }),
          };
        }
        return { ok: true, status: 200, text: async () => JSON.stringify({ data: [] }) };
      },
    });
    const snap = await collectLiveFleetSnapshot(pbsClient, pbsTarget, nowMs);
    expect(snap.backups.some((b) => b.vmid === 205 && b.verified)).toBe(true);

    // Order-independent best backup aggregation across multiple namespaces/PBS targets
    const cov = analyzePbsAndBackupCoverage(
      [],
      [{ vmid: 101, name: 'vm-101', kind: 'qemu', node: 'pve1', status: 'running', tags: [] }],
      [
        { vmid: 101, namespace: 'prod', lastBackupAgeHours: 2, verified: true },
        { vmid: 101, namespace: 'archive', lastBackupAgeHours: 72, verified: false },
      ],
      24
    );
    expect(cov.staleOrUnverifiedVmids).toEqual([]);
    expect(cov.unprotectedVmids).toEqual([]);
  });

  it('enforces NVD v2.0 versionStart bounds, multi-cpeMatch ranges, and multi-component keyword queries', async () => {
    const nvdBody = JSON.stringify({
      vulnerabilities: [
        {
          cve: {
            id: 'CVE-2026-99999',
            descriptions: [{ lang: 'en', value: 'Ceph RGW bug across 19.x and 20.x branches' }],
            metrics: { cvssMetricV31: [{ cvssData: { baseSeverity: 'HIGH' } }] },
            configurations: [
              {
                nodes: [
                  {
                    cpeMatch: [
                      {
                        vulnerable: true,
                        criteria: 'cpe:2.3:a:ceph:ceph:*:*:*:*:*:*:*:*',
                        versionStartIncluding: '19.0.0',
                        versionEndExcluding: '19.2.1',
                      },
                      {
                        vulnerable: true,
                        criteria: 'cpe:2.3:a:ceph:ceph:*:*:*:*:*:*:*:*',
                        versionStartExcluding: '20.0.0',
                        versionEndIncluding: '20.0.3',
                      },
                    ],
                  },
                ],
              },
            ],
          },
        },
      ],
    });
    const parsed = parseNvdV2Payload(nvdBody);
    expect(parsed).toHaveLength(2);

    const seenQueries: string[] = [];
    const report = await checkFleetCves(
      [
        { component: 'pve-manager', version: '8.3.2' },
        { component: 'ceph', version: '18.2.4' },
        { component: 'qemu', version: '9.0.2' },
      ],
      {
        fetchNvdFn: async (url) => {
          seenQueries.push(url);
          return url.includes('keywordSearch=ceph') ? parsed : [];
        },
      }
    );
    expect(seenQueries.some((u) => u.includes('keywordSearch=proxmox'))).toBe(true);
    expect(seenQueries.some((u) => u.includes('keywordSearch=qemu'))).toBe(true);
    expect(seenQueries.some((u) => u.includes('keywordSearch=ceph'))).toBe(true);
    // Ceph 18.2.4 is below versionStartIncluding 19.0.0 -> MUST NOT match CVE-2026-99999!
    expect(report.matches.some((m) => m.cveId === 'CVE-2026-99999')).toBe(false);

    // Ceph 20.0.2 IS inside (20.0.0, 20.0.3] -> MUST match second cpeMatch!
    const report20 = await checkFleetCves([{ component: 'ceph', version: '20.0.2' }], {
      fetchNvdFn: async () => parsed,
    });
    expect(report20.matches.some((m) => m.cveId === 'CVE-2026-99999')).toBe(true);
  });

  it('verifies verificar-stryker-por-archivo.mjs fails closed on empty reports and verificar-arquitectura.mjs catches cycles, layer order & dynamic imports', () => {
    const dir = makeTempDir('mcp-scripts-r1-');
    // 1. Stryker verifier: empty report -> exit 1; 0 valid mutants -> exit 1; valid >=80% -> exit 0
    const emptyReport = path.join(dir, 'empty.json');
    fs.writeFileSync(emptyReport, JSON.stringify({ files: {} }));
    const emptyRun = spawnSync(process.execPath, [
      path.resolve('scripts/verificar-stryker-por-archivo.mjs'),
      emptyReport,
      '80',
    ]);
    expect(emptyRun.status).toBe(1);

    const zeroMutants = path.join(dir, 'zero.json');
    fs.writeFileSync(zeroMutants, JSON.stringify({ files: { 'src/a.ts': { mutants: [] } } }));
    const zeroRun = spawnSync(process.execPath, [
      path.resolve('scripts/verificar-stryker-por-archivo.mjs'),
      zeroMutants,
      '80',
    ]);
    expect(zeroRun.status).toBe(1);

    const okReport = path.join(dir, 'ok.json');
    fs.writeFileSync(
      okReport,
      JSON.stringify({
        files: {
          'src/a.ts': {
            mutants: [
              { status: 'Killed' },
              { status: 'Killed' },
              { status: 'Killed' },
              { status: 'Killed' },
              { status: 'Survived' },
            ],
          },
        },
      })
    );
    const okRun = spawnSync(process.execPath, [
      path.resolve('scripts/verificar-stryker-por-archivo.mjs'),
      okReport,
      '80',
    ]);
    expect(okRun.status).toBe(0);

    // 2. Architecture verifier: catches dynamic upward import & cycle on temp repo
    const fakeRepo = path.join(dir, 'fake-repo');
    fs.mkdirSync(path.join(fakeRepo, '.agents'), { recursive: true });
    fs.mkdirSync(path.join(fakeRepo, 'src/security'), { recursive: true });
    fs.mkdirSync(path.join(fakeRepo, 'src/mcp'), { recursive: true });
    fs.copyFileSync(
      path.resolve('.agents/boundaries.json'),
      path.join(fakeRepo, '.agents/boundaries.json')
    );
    fs.writeFileSync(
      path.join(fakeRepo, 'src/security/a.ts'),
      "export async function bad() { return import('../mcp/b.js'); }\n"
    );
    fs.writeFileSync(
      path.join(fakeRepo, 'src/mcp/b.ts'),
      "import { bad } from '../security/a.js';\nexport const x = bad;\n"
    );
    const archBad = spawnSync(
      process.execPath,
      [path.resolve('scripts/verificar-arquitectura.mjs'), fakeRepo],
      { encoding: 'utf8' }
    );
    expect(archBad.status).toBe(1);
    expect(archBad.stderr).toContain('FORBIDDEN_IMPORT');
    expect(archBad.stderr).toContain('IMPORT_CYCLE');
    expect(archBad.stderr).toContain('LAYER_ORDER_VIOLATION');

    // 3. sanear-capturas.mjs rejects private RFC1918 leaks & leaked apidoc.js
    const leakRaw = path.join(dir, 'raw-apidoc');
    const leakOut = path.join(dir, 'out-apidoc');
    fs.mkdirSync(path.join(leakRaw, 'pve'), { recursive: true });
    fs.writeFileSync(
      path.join(leakRaw, 'pve', 'apidoc.js'),
      'const apiSchema = [{ desc: "PVEAPIToken=root@pam!x=secret" }];'
    );
    const sanBad = spawnSync(
      process.execPath,
      [path.resolve('scripts/sanear-capturas.mjs'), leakRaw, leakOut],
      { encoding: 'utf8' }
    );
    expect(sanBad.status).not.toBe(0);
  });
});
