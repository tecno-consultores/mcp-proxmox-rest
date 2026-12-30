// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { runDoctor, runDoctorAsync, runExportComplianceAsync } from '../src/cli/commands.js';
import {
  parseFleetInventoryContent,
  type FleetInventory,
  type FleetTarget,
} from '../src/config/inventory.js';
import { createStreamableHttpServer } from '../src/mcp/httpTransport.js';
import {
  TargetClientPool,
  collectLiveCisInput,
  collectLiveComponents,
  collectLiveFleetSnapshot,
  correlateInventoryPbsSnapshots,
} from '../src/proxmox/liveCollector.js';
import { createLiveSafeModeCallbacks } from '../src/proxmox/liveSafeMode.js';
import { ProxmoxRestClient, buildAuthHeader, type RestFetchFn } from '../src/proxmox/restClient.js';
import { createSignedRemediationPlan } from '../src/proxmox/safeMode.js';
import {
  createFullRuntimeHandlers,
  loadRuntimeConfigFromEnv,
  startMcpRuntime,
} from '../src/runtime/bootstrap.js';
import {
  EXIT_CONFIG,
  EXIT_GUARDRAIL,
  EXIT_SUCCESS,
  EXIT_TRANSPORT,
} from '../src/security/errors.js';
import { extractJwtHeaderKid } from '../src/security/jwtVerifier.js';
import { OidcJwksVerifier } from '../src/security/oidcJwks.js';
import { authenticateHttpRequestAsync } from '../src/security/rbac.js';
import { evaluateCisAudit } from '../src/services/cisAudit.js';
import {
  CURATED_SEMAPHORE_PLAYBOOKS,
  generateRemediationBundle,
  selectCuratedPlaybooks,
} from '../src/services/remediationExport.js';
import { PACKAGE_VERSION } from '../src/version.js';
import {
  createPbsReplayFetch as createSanitizedPbs32Fetch,
  createPveReplayFetch as createSanitizedPve83Fetch,
} from './fixtures/replayFetch.js';

const RSA_PAIR = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const EC_PAIR = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const RSA_JWK = {
  ...(RSA_PAIR.publicKey.export({ format: 'jwk' }) as Record<string, unknown>),
  kid: 'rsa-1',
};
const EC_JWK = {
  ...(EC_PAIR.publicKey.export({ format: 'jwk' }) as Record<string, unknown>),
  kid: 'ec-1',
};

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-proxmox-v110-'));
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

function signJwt(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  privateKey: crypto.KeyObject,
  alg: 'RS256' | 'ES256'
): string {
  const h = Buffer.from(JSON.stringify(header)).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const input = `${h}.${p}`;
  const sig =
    alg === 'ES256'
      ? crypto.sign('sha256', Buffer.from(input), { key: privateKey, dsaEncoding: 'ieee-p1363' })
      : crypto.sign('sha256', Buffer.from(input), privateKey);
  return `${input}.${sig.toString('base64url')}`;
}

function write0600File(dir: string, name: string, content: string): string {
  const filePath = path.join(dir, name);
  fs.writeFileSync(filePath, content, { mode: 0o600 });
  fs.chmodSync(filePath, 0o600);
  return filePath;
}

function httpPostJson(
  port: number,
  pathname: string,
  headers: Record<string, string>,
  body: Record<string, unknown>
): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const payload = JSON.stringify(body);
    const req = http.request(
      {
        host: '127.0.0.1',
        port,
        path: pathname,
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
          'content-length': Buffer.byteLength(payload),
          ...headers,
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () =>
          resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') })
        );
      }
    );
    req.on('error', reject);
    req.write(payload);
    req.end();
  });
}

const PVE_TARGET: FleetTarget = {
  id: 'pve-01',
  name: 'PVE 01',
  kind: 'pve',
  host: 'https://10.10.0.10:8006',
  port: 8006,
  tokenId: 'ops@pve!rw',
  tokenSecretEnv: 'PVE_01_SECRET',
  allowWrites: true,
  tags: [],
};

const PBS_TARGET: FleetTarget = {
  id: 'pbs-01',
  name: 'PBS 01',
  kind: 'pbs',
  host: 'https://10.10.0.20:8007',
  port: 8007,
  tokenId: 'auditor@pbs!ro',
  tokenSecretEnv: 'PBS_01_SECRET',
  allowWrites: false,
  tags: [],
};

const PDM_TARGET: FleetTarget = {
  id: 'pdm-01',
  name: 'PDM 01',
  kind: 'pdm',
  host: 'https://10.10.0.30:8443',
  port: 8443,
  tokenId: 'auditor@pdm!ro',
  tokenSecretEnv: 'PDM_01_SECRET',
  allowWrites: false,
  tags: [],
};

describe('v1.1.0 Production Runtime (REQ-027..REQ-032)', () => {
  it('REQ-027: wires default live Safe Mode callbacks (curated PUT, guest snapshot+UPID, auto-rollback & fail-closed guards)', async () => {
    const calls: string[] = [];
    let fwEnabled = 0;
    let verifyShouldFail = false;

    const fetchFn: RestFetchFn = async (url, init) => {
      calls.push(`${init.method} ${new URL(url).pathname}`);
      if (url.endsWith('/cluster/firewall/options') && init.method === 'GET') {
        return {
          status: 200,
          ok: true,
          text: async () => JSON.stringify({ data: { enable: verifyShouldFail ? 0 : fwEnabled } }),
        };
      }
      if (url.endsWith('/cluster/firewall/options') && init.method === 'PUT') {
        const parsed = JSON.parse(init.body ?? '{}') as { enable?: number };
        fwEnabled = parsed.enable ?? 0;
        return { status: 200, ok: true, text: async () => JSON.stringify({ data: null }) };
      }
      if (url.includes('/snapshot') && init.method === 'POST') {
        return {
          status: 200,
          ok: true,
          text: async () => JSON.stringify({ data: 'UPID:pve1:001:snap' }),
        };
      }
      if (url.endsWith('/status') && url.includes('/tasks/')) {
        return {
          status: 200,
          ok: true,
          text: async () => JSON.stringify({ data: { status: 'stopped', exitstatus: 'OK' } }),
        };
      }
      if (url.includes('/log')) {
        return { status: 200, ok: true, text: async () => JSON.stringify({ data: [{ t: 'ok' }] }) };
      }
      if (url.endsWith('/nodes/pve1/qemu/101/config')) {
        return { status: 200, ok: true, text: async () => JSON.stringify({ data: { agent: 1 } }) };
      }
      return { status: 200, ok: true, text: async () => JSON.stringify({ data: {} }) };
    };

    const secret = 'signing-secret-v110-test-0123456789';
    const nowMs = 1_766_000_000_000;
    const config = {
      inventory: { targets: [PVE_TARGET, PDM_TARGET] } as FleetInventory,
      toolsetProfile: 'full' as const,
      allowWrites: true,
      approvalMode: 'code-only' as const,
      offline: false,
      planSigningSecret: secret,
      httpHost: '127.0.0.1',
      httpPort: 8787,
    };
    const handlers = createFullRuntimeHandlers(config, {
      env: { PVE_01_SECRET: 'pve-sec', PDM_01_SECRET: 'pdm-sec' },
      clientOptions: { fetchFn },
      pollOptions: { pollIntervalMs: 1, maxPolls: 2, sleepFn: async () => undefined },
      nowMs: () => nowMs,
    });

    const adminPrincipal = {
      principalId: 'admin-v110',
      authMethod: 'bearer_token' as const,
      role: 'admin' as const,
      scopes: new Set([
        'proxmox:read' as const,
        'proxmox:audit' as const,
        'proxmox:mutate' as const,
        'proxmox:semaphore' as const,
      ]),
      toolsetProfile: 'full' as const,
    };
    const ctx = {
      inventory: config.inventory,
      toolsetProfile: 'full' as const,
      allowWrites: true,
      principal: adminPrincipal,
    };

    // 1. Curated action 'enable_datacenter_firewall' executes end-to-end with server-stored PlanStore
    const capturedCodes = new Map<string, string>();
    const origStderr = process.stderr.write.bind(process.stderr);
    process.stderr.write = (chunk: string | Uint8Array): boolean => {
      const m = /Plan (plan_[a-f0-9]+).*approval code: ([A-Z0-9-]+)/.exec(String(chunk));
      if (m) capturedCodes.set(m[1]!, m[2]!);
      return true;
    };

    let planId1 = '';
    try {
      const planRes1 = await handlers.proxmox_plan_remediation!(
        {
          params: {
            targetId: 'pve-01',
            action: 'enable_datacenter_firewall',
            resourceId: 'cluster-fw',
            findingIds: ['PVE-SEC-04'],
            tags: [],
          },
        },
        ctx
      );
      planId1 = String(planRes1.data.plan_id);
      const applyRes = await handlers.proxmox_apply_planned_change!(
        { params: { plan_id: planId1, approval_code: capturedCodes.get(planId1) } },
        ctx
      );
      expect(applyRes.ok).toBe(true);
      expect(applyRes.status).toBe('OK');
      expect(calls).toContain('PUT /api2/json/cluster/firewall/options');

      // 2. Guest VM snapshot + POST mutation + verification failure -> automatic snapshot rollback
      verifyShouldFail = true;
      const guestPlanRes = await handlers.proxmox_plan_remediation!(
        {
          params: {
            targetId: 'pve-01',
            action: 'custom_vm_hardening',
            resourceId: 'vm-101',
            findingIds: ['PVE-SEC-13'],
            tags: [],
            guest: { node: 'pve1', kind: 'qemu', vmid: 101 },
            method: 'POST',
            endpoint: '/api2/json/nodes/pve1/qemu/101/config',
            verify_endpoint: '/api2/json/cluster/firewall/options',
            verify_field: 'enable',
            verify_expected: 1,
            body: { agent: 1 },
          },
        },
        ctx
      );
      const guestPlanId = String(guestPlanRes.data.plan_id);
      const rollbackRes = await handlers.proxmox_apply_planned_change!(
        {
          params: {
            plan_id: guestPlanId,
            approval_code: capturedCodes.get(guestPlanId),
            method: 'POST',
            endpoint: '/api2/json/nodes/pve1/qemu/101/config',
            verify_endpoint: '/api2/json/cluster/firewall/options',
            verify_field: 'enable',
            verify_expected: 1,
            body: { agent: 1 },
          },
        },
        ctx
      );
      expect(rollbackRes.ok).toBe(false);
      expect((rollbackRes.data as { rolledBack: boolean }).rolledBack).toBe(true);
      expect(calls.some((c) => c.includes('/snapshot/pre_') && c.endsWith('/rollback'))).toBe(true);

      // 3. Config PUT rollback when verify fails without VM snapshot (fresh single-use plan)
      fwEnabled = 1;
      const planRes2 = await handlers.proxmox_plan_remediation!(
        {
          params: {
            targetId: 'pve-01',
            action: 'enable_datacenter_firewall',
            resourceId: 'cluster-fw',
            findingIds: ['PVE-SEC-04'],
            tags: [],
          },
        },
        ctx
      );
      const planId2 = String(planRes2.data.plan_id);
      const cfgRollbackRes = await handlers.proxmox_apply_planned_change!(
        { params: { plan_id: planId2, approval_code: capturedCodes.get(planId2) } },
        ctx
      );
      expect(cfgRollbackRes.ok).toBe(false);
      expect((cfgRollbackRes.data as { rolledBack: boolean }).rolledBack).toBe(true);
    } finally {
      process.stderr.write = origStderr;
    }

    // 4. Verify fail-closed guards on createLiveSafeModeCallbacks
    const plan = createSignedRemediationPlan(
      {
        targetId: 'pve-01',
        action: 'enable_datacenter_firewall',
        resourceId: 'cluster-fw',
        findingIds: ['PVE-SEC-04'],
        tags: [],
      },
      secret,
      nowMs
    );
    const guestPlan = createSignedRemediationPlan(
      {
        targetId: 'pve-01',
        action: 'custom_vm_hardening',
        resourceId: 'vm-101',
        findingIds: ['PVE-SEC-13'],
        tags: [],
        guest: { node: 'pve1', kind: 'qemu', vmid: 101 },
        method: 'POST',
        endpoint: '/api2/json/nodes/pve1/qemu/101/config',
        body: { agent: 1 },
      },
      secret,
      nowMs
    );
    const pool = new TargetClientPool({
      env: { PVE_01_SECRET: 'pve-sec', PDM_01_SECRET: 'pdm-sec' },
      clientOptions: { fetchFn },
    });
    const noEndpointPlan = createSignedRemediationPlan(
      {
        targetId: 'pve-01',
        action: 'custom_no_endpoint',
        resourceId: 'vm-101',
        findingIds: ['PVE-SEC-13'],
        tags: [],
      },
      secret,
      nowMs
    );
    expect(() =>
      createLiveSafeModeCallbacks({ target: PDM_TARGET, clientPool: pool, plan, params: {} })
    ).toThrow(/read-only 'pdm'/i);
    expect(() =>
      createLiveSafeModeCallbacks({
        target: PVE_TARGET,
        clientPool: pool,
        plan: noEndpointPlan,
        params: {},
      })
    ).toThrow(/requires an explicit/i);
    expect(() =>
      createLiveSafeModeCallbacks({
        target: PVE_TARGET,
        clientPool: pool,
        plan: guestPlan,
        params: {},
      })
    ).toThrow(/do not match signed plan/i);
    expect(() =>
      createLiveSafeModeCallbacks({
        target: PVE_TARGET,
        clientPool: pool,
        plan: guestPlan,
        params: {},
        plannedBody: { agent: 1 },
      })
    ).not.toThrow();
    expect(() =>
      createLiveSafeModeCallbacks({
        target: PVE_TARGET,
        clientPool: pool,
        plan: guestPlan,
        params: { endpoint: '/etc/passwd' },
      })
    ).toThrow(/must start with '\/api2\/json\/'/i);
    expect(() =>
      createLiveSafeModeCallbacks({
        target: PVE_TARGET,
        clientPool: pool,
        plan: guestPlan,
        params: { endpoint: '/api2/json/access/password' },
      })
    ).toThrow(/blocked by security denylist/i);

    // 5. Verify post-fix verify returns false on transport error & verify without verify_field succeeds
    const okNoFieldCb = createLiveSafeModeCallbacks({
      target: PVE_TARGET,
      clientPool: pool,
      plan: guestPlan,
      params: {
        method: 'POST',
        endpoint: '/api2/json/nodes/pve1/qemu/101/config',
        body: { agent: 1 },
        kind: 'lxc',
        node: 'pve1',
        vmid: 101,
      },
    });
    expect(await okNoFieldCb.verifyPostFix()).toBe(true);

    const errPool = new TargetClientPool({
      env: { PVE_01_SECRET: 'pve-sec' },
      clientOptions: {
        fetchFn: async () => ({ status: 500, ok: false, text: async () => 'fail' }),
      },
    });
    const errCb = createLiveSafeModeCallbacks({
      target: PVE_TARGET,
      clientPool: errPool,
      plan,
      params: {},
    });
    expect(await errCb.verifyPostFix()).toBe(false);
  });

  it('REQ-028: collects deep PVE 8.3 & PBS 3.2 parity fixtures, all 30 CIS directives, multi-component CVEs & PVE<->PBS correlation', async () => {
    const nowMs = 1_766_000_000_000;
    const pveFetch = createSanitizedPve83Fetch(nowMs);
    const pbsFetch = createSanitizedPbs32Fetch(nowMs);
    const pveClient = new ProxmoxRestClient(PVE_TARGET, 'pve-sec', { fetchFn: pveFetch });
    const pbsClient = new ProxmoxRestClient(PBS_TARGET, 'pbs-sec', { fetchFn: pbsFetch });

    // Full 25 PVE CIS directives + 5 PBS CIS directives on parity fixtures:
    // Shared capture intentionally includes a 10d snapshot + orphan disk /dev/sdb -> PVE-STOR-05 honestly reports FAIL (REQ-116)
    const pveCis = await collectLiveCisInput(pveClient, PVE_TARGET, nowMs);
    const pbsCis = await collectLiveCisInput(pbsClient, PBS_TARGET, nowMs);
    const combinedReport = evaluateCisAudit({
      checks: { ...pveCis.checks, ...pbsCis.checks },
      forbiddenEndpoints: [
        ...(pveCis.forbiddenEndpoints ?? []),
        ...(pbsCis.forbiddenEndpoints ?? []),
      ],
    });
    expect(combinedReport.totalDirectives).toBe(30);
    expect(combinedReport.passed).toBe(29);
    expect(combinedReport.failed).toBe(1);
    expect(combinedReport.results.find((r) => r.status === 'FAIL')?.id).toBe('PVE-STOR-05');
    expect(combinedReport.failClosed).toBe(0);

    // Deep PVE snapshot collects disks (PASSED/OK/UNKNOWN + 'N/A' wearout), Ceph HEALTH_OK, and VM snapshots
    const pveSnap = await collectLiveFleetSnapshot(pveClient, PVE_TARGET, nowMs);
    expect(pveSnap.cephHealth).toBe('HEALTH_OK');
    expect(pveSnap.disks).toEqual([
      { device: '/dev/nvme0n1', smartPassed: true, wearoutPercent: 12 },
      { device: '/dev/sda', smartPassed: true },
      { device: '/dev/sdb', smartPassed: true, orphan: true },
      { device: '/dev/nvme0n1', smartPassed: true, wearoutPercent: 10 },
      { device: '/dev/nvme0n1', smartPassed: true, wearoutPercent: 14 },
    ]);
    expect(pveSnap.snapshots).toEqual([{ vmid: 101, name: 'pre-upgrade', ageDays: 10 }]);

    // Deep PBS snapshot collects backups + correlation merges PBS into PVE snapshot
    const pbsSnap = await collectLiveFleetSnapshot(pbsClient, PBS_TARGET, nowMs);
    expect(pbsSnap.backups).toEqual([{ vmid: 101, lastBackupAgeHours: 4, verified: true }]);

    const pool = new TargetClientPool({
      env: { PVE_01_SECRET: 'pve-sec', PBS_01_SECRET: 'pbs-sec' },
      clientOptions: {
        fetchFn: (url, init) => (url.includes(':8007') ? pbsFetch(url, init) : pveFetch(url, init)),
      },
    });
    const correlated = await correlateInventoryPbsSnapshots(
      pveSnap,
      { targets: [PVE_TARGET, PBS_TARGET] },
      pool,
      nowMs
    );
    expect(correlated.pbsDatastores).toHaveLength(1);
    expect(correlated.backups).toEqual([{ vmid: 101, lastBackupAgeHours: 4, verified: true }]);
    // Idempotent when already populated
    expect(
      await correlateInventoryPbsSnapshots(
        correlated,
        { targets: [PVE_TARGET, PBS_TARGET] },
        pool,
        nowMs
      )
    ).toBe(correlated);

    // Multi-component CVE extraction from /nodes/{node}/apt/versions (separates pve-qemu-kvm vs qemu-server)
    const components = await collectLiveComponents(pveClient, PVE_TARGET);
    expect(components).toEqual([
      { component: 'pve-manager', version: '8.2.2' },
      { component: 'qemu', version: '9.0.0-1' },
      { component: 'qemu-server', version: '8.2.1' },
      { component: 'ceph', version: '18.2.2-pve1' },
    ]);

    // Verify failing CIS checks with production default breaker (threshold=3 survives 403s per REQ-054)
    const expiredUserSec = Math.floor((nowMs - 86_400_000) / 1000);
    const insecureClient = new ProxmoxRestClient(PVE_TARGET, 'pve-sec', {
      fetchFn: async (url) => {
        if (url.endsWith('/access/users?full=1')) {
          return {
            status: 200,
            ok: true,
            text: async () =>
              JSON.stringify({
                data: [
                  {
                    userid: 'root@pam',
                    enable: 1,
                    expire: expiredUserSec,
                    tokens: [{ privsep: 0, expire: 0 }],
                  },
                ],
              }),
          };
        }
        if (url.endsWith('/cluster/firewall/rules')) {
          return {
            status: 200,
            ok: true,
            text: async () =>
              JSON.stringify({
                data: [
                  { enable: 1, action: 'ACCEPT', source: '0.0.0.0/0', dport: '8006' },
                  { enable: 1, action: 'ACCEPT', source: '', dport: '22' },
                ],
              }),
          };
        }
        if (url.endsWith('/access/acl')) {
          return {
            status: 200,
            ok: true,
            text: async () => JSON.stringify({ data: [{ path: '/', roleid: 'Administrator' }] }),
          };
        }
        if (url.endsWith('/cluster/options')) {
          return {
            status: 200,
            ok: true,
            text: async () => JSON.stringify({ data: { email_from: 'ops@corp' } }),
          };
        }
        return { status: 403, ok: false, text: async () => 'Forbidden' };
      },
    });
    const insecureCis = await collectLiveCisInput(insecureClient, PVE_TARGET, nowMs);
    expect(insecureCis.checks['PVE-SEC-01']).toBe(false);
    expect(insecureCis.checks['PVE-SEC-02']).toBe(false);
    expect(insecureCis.checks['PVE-SEC-05']).toBe(false);
    expect(insecureCis.checks['PVE-SEC-06']).toBe(false);
    expect(insecureCis.checks['PVE-SEC-10']).toBe(false);
    expect(insecureCis.checks['PVE-SEC-11']).toBe(true);
    expect(insecureCis.checks['PVE-SEC-12']).toBe(false);
    expect(insecureCis.checks['PVE-SEC-15']).toBe(true);
    expect(insecureCis.forbiddenEndpoints).toContain('storage_ceph');
  });

  it('REQ-029: verifies remote multi-tenant OIDC JWKS (RS256/ES256), kid cache refresh, offline/SSRF fail-closed & Streamable HTTP', async () => {
    const rsaPair = RSA_PAIR;
    const ecPair = EC_PAIR;
    const rsaJwk = RSA_JWK;
    const ecJwk = EC_JWK;

    let nowMs = 1_766_000_000_000;
    const nowSec = Math.floor(nowMs / 1000);
    let fetchCount = 0;
    let servedKeys: Record<string, unknown>[] = [rsaJwk];

    const jwksVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example.com/.well-known/jwks.json',
      issuer: 'https://idp.example.com',
      audience: 'mcp-proxmox-rest',
      expectedAlg: 'RS256',
      cacheTtlSeconds: 600,
      refreshCooldownMs: 0,
      nowMs: () => nowMs,
      dnsLookupFn: async () => [{ address: '93.184.216.34' }],
      fetchFn: async () => {
        fetchCount += 1;
        return { ok: true, status: 200, text: async () => JSON.stringify({ keys: servedKeys }) };
      },
    });

    const rsaJwt = signJwt(
      { alg: 'RS256', typ: 'JWT', kid: 'rsa-1' },
      {
        iss: 'https://idp.example.com',
        aud: 'mcp-proxmox-rest',
        sub: 'alice@corp',
        mcp_role: 'secops',
        scope: 'proxmox:read proxmox:audit',
        exp: nowSec + 300,
      },
      rsaPair.privateKey,
      'RS256'
    );
    expect(extractJwtHeaderKid(rsaJwt)).toBe('rsa-1');
    expect(extractJwtHeaderKid('not-a-jwt')).toBeUndefined();

    // First verify fetches JWKS; second verify hits cache (fetchCount stays 1)
    const p1 = await authenticateHttpRequestAsync(`Bearer ${rsaJwt}`, {
      oidcJwksVerifier: jwksVerifier,
    });
    expect(p1?.authMethod).toBe('jwt_oidc_jwks');
    expect(p1?.principalId).toBe('alice@corp');
    expect(p1?.role).toBe('secops');
    const p2 = await authenticateHttpRequestAsync(`Bearer ${rsaJwt}`, {
      oidcJwksVerifier: jwksVerifier,
    });
    expect(p2?.principalId).toBe('alice@corp');
    expect(fetchCount).toBe(1);

    // Unknown kid forces refresh once; still unknown returns null
    const unknownKidJwt = signJwt(
      { alg: 'RS256', kid: 'missing-kid' },
      {
        iss: 'https://idp.example.com',
        aud: 'mcp-proxmox-rest',
        sub: 'bob',
        mcp_role: 'viewer',
        scope: 'proxmox:read',
        exp: nowSec + 300,
      },
      rsaPair.privateKey,
      'RS256'
    );
    expect(await jwksVerifier.verifyToken(unknownKidJwt)).toBeNull();
    expect(fetchCount).toBe(2);

    // ES256 JWK without kid (single-key fallback)
    const ecVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example.com/.well-known/jwks.json',
      issuer: 'https://idp.example.com',
      audience: 'mcp-proxmox-rest',
      expectedAlg: 'ES256',
      nowMs: () => nowMs,
      dnsLookupFn: async () => [{ address: '93.184.216.34' }],
      fetchFn: async () => ({
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ keys: [ecJwk] }),
      }),
    });
    const ecJwtNoKid = signJwt(
      { alg: 'ES256' },
      {
        iss: 'https://idp.example.com',
        aud: 'mcp-proxmox-rest',
        sub: 'carol',
        mcp_role: 'viewer',
        scope: 'proxmox:read',
        exp: nowSec + 300,
      },
      ecPair.privateKey,
      'ES256'
    );
    expect((await ecVerifier.verifyToken(ecJwtNoKid))?.principalId).toBe('carol');

    // Wrong key type, bad JWK, HTTP 500, offline mode, and non-HTTPS fail closed
    const publicDns = async () => [{ address: '93.184.216.34' }];
    const wrongKeyVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example.com/.well-known/jwks.json',
      issuer: 'https://idp.example.com',
      audience: 'mcp-proxmox-rest',
      expectedAlg: 'ES256',
      dnsLookupFn: publicDns,
      fetchFn: async () => ({
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ keys: [rsaJwk] }),
      }),
    });
    expect(await wrongKeyVerifier.verifyToken(rsaJwt)).toBeNull();

    const badJwkVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example.com/.well-known/jwks.json',
      issuer: 'https://idp.example.com',
      audience: 'mcp-proxmox-rest',
      dnsLookupFn: publicDns,
      fetchFn: async () => ({
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ keys: [{ kid: 'rsa-1', kty: 'BROKEN' }] }),
      }),
    });
    expect(await badJwkVerifier.verifyToken(rsaJwt)).toBeNull();

    const httpErrVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example.com/.well-known/jwks.json',
      issuer: 'https://idp.example.com',
      audience: 'mcp-proxmox-rest',
      dnsLookupFn: publicDns,
      fetchFn: async () => ({ ok: false, status: 503, text: async () => 'err' }),
    });
    expect(await httpErrVerifier.verifyToken(rsaJwt)).toBeNull();

    const nonObjVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example.com/.well-known/jwks.json',
      issuer: 'https://idp.example.com',
      audience: 'mcp-proxmox-rest',
      dnsLookupFn: publicDns,
      fetchFn: async () => ({ ok: true, status: 200, text: async () => 'null' }),
    });
    expect(await nonObjVerifier.verifyToken(rsaJwt)).toBeNull();

    const offlineVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example.com/.well-known/jwks.json',
      issuer: 'https://idp.example.com',
      audience: 'mcp-proxmox-rest',
      offlineMode: true,
    });
    await expect(offlineVerifier.verifyToken(rsaJwt)).rejects.toThrow(/offline/i);
    // authenticateHttpRequestAsync catches verifier error and returns null (HTTP 401 fail-closed)
    expect(
      await authenticateHttpRequestAsync(`Bearer ${rsaJwt}`, {
        oidcJwksUrl: 'https://idp.example.com/.well-known/jwks.json',
        jwtIssuer: 'https://idp.example.com',
        jwtAudience: 'mcp-proxmox-rest',
        oidcOfflineMode: true,
        oidcUrlPolicy: { allowedHosts: ['idp.example.com'] },
        nowSeconds: () => nowSec,
      })
    ).toBeNull();
    expect(
      await authenticateHttpRequestAsync(`Bearer ${rsaJwt}`, {
        oidcJwksUrl: 'http://insecure.example.com/jwks.json',
        jwtIssuer: 'https://idp.example.com',
        jwtAudience: 'mcp-proxmox-rest',
      })
    ).toBeNull();
    const syncBearer = '0123456789abcdef0123456789abcdef';
    expect(
      (await authenticateHttpRequestAsync(`Bearer ${syncBearer}`, { bearerToken: syncBearer }))
        ?.authMethod
    ).toBe('bearer_token');
    expect(
      await authenticateHttpRequestAsync(undefined, { oidcJwksVerifier: jwksVerifier })
    ).toBeNull();
    expect(await authenticateHttpRequestAsync(`Bearer ${rsaJwt}`, {})).toBeNull();
    const badKeysVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example.com/.well-known/jwks.json',
      issuer: 'https://idp.example.com',
      audience: 'mcp-proxmox-rest',
      dnsLookupFn: publicDns,
      fetchFn: async () => ({
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ keys: 'nope' }),
      }),
    });
    expect(await badKeysVerifier.verifyToken(ecJwtNoKid)).toBeNull();
    const multiKeyNoKidVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example.com/.well-known/jwks.json',
      issuer: 'https://idp.example.com',
      audience: 'mcp-proxmox-rest',
      dnsLookupFn: publicDns,
      fetchFn: async () => ({
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ keys: [rsaJwk, ecJwk] }),
      }),
    });
    expect(await multiKeyNoKidVerifier.verifyToken(ecJwtNoKid)).toBeNull();

    // Load OIDC env config & verify RFC 9728 authorization_servers over live Streamable HTTP
    const envCfg = loadRuntimeConfigFromEnv({
      PROXMOX_OIDC_JWKS_URL: 'https://idp.example.com/.well-known/jwks.json',
      PROXMOX_JWT_ISSUER: 'https://idp.example.com',
      PROXMOX_JWT_AUDIENCE: 'mcp-proxmox-rest',
      PROXMOX_JWT_ALG: 'RS256',
      PROXMOX_HTTP_PORT: '0',
    });
    expect(envCfg.httpAuth?.oidcJwksUrl).toBe('https://idp.example.com/.well-known/jwks.json');
    expect(envCfg.httpAuth?.jwtAlg).toBe('RS256');
    const rt = await startMcpRuntime({ mode: 'http', config: envCfg });
    try {
      const meta = await new Promise<string>((resolve, reject) => {
        http
          .get(
            `http://127.0.0.1:${String(rt.port)}/.well-known/oauth-protected-resource`,
            (res) => {
              const chunks: Buffer[] = [];
              res.on('data', (c: Buffer) => chunks.push(c));
              res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
            }
          )
          .on('error', reject);
      });
      expect(JSON.parse(meta).authorization_servers).toEqual(['https://idp.example.com']);
    } finally {
      await rt.close();
    }

    // Streamable HTTP POST /mcp authenticated with OIDC JWKS
    const httpSrv = createStreamableHttpServer({
      auth: { oidcJwksVerifier: jwksVerifier },
      authorizationServers: ['https://idp.example.com'],
    });
    await new Promise<void>((r) => httpSrv.listen(0, '127.0.0.1', () => r()));
    const port = (httpSrv.address() as AddressInfo).port;
    try {
      const initRes = await httpPostJson(
        port,
        '/mcp',
        { authorization: `Bearer ${rsaJwt}` },
        {
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: {
            protocolVersion: '2025-03-26',
            capabilities: {},
            clientInfo: { name: 'oidc-test', version: '1.0.0' },
          },
        }
      );
      expect(initRes.status).toBe(200);
      expect(initRes.body).toContain('mcp-proxmox-rest');
    } finally {
      await new Promise<void>((r) => httpSrv.close(() => r()));
    }
    servedKeys = [];
    nowMs += 700_000;
    expect(await jwksVerifier.verifyToken(rsaJwt)).toBeNull();
  });

  it('REQ-030: supports read-only PDM (kind: pdm, port 8443, PDMAPIToken) & curated Semaphore playbooks', async () => {
    expect(buildAuthHeader('pdm', 'auditor@pdm!ro', 'sec123')).toBe(
      'PDMAPIToken=auditor@pdm!ro:sec123'
    );
    const inv = parseFleetInventoryContent(`
targets:
  - id: pdm-hq
    kind: pdm
    host: https://10.10.0.30
    token_id: auditor@pdm!ro
    token_secret_env: PDM_SECRET
`);
    expect(inv.targets[0]?.port).toBe(8443);
    expect(inv.targets[0]?.allowWrites).toBe(false);

    // PDM rejects allow_writes: true fail-closed
    expect(() =>
      parseFleetInventoryContent(`
targets:
  - id: pdm-bad
    kind: pdm
    host: https://10.10.0.30
    token_id: auditor@pdm!ro
    token_secret_env: PDM_SECRET
    allow_writes: true
`)
    ).toThrow(/strictly read-only/i);

    // PDM RO discovery snapshot
    const pdmClient = new ProxmoxRestClient(PDM_TARGET, 'pdm-sec', {
      fetchFn: async (url) => {
        if (url.endsWith('/remotes')) {
          return {
            status: 200,
            ok: true,
            text: async () =>
              JSON.stringify({
                data: [
                  {
                    id: 'cluster-eu',
                    status: 'online',
                    cpu: 0.4,
                    mem_ratio: 0.5,
                    ram_total_gb: 256,
                    ram_used_gb: 128,
                  },
                  { name: 'cluster-us', status: 'offline' },
                ],
              }),
          };
        }
        return {
          status: 200,
          ok: true,
          text: async () => JSON.stringify({ data: { failed_tasks: 2 } }),
        };
      },
    });
    const pdmSnap = await collectLiveFleetSnapshot(pdmClient, PDM_TARGET);
    expect(pdmSnap.quorate).toBe(true);
    expect(pdmSnap.nodes).toHaveLength(2);
    expect(pdmSnap.failedTaskCount).toBe(2);

    // Curated Semaphore playbooks selection by CIS finding domain
    expect(CURATED_SEMAPHORE_PLAYBOOKS).toHaveLength(4);
    expect(selectCuratedPlaybooks([]).length).toBe(4);
    expect(selectCuratedPlaybooks(['PVE-SEC-04', 'PBS-BAK-02']).map((p) => p.id)).toEqual([
      'pve-sec-hardening',
      'pbs-bak-verify-prune',
    ]);
    expect(selectCuratedPlaybooks(['UNKNOWN-99']).length).toBe(4);
    const bundle = generateRemediationBundle([PVE_TARGET, PDM_TARGET], ['PVE-HA-01']);
    expect(bundle.curatedPlaybooks.map((p) => p.id)).toEqual(['pve-ha-corosync']);
  });

  it('REQ-031: validates inventory/secrets/live probes in doctor and live CIS export in export-compliance', async () => {
    const dir = makeTempDir();
    const invPath = write0600File(
      dir,
      'proxmox.yaml',
      `targets:
  - id: pve-01
    kind: pve
    host: https://10.10.0.10:8006
    token_id: auditor@pve!ro
    token_secret_env: PVE_01_SECRET
`
    );

    const makeIo = () => {
      let out = '';
      let err = '';
      return {
        io: {
          stdout: (c: string) => {
            out += c;
          },
          stderr: (c: string) => {
            err += c;
          },
        },
        out: () => out,
        err: () => err,
      };
    };

    // doctor with missing token env -> EXIT_GUARDRAIL
    const d1 = makeIo();
    expect(runDoctor(d1.io, { PROXMOX_INVENTORY_FILE: invPath })).toBe(EXIT_GUARDRAIL);
    expect(JSON.parse(d1.out()).missing_secret_envs).toEqual(['PVE_01_SECRET']);

    // doctor with broken inventory path -> EXIT_GUARDRAIL
    const dBad = makeIo();
    expect(runDoctor(dBad.io, { PROXMOX_INVENTORY_FILE: path.join(dir, 'nope.yaml') })).toBe(
      EXIT_GUARDRAIL
    );
    expect(JSON.parse(dBad.out()).inventory_status).toBe('ERROR');

    // doctor --live reachable vs unreachable
    const dLiveOk = makeIo();
    expect(
      await runDoctorAsync(
        ['--live'],
        dLiveOk.io,
        { PROXMOX_INVENTORY_FILE: invPath, PVE_01_SECRET: 'sec' },
        { fetchFn: createSanitizedPve83Fetch(Date.now()) }
      )
    ).toBe(EXIT_SUCCESS);
    expect(JSON.parse(dLiveOk.out()).live_probes).toEqual([
      { id: 'pve-01', kind: 'pve', reachable: true },
    ]);

    const dLiveFail = makeIo();
    expect(
      await runDoctorAsync(
        ['--live'],
        dLiveFail.io,
        { PROXMOX_INVENTORY_FILE: invPath, PVE_01_SECRET: 'sec' },
        { fetchFn: async () => ({ status: 503, ok: false, text: async () => 'down' }) }
      )
    ).toBe(EXIT_TRANSPORT);
    expect(JSON.parse(dLiveFail.out()).status).toBe('DEGRADED');

    // doctor without --live (default env) & --live with missing inventory
    const dNoLive = makeIo();
    expect(await runDoctorAsync([], dNoLive.io)).toBe(EXIT_SUCCESS);
    const dLiveNoInv = makeIo();
    expect(await runDoctorAsync(['--live'], dLiveNoInv.io, {})).toBe(EXIT_SUCCESS);
    const dLiveNonErr = makeIo();
    expect(
      await runDoctorAsync(
        ['--live'],
        dLiveNonErr.io,
        { PROXMOX_INVENTORY_FILE: invPath, PVE_01_SECRET: 'sec' },
        {
          fetchFn: async () => {
            throw new Error('raw-network-failure');
          },
        }
      )
    ).toBe(EXIT_TRANSPORT);

    // export-compliance async live mode, offline-baseline mode, missing --output-dir & unknown target
    const outDir = path.join(dir, 'sarif-out');
    const expMissing = makeIo();
    expect(await runExportComplianceAsync([], expMissing.io)).toBe(EXIT_CONFIG);

    const expOffline = makeIo();
    expect(
      await runExportComplianceAsync(
        ['--output-dir', outDir, '--offline-baseline'],
        expOffline.io,
        { PROXMOX_INVENTORY_FILE: invPath, PVE_01_SECRET: 'sec' }
      )
    ).toBe(EXIT_SUCCESS);

    const expDefaultTarget = makeIo();
    expect(
      await runExportComplianceAsync(
        ['--output-dir', outDir],
        expDefaultTarget.io,
        { PROXMOX_INVENTORY_FILE: invPath, PVE_01_SECRET: 'sec' },
        { fetchFn: createSanitizedPve83Fetch(Date.now()) }
      )
    ).toBe(EXIT_SUCCESS);

    const expLive = makeIo();
    expect(
      await runExportComplianceAsync(
        ['--output-dir', outDir, '--target', 'pve-01'],
        expLive.io,
        { PROXMOX_INVENTORY_FILE: invPath, PVE_01_SECRET: 'sec' },
        { fetchFn: createSanitizedPve83Fetch(Date.now()) }
      )
    ).toBe(EXIT_SUCCESS);
    const expParsed = JSON.parse(expLive.out()) as { sarifPath: string; findingCount: number };
    expect(fs.existsSync(expParsed.sarifPath)).toBe(true);
    // 25 applicable PVE directives PASS + PVE-STOR-05 honestly detects stale 10d snapshot & orphan disk /dev/sdb; 4 PBS-only NOT_APPLICABLE
    expect(expParsed.findingCount).toBe(1);

    const expUnknown = makeIo();
    await expect(
      runExportComplianceAsync(
        ['--output-dir', outDir, '--target', 'does-not-exist'],
        expUnknown.io,
        { PROXMOX_INVENTORY_FILE: invPath, PVE_01_SECRET: 'sec' }
      )
    ).rejects.toThrow(/was not found in inventory/i);
  });

  it('REQ-032: verifies 1.1.0 version parity across package.json, server.json, CALM, local Docker publisher & executable scripts', () => {
    const root = process.cwd();
    const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')) as {
      version: string;
      mcpName: string;
    };
    const srv = JSON.parse(fs.readFileSync(path.join(root, 'server.json'), 'utf8')) as {
      name: string;
      version: string;
      packages: Array<{ registryType: string; identifier: string; version: string }>;
    };
    const calm = JSON.parse(
      fs.readFileSync(path.join(root, 'architecture/mcp-proxmox-rest.calm.json'), 'utf8')
    ) as { metadata: Array<{ 'qa-11x': { version: string } }> };
    const publisherSh = fs.readFileSync(path.join(root, 'scripts/publicar-mcp.sh'), 'utf8');

    expect(PACKAGE_VERSION).toBe(pkg.version);
    expect(pkg.version).toMatch(/^\d+\.\d+\.\d+$/);
    expect(srv.version).toBe(PACKAGE_VERSION);
    expect(srv.name).toBe(pkg.mcpName);
    expect(srv.packages[0]?.registryType).toBe('npm');
    expect(srv.packages[0]?.version).toBe(PACKAGE_VERSION);
    expect(calm.metadata[0]?.['qa-11x'].version).toBe(PACKAGE_VERSION);
    expect(fs.existsSync(path.join(root, '.github/workflows/release.yml'))).toBe(false);
    expect(fs.existsSync(path.join(root, '.gitlab-ci.yml'))).toBe(false);
    expect(publisherSh).toContain('mcp-publisher');
    expect(publisherSh).toContain('pnpm publish --access public');

    for (const script of [
      'scripts/qa.sh',
      'scripts/auditar-infra.sh',
      'scripts/limpieza.sh',
      'scripts/verificar-secretos.sh',
      'scripts/publicar-mcp.sh',
      'scripts/actualizar-grafos-graphify.sh',
    ]) {
      expect(fs.statSync(path.join(root, script)).mode & 0o111).toBeGreaterThan(0);
    }
  });
});
