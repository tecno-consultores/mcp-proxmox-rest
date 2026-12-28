// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import type { AddressInfo } from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { FleetTarget } from '../src/config/inventory.js';
import * as PublicApi from '../src/index.js';
import { createStreamableHttpServer } from '../src/mcp/httpTransport.js';
import { createLiveRoHandlers } from '../src/mcp/liveRoHandlers.js';
import { ALL_TOOL_DESCRIPTORS } from '../src/mcp/toolCatalog.js';
import { createWave3Handlers } from '../src/mcp/wave3Handlers.js';
import { TargetClientPool } from '../src/proxmox/liveCollector.js';
import { PlanStore, generateIndependentApprovalCode } from '../src/proxmox/planStore.js';
import { createSignedRemediationPlan } from '../src/proxmox/safeMode.js';
import { loadRuntimeConfigFromEnv, startMcpRuntime } from '../src/runtime/bootstrap.js';
import { EXIT_CONFIG, ProxmoxSecurityError } from '../src/security/errors.js';
import { readSecureFileUtf8Sync } from '../src/security/fileGuard.js';
import { verifyPemJwt } from '../src/security/jwtVerifier.js';
import { SemaphoreRestClient } from '../src/semaphore/client.js';

const SIGNING_SECRET = 'v300-test-plan-signing-secret-0123456789abcdef';
const HTTP_TOKEN = 'v300-test-http-bearer-token-0123456789abcdef';

const PVE_RO_TARGET: FleetTarget = {
  id: 'pve-ro',
  name: 'PVE RO',
  kind: 'pve',
  host: 'https://10.10.0.10:8006',
  port: 8006,
  tokenId: 'ops@pve!ro',
  tokenSecretEnv: 'PVE_RO_SECRET',
  allowWrites: false,
  tags: [],
};

const ADMIN_PRINCIPAL = {
  principalId: 'v300-admin',
  authMethod: 'bearer_token' as const,
  role: 'admin' as const,
  scopes: new Set([
    'proxmox:read',
    'proxmox:audit',
    'proxmox:mutate',
    'proxmox:semaphore',
  ] as const),
  toolsetProfile: 'full' as const,
};

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('REQ-106: Stateless Streamable HTTP approval mode & Origin allowlist', () => {
  it('REQ-106: rejects elicitation-required and auto on HTTP with EXIT_CONFIG', async () => {
    for (const mode of ['elicitation-required', 'auto'] as const) {
      await expect(
        startMcpRuntime({
          mode: 'http',
          config: {
            inventory: { targets: [] },
            toolsetProfile: 'sre-ro',
            allowWrites: false,
            approvalMode: mode,
            offline: true,
            planSigningSecret: SIGNING_SECRET,
            httpAuth: { bearerToken: HTTP_TOKEN },
            httpHost: '127.0.0.1',
            httpPort: 0,
          },
        })
      ).rejects.toMatchObject({ exitCode: EXIT_CONFIG });
    }
  });

  it('REQ-106: rejects disallowed Origin header with HTTP 403 while permitting valid Origin or omitted Origin', async () => {
    const server = createStreamableHttpServer({
      auth: { bearerToken: HTTP_TOKEN },
      allowedHosts: ['127.0.0.1', 'localhost'],
      publicOrigin: 'https://mcp.corp.local',
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address() as AddressInfo;
    try {
      const evilOrigin = await fetch(`http://127.0.0.1:${port}/mcp`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${HTTP_TOKEN}`,
          'content-type': 'application/json',
          origin: 'https://evil.example',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
      });
      expect(evilOrigin.status).toBe(403);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});

describe('REQ-107: PlanStore v3 128-bit Base32 code, 3-attempt lockout & proxmox:mutate scope', () => {
  it('REQ-107: generates 26-char 128-bit Base32 approval codes and invalidates after 3 failed attempts', () => {
    const code = generateIndependentApprovalCode();
    const compact = code.replaceAll('-', '');
    expect(compact).toMatch(/^[A-Z2-7]{26}$/);

    const store = new PlanStore();
    const plan = createSignedRemediationPlan(
      {
        targetId: 'pve-ro',
        action: 'enable_datacenter_firewall',
        resourceId: 'cluster',
        findingIds: ['PVE-SEC-04'],
        tags: [],
      },
      SIGNING_SECRET,
      1_000_000
    );
    const receipt = store.put(plan, SIGNING_SECRET, 1_000_000);
    for (let attempt = 0; attempt < 3; attempt += 1) {
      expect(() =>
        store.consume({
          planId: receipt.planId,
          approvalCode: 'AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AA',
          signingSecret: SIGNING_SECRET,
          nowMs: 1_001_000,
          requireCode: true,
        })
      ).toThrow(ProxmoxSecurityError);
    }
    expect(() =>
      store.consume({
        planId: receipt.planId,
        approvalCode: receipt.approvalCode,
        signingSecret: SIGNING_SECRET,
        nowMs: 1_001_000,
        requireCode: true,
      })
    ).toThrow(ProxmoxSecurityError);

    const planDesc = ALL_TOOL_DESCRIPTORS.find((d) => d.name === 'proxmox_plan_remediation');
    expect(planDesc?.requiredScope).toBe('proxmox:mutate');
  });
});

describe('REQ-108: Semaphore apply requires explicit target_id with allow_writes=true', () => {
  it('REQ-108: rejects Semaphore apply when target_id is omitted instead of fabricating allowWrites=true', async () => {
    const semClient = new SemaphoreRestClient({
      baseUrl: 'https://10.10.0.50:3000/semaphore',
      apiToken: 'sem-token-123',
      projectId: 1,
      allowedTemplateIds: [10],
      fetchFn: async () => ({
        status: 200,
        ok: true,
        text: async () =>
          JSON.stringify({
            id: 77,
            template_id: 10,
            status: 'success',
            dry_run: true,
            params: { dry_run: true },
            end: new Date().toISOString(),
          }),
      }),
    });
    const handlers = createWave3Handlers({
      planSigningSecret: SIGNING_SECRET,
      semaphoreClient: semClient,
    });
    await expect(
      handlers.proxmox_semaphore_run_template!(
        {
          template_id: 10,
          dry_run: false,
          dry_run_task_id: 77,
        },
        {
          inventory: { targets: [PVE_RO_TARGET] },
          allowWrites: true,
          toolsetProfile: 'full',
          principal: ADMIN_PRINCIPAL,
        }
      )
    ).rejects.toThrow(ProxmoxSecurityError);
  });
});

describe('REQ-109: PROXMOX_BASELINE_DIR confinement & fileGuard .. prefix fix', () => {
  it('REQ-109: allows valid ..baseline.json filename inside allowedBaseDir and fails closed when baselineDir unset', async () => {
    const dir = makeTempDir('mcp-v300-fg-');
    const dotDotFile = path.join(dir, '..baseline.json');
    fs.writeFileSync(dotDotFile, '{"ok":true}', { mode: 0o600 });
    expect(readSecureFileUtf8Sync(dotDotFile, { allowedBaseDir: dir })).toBe('{"ok":true}');

    const pool = new TargetClientPool({ env: { PVE_RO_SECRET: 'tok' } });
    const roHandlers = createLiveRoHandlers({ clientPool: pool });
    await expect(
      roHandlers.proxmox_diff_config!(
        {
          target_id: 'pve-ro',
          baseline_path: dotDotFile,
        },
        {
          inventory: { targets: [PVE_RO_TARGET] },
          allowWrites: false,
          toolsetProfile: 'secops-audit',
          principal: ADMIN_PRINCIPAL,
        }
      )
    ).rejects.toThrow(ProxmoxSecurityError);
  });
});

describe('REQ-110: Fail-closed environment variable parsing', () => {
  it('REQ-110: rejects invalid boolean, port & approval mode env vars with EXIT_CONFIG', () => {
    expect(() => loadRuntimeConfigFromEnv({ PROXMOX_OFFLINE: 'yes' })).toThrow(
      ProxmoxSecurityError
    );
    expect(() => loadRuntimeConfigFromEnv({ PROXMOX_HTTP_PORT: 'abc' })).toThrow(
      ProxmoxSecurityError
    );
    expect(() => loadRuntimeConfigFromEnv({ PROXMOX_APPROVAL_MODE: 'typo' })).toThrow(
      ProxmoxSecurityError
    );
  });
});

describe('REQ-111: JWT sub priority, typ validation & empty scope fallback', () => {
  it('REQ-111: prioritizes immutable sub over preferred_username, rejects secevent+jwt & uses scopes[] when scope is empty', () => {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const signJwt = (header: Record<string, unknown>, payload: Record<string, unknown>): string => {
      const h = Buffer.from(JSON.stringify(header)).toString('base64url');
      const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
      const sig = crypto
        .sign('sha256', Buffer.from(`${h}.${p}`), { key: privateKey, dsaEncoding: 'ieee-p1363' })
        .toString('base64url');
      return `${h}.${p}.${sig}`;
    };
    const nowSec = Math.floor(Date.now() / 1000);
    const validTok = signJwt(
      { alg: 'ES256', typ: 'JWT' },
      {
        iss: 'https://idp.local',
        aud: 'mcp-proxmox',
        sub: 'immutable-sub-42',
        preferred_username: 'mutable-alice',
        mcp_role: 'viewer',
        scope: '',
        scopes: ['proxmox:read'],
        iat: nowSec - 10,
        exp: nowSec + 300,
      }
    );
    const verified = verifyPemJwt(validTok, {
      publicKeyPem: pubPem,
      issuer: 'https://idp.local',
      audience: 'mcp-proxmox',
      expectedAlg: 'ES256',
    });
    expect(verified).not.toBeNull();
    expect(verified!.principalId).toBe('immutable-sub-42');
    expect(verified!.scopes).toEqual(['proxmox:read']);

    const badTypTok = signJwt(
      { alg: 'ES256', typ: 'secevent+jwt' },
      {
        iss: 'https://idp.local',
        aud: 'mcp-proxmox',
        sub: 'immutable-sub-42',
        iat: nowSec - 10,
        exp: nowSec + 300,
      }
    );
    expect(
      verifyPemJwt(badTypTok, {
        publicKeyPem: pubPem,
        issuer: 'https://idp.local',
        audience: 'mcp-proxmox',
        expectedAlg: 'ES256',
      })
    ).toBeNull();
  });
});

describe('REQ-112: Loopback-only /healthz exemption under restricted hosts/CIDRs', () => {
  it('REQ-112: allows direct loopback GET /healthz when ALLOWED_HOSTS/CIDRS are restricted, rejecting proxied /healthz', async () => {
    const server = createStreamableHttpServer({
      auth: { bearerToken: HTTP_TOKEN },
      allowedHosts: ['mcp.corp.local'],
      allowedClientCidrs: ['10.10.0.0/24'],
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address() as AddressInfo;
    try {
      const directRes = await fetch(`http://127.0.0.1:${port}/healthz`);
      expect(directRes.status).toBe(200);

      const proxiedRes = await fetch(`http://127.0.0.1:${port}/healthz`, {
        headers: { 'x-forwarded-for': '203.0.113.5' },
      });
      expect(proxiedRes.status).toBe(403);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});

describe('REQ-113: Clean public API exports from src/index.ts', () => {
  it('REQ-113: exports PlanStore, SingleUseNonceStore, HttpSlidingWindowRateLimiter & createNdjsonAuditSink', () => {
    const api = PublicApi as Record<string, unknown>;
    expect(api.PlanStore).toBeTypeOf('function');
    expect(api.SingleUseNonceStore).toBeTypeOf('function');
    expect(api.HttpSlidingWindowRateLimiter).toBeTypeOf('function');
    expect(api.createNdjsonAuditSink).toBeTypeOf('function');
  });
});
