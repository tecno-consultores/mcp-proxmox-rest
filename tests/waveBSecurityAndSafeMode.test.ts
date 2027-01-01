// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as http from 'node:http';
import type { AddressInfo } from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterEach, describe, expect, it } from 'vitest';
import { createStreamableHttpServer } from '../src/mcp/httpTransport.js';
import { ALL_TOOL_DESCRIPTORS } from '../src/mcp/toolCatalog.js';
import { createWave3Handlers } from '../src/mcp/wave3Handlers.js';
import { TargetClientPool } from '../src/proxmox/liveCollector.js';
import { createLiveSafeModeCallbacks } from '../src/proxmox/liveSafeMode.js';
import { PlanStore } from '../src/proxmox/planStore.js';
import { createSignedRemediationPlan, executeSafeModePlan } from '../src/proxmox/safeMode.js';
import {
  createFullRuntimeHandlers,
  loadRuntimeConfigFromEnv,
  startMcpRuntime,
} from '../src/runtime/bootstrap.js';
import { EXIT_TRANSPORT, ProxmoxSecurityError } from '../src/security/errors.js';
import { isBlockedNonPublicIp, safeExternalFetch } from '../src/security/externalFetch.js';
import {
  HttpSlidingWindowRateLimiter,
  createNdjsonAuditSink,
} from '../src/security/httpSecurity.js';
import { OidcJwksVerifier } from '../src/security/oidcJwks.js';
import {
  authenticateHttpRequest,
  parseMcpScopesCsv,
  validateAndCompileHttpAuth,
} from '../src/security/rbac.js';
import { REDACTED_MARKER, redactString, redactUnknown } from '../src/security/redactor.js';
import { assertTargetDnsAllowed, validateTargetUrl } from '../src/security/ssrfGuard.js';
import { SemaphoreRestClient } from '../src/semaphore/client.js';
import { createProxmoxMcpServer } from '../src/server.js';
import {
  assertConfinedExportDir,
  writeFileAtomic0600NoFollow,
} from '../src/services/complianceExport.js';
import { canonicalizeConfig, diffConfigAgainstBaseline } from '../src/services/configDiff.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-proxmox-waveb-'));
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

function httpReq(
  port: number,
  method: string,
  reqPath: string,
  headers: Record<string, string> = {}
): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { hostname: '127.0.0.1', port, method, path: reqPath, headers },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () =>
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          })
        );
      }
    );
    req.on('error', reject);
    req.end();
  });
}

describe('Wave B (REQ-057..REQ-068): Security Hardening & Safe Mode v2', () => {
  it('REQ-057: proxmox_plan_remediation never leaks approvalCode or signatureHex to the LLM', async () => {
    const secret = 'FAKE_TEST_ONLY_SIGNING_SECRET_0123456789ABCDEF';
    const handlers = createWave3Handlers({ planSigningSecret: secret });
    const planFn = handlers.proxmox_plan_remediation!;
    const env = await planFn(
      {
        target_id: 'pve-01',
        params: {
          targetId: 'pve-01',
          action: 'enable_datacenter_firewall',
          resourceId: 'cluster',
          findingIds: ['PVE-SEC-04'],
          tags: [],
        },
      },
      {
        inventory: {
          targets: [
            {
              id: 'pve-01',
              name: 'PVE 01',
              kind: 'pve',
              host: 'https://10.10.0.10:8006',
              port: 8006,
              tokenId: 'ops@pve!rw',
              tokenSecretEnv: 'PVE_01_SECRET',
              allowWrites: true,
              tags: [],
            },
          ],
        },
        toolsetProfile: 'full',
        allowWrites: false,
        principal: {
          principalId: 'operator-01',
          authMethod: 'bearer_token',
          role: 'operator',
          scopes: new Set(['proxmox:read', 'proxmox:mutate'] as const),
          toolsetProfile: 'full',
        },
      }
    );
    expect(env.ok).toBe(true);
    expect(env.data).not.toHaveProperty('approvalCode');
    expect(env.data).not.toHaveProperty('signatureHex');
    expect(JSON.stringify(env)).not.toContain('signatureHex');
  });

  it('REQ-060: stdio defaults to read+audit synthetic principal, hiding mutation tools unless PROXMOX_STDIO_SCOPES grants proxmox:mutate', async () => {
    const config = loadRuntimeConfigFromEnv({
      PROXMOX_TOOLSET_PROFILE: 'full',
      PROXMOX_ALLOW_WRITES: 'false',
    });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const runtime = await startMcpRuntime({
      mode: 'stdio',
      config,
      stdioTransport: serverTransport,
    });
    const client = new Client({ name: 'waveb-stdio-test', version: '1.0.0' });
    await client.connect(clientTransport);
    try {
      const listed = await client.listTools();
      const names = listed.tools.map((t) => t.name);
      expect(names).toContain('proxmox_list_targets');
      expect(names).not.toContain('proxmox_apply_planned_change');
      expect(names).not.toContain('proxmox_manage_snapshot');
    } finally {
      await client.close();
      await runtime.close();
    }
  });

  it('REQ-061: RBAC intersects JWT and YAML scopes with ROLE_MAX_SCOPES so viewer cannot escalate to mutate', () => {
    const dir = makeTempDir();
    const rbacPath = path.join(dir, 'rbac.yaml');
    fs.writeFileSync(
      rbacPath,
      `
tokens:
  - principal_id: escalated-viewer
    token_env: ESC_TOK
    role: viewer
    scopes:
      - proxmox:read
      - proxmox:mutate
  - principal_id: viewer-mutate-only
    token_env: ESC_TOK_2
    role: viewer
    scopes:
      - proxmox:mutate
`,
      { mode: 0o600 }
    );
    fs.chmodSync(rbacPath, 0o600);
    const tok1 = 'a'.repeat(32);
    const tok2 = 'b'.repeat(32);
    const p1 = authenticateHttpRequest(`Bearer ${tok1}`, {
      scopedTokensFile: rbacPath,
      env: { ESC_TOK: tok1, ESC_TOK_2: tok2 },
    });
    expect(p1).not.toBeNull();
    expect(p1?.scopes.has('proxmox:read')).toBe(true);
    expect(p1?.scopes.has('proxmox:mutate')).toBe(false);

    const p2 = authenticateHttpRequest(`Bearer ${tok2}`, {
      scopedTokensFile: rbacPath,
      env: { ESC_TOK: tok1, ESC_TOK_2: tok2 },
    });
    expect(p2).toBeNull();

    // JWT escalation check
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const now = Math.floor(Date.now() / 1000);
    const h = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
    const pl = Buffer.from(
      JSON.stringify({
        iss: 'https://idp.test',
        aud: 'mcp',
        sub: 'bob',
        exp: now + 300,
        mcp_role: 'viewer',
        scope: 'proxmox:read proxmox:mutate proxmox:semaphore',
      })
    ).toString('base64url');
    const sig = crypto.sign('sha256', Buffer.from(`${h}.${pl}`), privateKey).toString('base64url');
    const jwtPrincipal = authenticateHttpRequest(`Bearer ${h}.${pl}.${sig}`, {
      preloadedJwtPublicKeyPem: pubPem,
      jwtAlg: 'RS256',
      jwtIssuer: 'https://idp.test',
      jwtAudience: 'mcp',
    });
    expect(jwtPrincipal?.scopes.has('proxmox:read')).toBe(true);
    expect(jwtPrincipal?.scopes.has('proxmox:mutate')).toBe(false);
    expect(jwtPrincipal?.scopes.has('proxmox:semaphore')).toBe(false);
  });

  it('REQ-063: configDiff fails closed without .sha256 sidecar and preserves cpu key; SARIF confines output_dir', async () => {
    const dir = makeTempDir();
    const baseFile = path.join(dir, 'golden.json');
    fs.writeFileSync(baseFile, canonicalizeConfig({ cpu: 'host', cores: 4 }), { mode: 0o600 });
    fs.chmodSync(baseFile, 0o600);
    expect(canonicalizeConfig({ cpu: 'host', cores: 4 })).toContain('"cpu": "host"');
    expect(() => diffConfigAgainstBaseline({ cpu: 'kvm64', cores: 4 }, baseFile)).toThrow(
      /sha-?256|sidecar|missing/i
    );

    const secret = 'FAKE_TEST_ONLY_SIGNING_SECRET_0123456789ABCDEF';
    const handlers = createWave3Handlers({ planSigningSecret: secret });
    await expect(
      Promise.resolve(
        handlers.proxmox_export_compliance_sarif!(
          {
            target_id: 'pve-01',
            params: { output_dir: '/etc/escape-attempt' },
          },
          {
            inventory: { targets: [] },
            toolsetProfile: 'secops-audit',
            allowWrites: false,
          }
        )
      )
    ).rejects.toThrow(/export|allowed|outside|confined/i);
  });

  it('REQ-064 & REQ-068: throwing auditSink never crashes HTTP server, /metrics requires proxmox:audit, startup rejects bad bearer/CIDR & auto-on-HTTP', async () => {
    // Startup rejects weak bearer & bad CIDR immediately
    expect(() =>
      createStreamableHttpServer({
        auth: { bearerToken: 'short-token' },
      })
    ).toThrow(/32/);
    expect(() =>
      createStreamableHttpServer({
        auth: { bearerToken: 'x'.repeat(32) },
        allowedClientCidrs: ['not-a-cidr'],
      })
    ).toThrow(/CIDR|invalid/i);

    // Startup rejects PROXMOX_ALLOW_WRITES=true without explicit PROXMOX_PLAN_SIGNING_SECRET
    expect(() => loadRuntimeConfigFromEnv({ PROXMOX_ALLOW_WRITES: 'true' })).toThrow(
      /PROXMOX_PLAN_SIGNING_SECRET/
    );

    // Startup rejects approvalMode=auto on HTTP transport
    const autoCfg = loadRuntimeConfigFromEnv({
      PROXMOX_APPROVAL_MODE: 'auto',
      PROXMOX_HTTP_TOKEN: 'z'.repeat(32),
    });
    await expect(startMcpRuntime({ mode: 'http', config: autoCfg })).rejects.toThrow(/auto/i);

    // Throwing auditSink does NOT crash server + viewer gets 403 on /metrics while secops gets 200 with audit error counter
    const viewerTok = 'v'.repeat(32);
    const secopsTok = 's'.repeat(32);
    const dir = makeTempDir();
    const rbacPath = path.join(dir, 'rbac.yaml');
    fs.writeFileSync(
      rbacPath,
      `
tokens:
  - principal_id: viewer-1
    token_env: VIEWER_TOK
    role: viewer
  - principal_id: secops-1
    token_env: SECOPS_TOK
    role: secops
`,
      { mode: 0o600 }
    );
    fs.chmodSync(rbacPath, 0o600);
    const server = createStreamableHttpServer({
      auth: {
        scopedTokensFile: rbacPath,
        env: { VIEWER_TOK: viewerTok, SECOPS_TOK: secopsTok },
      },
      auditSink: () => {
        throw new Error('ENOSPC disk full');
      },
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    const { port } = server.address() as AddressInfo;
    try {
      const hz = await httpReq(port, 'GET', '/healthz', { Host: '127.0.0.1' });
      expect(hz.status).toBe(200);
      expect(hz.headers['strict-transport-security']).toBeUndefined();

      const viewerMetrics = await httpReq(port, 'GET', '/metrics', {
        Host: '127.0.0.1',
        Authorization: `Bearer ${viewerTok}`,
      });
      expect(viewerMetrics.status).toBe(403);

      const secopsMetrics = await httpReq(port, 'GET', '/metrics', {
        Host: '127.0.0.1',
        Authorization: `Bearer ${secopsTok}`,
      });
      expect(secopsMetrics.status).toBe(200);
      expect(secopsMetrics.body).toContain('mcp_proxmox_audit_errors_total');
    } finally {
      server.closeAllConnections();
      await new Promise<void>((r) => server.close(() => r()));
    }
  });

  it('REQ-065: OidcJwksVerifier skips outbound fetch on non-JWT garbage, enforces failure cooldown + stale-if-error; safeExternalFetch requires dnsLookupFn with fetchFn', async () => {
    let fetchCalls = 0;
    const verifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example.com/.well-known/jwks.json',
      issuer: 'https://idp.example.com',
      audience: 'mcp',
      dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchFn: async () => {
        fetchCalls += 1;
        return { ok: false, status: 503, text: async () => 'down' };
      },
    });
    expect(await verifier.verifyToken('garbage-not-a-jwt')).toBeNull();
    expect(fetchCalls).toBe(0);

    // safeExternalFetch requires dnsLookupFn whenever custom fetchFn is injected
    await expect(
      safeExternalFetch(new URL('https://pve.proxmox.com/pve-docs/api-viewer/apidoc.js'), {
        fetchFn: async () => new Response('{}', { status: 200 }),
      })
    ).rejects.toThrow(/dnsLookupFn/i);
  });

  it('REQ-066: blocks 6to4/Teredo/NAT64-local/TEST-NET-2/3, supports IPv6 target CIDR, redacts api_token/token/bare JWT/URL query secrets', () => {
    expect(isBlockedNonPublicIp('2002:c000:0201::1')).toBe(true);
    expect(isBlockedNonPublicIp('2001:0000:4136:e378::1')).toBe(true);
    expect(isBlockedNonPublicIp('64:ff9b:1::1')).toBe(true);
    expect(isBlockedNonPublicIp('198.51.100.1')).toBe(true);
    expect(isBlockedNonPublicIp('203.0.113.1')).toBe(true);
    expect(isBlockedNonPublicIp('93.184.216.34')).toBe(false);

    expect(
      validateTargetUrl('https://[fd00::1]:8006', { allowedCidrs: ['fd00::/8'] }).hostname
    ).toBe('[fd00::1]');

    const redacted = redactUnknown({
      api_token: 'secret-1',
      apiToken: 'secret-2',
      token: 'secret-3',
      id_token: 'secret-4',
      jwt: 'secret-5',
      'x-auth-token': 'secret-6',
      token_id: 'auditor@pve!ro',
      token_secret_env: 'PVE_SECRET',
    }) as Record<string, unknown>;
    expect(redacted.api_token).toBe(REDACTED_MARKER);
    expect(redacted.apiToken).toBe(REDACTED_MARKER);
    expect(redacted.token).toBe(REDACTED_MARKER);
    expect(redacted.id_token).toBe(REDACTED_MARKER);
    expect(redacted.jwt).toBe(REDACTED_MARKER);
    expect(redacted['x-auth-token']).toBe(REDACTED_MARKER);
    expect(redacted.token_id).toBe('auditor@pve!ro');
    expect(redacted.token_secret_env).toBe('PVE_SECRET');

    const bareJwt = redactString(
      'leaked eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1MSJ9.abcdef1234567890 here'
    );
    expect(bareJwt).not.toContain('eyJhbGciOiJSUzI1NiJ9');
    const urlTok = redactString('GET https://pve/api?token=supersecret&ticket=PVE:root:123');
    expect(urlTok).not.toContain('supersecret');
    expect(urlTok).not.toContain('PVE:root:123');
  });

  it('REQ-067: catches handler exceptions into redacted ERROR envelope, permits dry_run without ALLOW_WRITES, and fixes tool annotations', async () => {
    const diffTool = ALL_TOOL_DESCRIPTORS.find((t) => t.name === 'proxmox_diff_config')!;
    const bundleTool = ALL_TOOL_DESCRIPTORS.find(
      (t) => t.name === 'proxmox_export_remediation_bundle'
    )!;
    const backupTool = ALL_TOOL_DESCRIPTORS.find(
      (t) => t.name === 'proxmox_trigger_backup_or_verify'
    )!;
    expect(diffTool.annotations.readOnlyHint).toBe(true);
    expect(bundleTool.annotations.readOnlyHint).toBe(true);
    expect(backupTool.annotations.destructiveHint).toBe(false);

    // Handler exception -> redacted structured ERROR envelope
    const srv = createProxmoxMcpServer({
      toolsetProfile: 'full',
      allowWrites: false,
      handlers: {
        proxmox_list_targets: () => {
          throw new Error('Boom PVEAPIToken=root@pam!a=leaked-val');
        },
      },
    });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await srv.connect(st);
    const client = new Client({ name: 'err-test', version: '1.0.0' });
    await client.connect(ct);
    try {
      const res = await client.callTool({ name: 'proxmox_list_targets', arguments: {} });
      const sc = res.structuredContent as Record<string, unknown> | undefined;
      expect(sc?.status).toBe('ERROR');
      expect(sc?.ok).toBe(false);
      expect(String(sc?.summary)).not.toContain('leaked-val');
      expect(String(sc?.summary)).toContain(REDACTED_MARKER);
    } finally {
      await client.close();
      await srv.close();
    }

    // dry_run=true permitted when PROXMOX_ALLOW_WRITES=false (zero mutating network calls)
    const config = loadRuntimeConfigFromEnv({
      PROXMOX_ALLOW_WRITES: 'false',
      PROXMOX_TOOLSET_PROFILE: 'full',
    });
    const inv = {
      targets: [
        {
          id: 'pve-01',
          name: 'PVE 01',
          kind: 'pve' as const,
          host: 'https://10.10.0.10:8006',
          port: 8006,
          tokenId: 'auditor@pve!ro',
          tokenSecretEnv: 'PVE_SECRET',
          allowWrites: false,
          tags: [],
        },
      ],
    };
    const handlers = createFullRuntimeHandlers(
      { ...config, inventory: inv },
      {
        env: { PVE_SECRET: 'tok' },
        clientOptions: {
          fetchFn: async (url, init) => {
            if (init.method !== 'GET') {
              throw new Error(`Unexpected mutating call ${init.method} ${url}`);
            }
            return {
              status: 200,
              ok: true,
              text: async () => JSON.stringify({ data: { tags: '' } }),
            };
          },
        },
      }
    );
    const drySrv = createProxmoxMcpServer({
      inventory: inv,
      toolsetProfile: 'full',
      allowWrites: false,
      handlers,
    });
    const [ct2, st2] = InMemoryTransport.createLinkedPair();
    await drySrv.connect(st2);
    const c2 = new Client({ name: 'dry-test', version: '1.0.0' });
    await c2.connect(ct2);
    try {
      const dryRes = await c2.callTool({
        name: 'proxmox_manage_snapshot',
        arguments: {
          target_id: 'pve-01',
          dry_run: true,
          params: { action: 'create', node: 'pve1', kind: 'qemu', vmid: 101, snapname: 'pre-1' },
        },
      });
      const sc = dryRes.structuredContent as Record<string, unknown> | undefined;
      expect(sc?.ok).toBe(true);
      expect(sc?.status).toBe('OK');
    } finally {
      await c2.close();
      await drySrv.close();
    }
  });

  it('REQ-057 & REQ-058: PlanStore enforces LRU eviction, expiry pruning, code mismatch, replay block, and elicitation decline', async () => {
    const secret = 'plan-store-secret-0123456789abcdef0123';
    const baseNow = 1_766_000_000_000;
    const store = new PlanStore(2);
    const makePlan = (id: string, ttlSeconds = 60) =>
      createSignedRemediationPlan(
        {
          targetId: 'pve-01',
          action: 'enable_datacenter_firewall',
          resourceId: id,
          findingIds: [],
          tags: [],
          ttlSeconds,
        },
        secret,
        baseNow
      );
    const p1 = makePlan('r1', 10);
    const p2 = makePlan('r2', 300);
    const p3 = makePlan('r3', 300);
    const r1 = store.put(p1, secret, baseNow);
    const r2 = store.put(p2, secret, baseNow);
    expect(store.size()).toBe(2);
    // Active eviction drops oldest (p1) when full
    const r3 = store.put(p3, secret, baseNow);
    expect(store.size()).toBe(2);
    expect(store.peek(r1.planId, baseNow)).toBeNull();
    expect(store.peek(r2.planId, baseNow)?.planId).toBe(r2.planId);
    // Expired plan prunes when another entry is inserted
    const p4 = makePlan('r4', 300);
    const r4 = store.put(p4, secret, baseNow + 301_000);
    expect(store.peek(r3.planId, baseNow + 301_000)).toBeNull();
    expect(store.peek(r4.planId, baseNow + 301_000)).toBeNull();
    // Missing or empty/wrong approval code fails closed
    const p5 = makePlan('r5', 300);
    const r5 = store.put(p5, secret, baseNow);
    expect(() =>
      store.consume({
        planId: r5.planId,
        approvalCode: '',
        signingSecret: secret,
        nowMs: baseNow,
        requireCode: true,
      })
    ).toThrow(/Approval code mismatch/i);
    expect(() =>
      store.consume({
        planId: 'plan_missing',
        signingSecret: secret,
        nowMs: baseNow,
        requireCode: false,
      })
    ).toThrow(/not found/i);
    const consumed = store.consume({
      planId: r5.planId,
      approvalCode: r5.approvalCode,
      signingSecret: secret,
      nowMs: baseNow,
      requireCode: true,
    });
    expect(consumed.planId).toBe(r5.planId);
    // Declined human elicitation fails closed (both guest and non-guest plans)
    const guestPlan = createSignedRemediationPlan(
      {
        targetId: 'pve-01',
        action: 'enable_guest_firewall',
        resourceId: 'vm-105',
        guest: { node: 'pve1', kind: 'qemu', vmid: 105 },
        findingIds: ['PVE-SEC-13'],
        tags: [],
      },
      secret,
      baseNow
    );
    const noopCb = {
      takePreSnapshot: async () => 's',
      applyMutation: async () => ({}),
      verifyPostFix: async () => true,
      rollback: async () => true,
    };
    await expect(
      executeSafeModePlan(
        guestPlan,
        secret,
        { approvalMode: 'elicitation-required', elicitApproval: async () => false, nowMs: baseNow },
        noopCb
      )
    ).rejects.toThrow(/declined/i);
  });

  it('REQ-059: enable_guest_firewall targets guest firewall/options, rejects missing guest, and config rollback verifies GET state', async () => {
    const secret = 'guest-fw-secret-0123456789abcdef01234';
    const target = {
      id: 'pve-01',
      name: 'PVE 01',
      kind: 'pve' as const,
      host: 'https://10.10.0.10:8006',
      port: 8006,
      tokenId: 'ops@pve!rw',
      tokenSecretEnv: 'PVE_SECRET',
      allowWrites: true,
      tags: [],
    };
    expect(() =>
      createSignedRemediationPlan(
        {
          targetId: 'pve-01',
          action: 'enable_guest_firewall',
          resourceId: 'vm-105',
          findingIds: [],
          tags: [],
        },
        secret
      )
    ).toThrow(/guest/i);

    const guestPlan = createSignedRemediationPlan(
      {
        targetId: 'pve-01',
        action: 'enable_guest_firewall',
        resourceId: 'vm-105',
        guest: { node: 'pve1', kind: 'qemu', vmid: 105 },
        findingIds: ['PVE-SEC-13'],
        tags: [],
      },
      secret
    );
    expect(guestPlan.endpoint).toBe('/api2/json/nodes/pve1/qemu/105/firewall/options');

    // Config rollback verifies GET failure returns false and empty body + empty previous returns false
    let getShouldFail = false;
    const pool = new TargetClientPool({
      env: { PVE_SECRET: 'tok' },
      clientOptions: {
        fetchFn: async (_url, init) => {
          if (init.method === 'GET' && getShouldFail) {
            return { status: 500, ok: false, text: async () => 'err' };
          }
          if (init.method === 'GET') {
            return { status: 200, ok: true, text: async () => JSON.stringify({ data: {} }) };
          }
          return { status: 200, ok: true, text: async () => JSON.stringify({ data: null }) };
        },
      },
    });
    // enable_guest_firewall curated callbacks execute against /nodes/{n}/{kind}/{vmid}/firewall/options
    const guestFwCb = createLiveSafeModeCallbacks({
      target,
      clientPool: pool,
      plan: guestPlan,
      params: {},
    });
    const fwApplied = await guestFwCb.applyMutation();
    expect(fwApplied.endpoint).toBe('/api2/json/nodes/pve1/qemu/105/firewall/options');

    // Malformed percent-encoding in mutation endpoint & invalid guest vmid < 100 fail closed
    expect(() =>
      createLiveSafeModeCallbacks({
        target,
        clientPool: pool,
        plan: guestPlan,
        params: { endpoint: '/api2/json/%ZZ/bad' },
      })
    ).toThrow(/percent-encoding/i);
    expect(() =>
      createSignedRemediationPlan(
        {
          targetId: 'pve-01',
          action: 'enable_guest_firewall',
          resourceId: 'vm-1',
          guest: { node: 'pve1', kind: 'lxc', vmid: 10 },
          findingIds: [],
          tags: [],
        },
        secret
      )
    ).toThrow(/vmid >= 100/i);

    // LXC IaC-managed plan emits proxmox_virtual_environment_container HCL snippet
    const lxcIacPlan = createSignedRemediationPlan(
      {
        targetId: 'pve-01',
        action: 'enable_guest_firewall',
        resourceId: 'lxc-200',
        guest: { node: 'pve1', kind: 'lxc', vmid: 200 },
        findingIds: [],
        tags: ['terraform'],
      },
      secret
    );
    expect(lxcIacPlan.iacHclSnippet).toContain('proxmox_virtual_environment_container');

    const emptyBodyPlan = createSignedRemediationPlan(
      {
        targetId: 'pve-01',
        action: 'noop_put',
        resourceId: 'cluster',
        findingIds: [],
        tags: [],
        method: 'PUT',
        endpoint: '/api2/json/cluster/options',
        body: {},
      },
      secret
    );
    const emptyCb = createLiveSafeModeCallbacks({
      target,
      clientPool: pool,
      plan: emptyBodyPlan,
      params: { endpoint: '/api2/json/cluster/options', method: 'PUT', body: {} },
    });
    await emptyCb.takePreSnapshot();
    expect(await emptyCb.rollback('cfg_none')).toBe(false);

    const addedKeyPlan = createSignedRemediationPlan(
      {
        targetId: 'pve-01',
        action: 'enable_datacenter_firewall',
        resourceId: 'cluster',
        findingIds: [],
        tags: [],
      },
      secret
    );
    const addedCb = createLiveSafeModeCallbacks({
      target,
      clientPool: pool,
      plan: addedKeyPlan,
      params: {},
    });
    await addedCb.takePreSnapshot();
    getShouldFail = true;
    expect(await addedCb.rollback('cfg_fail')).toBe(false);
  });

  it('REQ-062 & REQ-063: Semaphore handles streaming/non-JSON/redacted errors/replay/stale tasks and complianceExport blocks symlinks', async () => {
    const dir = makeTempDir();
    const outside = makeTempDir();
    const escapeLink = path.join(dir, 'escape');
    fs.symlinkSync(outside, escapeLink);
    expect(() => assertConfinedExportDir(escapeLink, dir)).toThrow(/symlink/i);
    const subOk = assertConfinedExportDir('reports', dir);
    expect(subOk.startsWith(fs.realpathSync(dir))).toBe(true);

    const fileLink = path.join(dir, 'bad.sarif');
    fs.symlinkSync(path.join(outside, 'target.sarif'), fileLink);
    expect(() => writeFileAtomic0600NoFollow(fileLink, '{}')).toThrow(/symlink/i);

    let now = 1_766_000_000_000;
    const task55End = new Date(now - 20 * 60_000).toISOString();
    const task56End = new Date(now - 60_000).toISOString();
    const streamClient = new SemaphoreRestClient({
      baseUrl: 'https://sem.corp.local',
      apiToken: 'sem-secret-token',
      projectId: 1,
      allowedTemplateIds: [10],
      nowMs: () => now,
      fetchFn: async (url) => {
        if (url.endsWith('/templates')) {
          const stream = new ReadableStream<Uint8Array>({
            start(c) {
              c.enqueue(Buffer.from('[{"id":10,"name":"h","playbook":"h.yml"}]'));
              c.close();
            },
          });
          return { status: 200, ok: true, body: stream, text: async () => '' };
        }
        if (url.endsWith('/tasks/55')) {
          return {
            status: 200,
            ok: true,
            text: async () =>
              JSON.stringify({
                id: 55,
                template_id: 10,
                status: 'success',
                dry_run: true,
                end: task55End,
              }),
          };
        }
        if (url.endsWith('/tasks/56')) {
          return {
            status: 200,
            ok: true,
            text: async () =>
              JSON.stringify({
                id: 56,
                template_id: 10,
                status: 'success',
                dry_run: true,
                end: task56End,
              }),
          };
        }
        return {
          status: 200,
          ok: true,
          text: async () => JSON.stringify({ id: 90, status: 'ok' }),
        };
      },
    });
    expect(await streamClient.listAllowlistedTemplates()).toHaveLength(1);
    // Stale > 15m dry_run_task_id rejected
    await expect(
      streamClient.dispatchTemplate({ templateId: 10, mode: 'apply', dryRunTaskId: 55 })
    ).rejects.toThrow(/fresh completed --check/i);
    // Single-use dry_run_task_id succeeds once then rejects replay, then prunes after TTL
    expect(
      (await streamClient.dispatchTemplate({ templateId: 10, mode: 'apply', dryRunTaskId: 56 }))
        .taskId
    ).toBe(90);
    await expect(
      streamClient.dispatchTemplate({ templateId: 10, mode: 'apply', dryRunTaskId: 56 })
    ).rejects.toThrow(/already consumed/i);
    now += 16 * 60_000;
    await expect(
      streamClient.dispatchTemplate({ templateId: 10, mode: 'apply', dryRunTaskId: 56 })
    ).rejects.toThrow(/fresh completed --check/i);

    // Non-JSON 200 body & raw network throw redacted
    const badJsonClient = new SemaphoreRestClient({
      baseUrl: 'https://sem.corp.local',
      apiToken: 'sem-tok',
      projectId: 1,
      allowedTemplateIds: [10],
      fetchFn: async () => ({
        status: 200,
        ok: true,
        text: async () => '<html>Bearer secret-html-tok</html>',
      }),
    });
    await expect(badJsonClient.listAllowlistedTemplates()).rejects.toThrow(/non-JSON/i);

    const netErrClient = new SemaphoreRestClient({
      baseUrl: 'https://sem.corp.local',
      apiToken: 'sem-tok',
      projectId: 1,
      allowedTemplateIds: [10],
      fetchFn: async () => {
        throw new Error('connect fail Bearer leak-token-999');
      },
    });
    try {
      await netErrClient.listAllowlistedTemplates();
      expect.fail('expected error');
    } catch (err) {
      expect(String(err)).not.toContain('leak-token-999');
    }
  });

  it('REQ-064..REQ-068: covers rate-limiter eviction, audit sink close/onError, trustedProxies, target DNS CIDR, OIDC stale-if-error, RBAC & wave3 edges', async () => {
    // Rate limiter maxBuckets eviction & inactive pruning
    let rlNow = 10_000;
    const limiter = new HttpSlidingWindowRateLimiter({
      maxRequests: 5,
      windowMs: 1_000,
      maxBuckets: 2,
      nowMs: () => rlNow,
    });
    expect(limiter.allow('10.0.0.1')).toBe(true);
    expect(limiter.allow('10.0.0.2')).toBe(true);
    expect(limiter.allow('10.0.0.3')).toBe(true);
    expect(limiter.bucketCount()).toBe(2);
    rlNow += 2_000;
    expect(limiter.allow('10.0.0.4')).toBe(true);
    expect(limiter.bucketCount()).toBe(1);

    // NDJSON audit sink close() & onError callback
    const dir = makeTempDir();
    const auditErrors: unknown[] = [];
    const sink = createNdjsonAuditSink(path.join(dir, 'a.ndjson'), (e) => auditErrors.push(e));
    sink({
      ts: '2026-12-23T00:00:00Z',
      method: 'GET',
      path: '/healthz',
      status: 200,
      clientIp: '127.0.0.1',
      principalId: 'anon',
      durationMs: 1,
    });
    void sink.close?.();
    void sink.close?.();
    const badLink = path.join(dir, 'sym.ndjson');
    fs.symlinkSync('/nonexistent/target', badLink);
    const badSink = createNdjsonAuditSink(badLink, (e) => auditErrors.push(e));
    badSink({
      ts: '2026-12-23T00:00:00Z',
      method: 'GET',
      path: '/healthz',
      status: 200,
      clientIp: '127.0.0.1',
      principalId: 'anon',
      durationMs: 1,
    });
    expect(auditErrors.length).toBeGreaterThanOrEqual(1);

    // HTTP trustedProxies X-Forwarded-For + https publicOrigin HSTS + invalid trustedProxies rejected
    expect(() =>
      createStreamableHttpServer({
        auth: { bearerToken: 'B'.repeat(32) },
        trustedProxies: ['not-a-cidr'],
      })
    ).toThrow(/CIDR/i);
    const proxySrv = createStreamableHttpServer({
      auth: { bearerToken: 'B'.repeat(32), defaultRole: 'secops' },
      publicOrigin: 'https://mcp.corp.local/mcp',
      allowedClientCidrs: ['10.20.0.0/24'],
      trustedProxies: ['127.0.0.0/8'],
    });
    await new Promise<void>((resolve) => proxySrv.listen(0, '127.0.0.1', resolve));
    const pPort = (proxySrv.address() as AddressInfo).port;
    try {
      const okXff = await httpReq(pPort, 'GET', '/healthz', {
        'x-forwarded-for': '192.168.1.1, 10.20.0.5',
      });
      expect(okXff.status).toBe(200);
      expect(okXff.headers['strict-transport-security']).toContain('max-age=');
      const spoofedLeftmostXff = await httpReq(pPort, 'GET', '/healthz', {
        'x-forwarded-for': '10.20.0.5, 192.168.1.1',
      });
      expect(spoofedLeftmostXff.status).toBe(403);
      const blockedXff = await httpReq(pPort, 'GET', '/healthz', {
        'x-forwarded-for': '10.99.0.1',
      });
      expect(blockedXff.status).toBe(403);
      // Direct loopback /healthz stays 200 per REQ-112, while /metrics without XFF from proxy-only CIDR rejects 403
      const directHealthz = await httpReq(pPort, 'GET', '/healthz');
      expect(directHealthz.status).toBe(200);
      const missingXffMetrics = await httpReq(pPort, 'GET', '/metrics');
      expect(missingXffMetrics.status).toBe(403);
    } finally {
      await new Promise<void>((resolve) => proxySrv.close(() => resolve()));
    }

    // assertTargetDnsAllowed: no cidrs, direct IPv6 allowed/blocked, hostname resolved allowed/blocked/empty
    await assertTargetDnsAllowed(new URL('https://pve.local:8006'), {});
    await assertTargetDnsAllowed(new URL('https://[fd00::1]:8006'), { allowedCidrs: ['fd00::/8'] });
    await expect(
      assertTargetDnsAllowed(new URL('https://[fd00::1]:8006'), { allowedCidrs: ['10.0.0.0/8'] })
    ).rejects.toThrow(/outside configured/i);
    await assertTargetDnsAllowed(
      new URL('https://pve.corp.local:8006'),
      { allowedCidrs: ['10.10.0.0/16'] },
      async () => [{ address: '10.10.1.5' }]
    );
    await expect(
      assertTargetDnsAllowed(
        new URL('https://pve.corp.local:8006'),
        { allowedCidrs: ['10.10.0.0/16'] },
        async () => [{ address: '192.168.1.5' }]
      )
    ).rejects.toThrow(/outside configured/i);
    await expect(
      assertTargetDnsAllowed(
        new URL('https://pve.corp.local:8006'),
        { allowedCidrs: ['10.10.0.0/16'] },
        async () => []
      )
    ).rejects.toThrow(/DNS resolution failed/i);

    // OIDC JWKS: streaming cap, failure cooldown + stale-if-error on 503 and network error
    const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const jwk = { ...ec.publicKey.export({ format: 'jwk' }), kid: 'k-stale' };
    let oidcNow = 1_766_000_000_000;
    const signEc = () => {
      const h = Buffer.from(JSON.stringify({ alg: 'ES256', kid: 'k-stale' })).toString('base64url');
      const p = Buffer.from(
        JSON.stringify({
          iss: 'https://idp.example.com',
          aud: 'mcp',
          sub: 'alice',
          mcp_role: 'viewer',
          scope: 'proxmox:read',
          exp: Math.floor(oidcNow / 1000) + 3600,
        })
      ).toString('base64url');
      const sig = crypto.sign('sha256', Buffer.from(`${h}.${p}`), {
        key: ec.privateKey,
        dsaEncoding: 'ieee-p1363',
      });
      return `${h}.${p}.${sig.toString('base64url')}`;
    };
    let mode: 'ok' | '503' | 'throw' = 'ok';
    let hits = 0;
    const staleVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example.com/jwks.json',
      issuer: 'https://idp.example.com',
      audience: 'mcp',
      expectedAlg: 'ES256',
      cacheTtlSeconds: 60,
      refreshCooldownMs: 30_000,
      staleIfErrorMs: 15 * 60_000,
      nowMs: () => oidcNow,
      dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchFn: async () => {
        hits += 1;
        if (mode === '503') {
          return { ok: false, status: 503, text: async () => 'down' };
        }
        if (mode === 'throw') {
          throw new Error('ECONNRESET');
        }
        const stream = new ReadableStream<Uint8Array>({
          start(c) {
            c.enqueue(Buffer.from(JSON.stringify({ keys: [jwk] })));
            c.close();
          },
        });
        return { ok: true, status: 200, body: stream, text: async () => '' };
      },
    });
    expect((await staleVerifier.verifyToken(signEc()))?.principalId).toBe('alice');
    expect(hits).toBe(1);
    // Expire positive cache -> 503 falls back to stale-if-error; subsequent call within 30s cooldown skips fetch
    oidcNow += 61_000;
    mode = '503';
    expect((await staleVerifier.verifyToken(signEc()))?.principalId).toBe('alice');
    expect(hits).toBe(2);
    expect((await staleVerifier.verifyToken(signEc()))?.principalId).toBe('alice');
    expect(hits).toBe(2);
    // Past cooldown -> network throw falls back to stale-if-error
    oidcNow += 31_000;
    mode = 'throw';
    expect((await staleVerifier.verifyToken(signEc()))?.principalId).toBe('alice');
    expect(hits).toBe(3);

    // Non-object JWKS payload and single-key JWKS without kid in JWT header
    const noKidJwt = (() => {
      const h = Buffer.from(JSON.stringify({ alg: 'ES256' })).toString('base64url');
      const p = Buffer.from(
        JSON.stringify({
          iss: 'https://idp.example.com',
          aud: 'mcp',
          sub: 'nokid',
          mcp_role: 'viewer',
          scope: 'proxmox:read',
          exp: Math.floor(oidcNow / 1000) + 3600,
        })
      ).toString('base64url');
      const sig = crypto.sign('sha256', Buffer.from(`${h}.${p}`), {
        key: ec.privateKey,
        dsaEncoding: 'ieee-p1363',
      });
      return `${h}.${p}.${sig.toString('base64url')}`;
    })();
    const singleKeyVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example.com/jwks.json',
      issuer: 'https://idp.example.com',
      audience: 'mcp',
      expectedAlg: 'ES256',
      nowMs: () => oidcNow,
      dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchFn: async () => ({
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ keys: [jwk] }),
      }),
    });
    expect((await singleKeyVerifier.verifyToken(noKidJwt))?.principalId).toBe('nokid');

    const nullJwksVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example.com/jwks.json',
      issuer: 'https://idp.example.com',
      audience: 'mcp',
      expectedAlg: 'ES256',
      nowMs: () => oidcNow,
      dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchFn: async () => ({ ok: true, status: 200, text: async () => 'null' }),
    });
    expect(await nullJwksVerifier.verifyToken(noKidJwt)).toBeNull();

    // Direct-IP JWKS URL + ambiguous multi-key JWKS without kid -> returns null cleanly
    const multiKeyVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://93.184.216.34/jwks.json',
      issuer: 'https://idp.example.com',
      audience: 'mcp',
      expectedAlg: 'ES256',
      nowMs: () => oidcNow,
      fetchFn: async () => ({
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ keys: [jwk, { ...jwk, kid: 'k-2' }] }),
      }),
    });
    expect(await multiKeyVerifier.verifyToken(noKidJwt)).toBeNull();

    // Non-array keys field in JWKS JSON -> returns null cleanly
    const badKeysVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://93.184.216.34/jwks.json',
      issuer: 'https://idp.example.com',
      audience: 'mcp',
      expectedAlg: 'ES256',
      nowMs: () => oidcNow,
      fetchFn: async () => ({
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ keys: 'not-array' }),
      }),
    });
    expect(await badKeysVerifier.verifyToken(noKidJwt)).toBeNull();
  });

  it('REQ-061..REQ-068: covers RBAC startup validation, bootstrap NVD/proxy config, wave3 edges & server elicitation override', async () => {
    const dir = makeTempDir();
    const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });

    // RBAC startup validation & parseMcpScopesCsv & bootstrap invalid JWT alg + NVD wiring
    expect(() => validateAndCompileHttpAuth({})).toThrow(/at least one valid auth/i);
    expect(() =>
      validateAndCompileHttpAuth({
        preloadedJwtPublicKeyPem: ec.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      })
    ).toThrow(/PROXMOX_JWT_ISSUER/i);
    expect(() =>
      validateAndCompileHttpAuth({ oidcJwksUrl: 'https://idp.example.com/jwks.json' })
    ).toThrow(/PROXMOX_JWT_ISSUER/i);
    expect(parseMcpScopesCsv(undefined).has('proxmox:audit')).toBe(true);
    expect(() => parseMcpScopesCsv('proxmox:invalid')).toThrow(/Unknown MCP scope/i);
    expect(() => loadRuntimeConfigFromEnv({ PROXMOX_JWT_ALG: 'HS256' })).toThrow(/Unsupported/i);
    const nvdCfg = loadRuntimeConfigFromEnv({
      PROXMOX_NVD_ENABLED: 'true',
      PROXMOX_OFFLINE: 'false',
      PROXMOX_HTTP_TRUSTED_PROXIES: '127.0.0.0/8',
      PROXMOX_HTTP_PUBLIC_ORIGIN: 'https://mcp.corp.local',
    });
    expect(nvdCfg.nvdEnabled).toBe(true);
    expect(Object.keys(createFullRuntimeHandlers(nvdCfg))).toHaveLength(30);

    // Wave 3 handler edges: missing plan_id, unknown plan_id, missing principal, UPID_TIMEOUT summary, semaphore target_id unknown & dry_run=true, live SARIF
    const w3Secret = 'wave3-edge-secret-0123456789abcdef012';
    const roTarget = {
      id: 'pve-ro',
      name: 'PVE RO',
      kind: 'pve' as const,
      host: 'https://10.10.0.10:8006',
      port: 8006,
      tokenId: 'aud@pve!ro',
      tokenSecretEnv: 'PVE_RO_SEC',
      allowWrites: false,
      tags: [],
    };
    const rwTarget = { ...roTarget, id: 'pve-rw', allowWrites: true };
    const w3Pool = new TargetClientPool({
      env: { PVE_RO_SEC: 'tok' },
      clientOptions: {
        fetchFn: async () => ({
          status: 200,
          ok: true,
          text: async () => JSON.stringify({ data: [] }),
        }),
      },
    });
    const semMock = new SemaphoreRestClient({
      baseUrl: 'https://sem.corp.local',
      apiToken: 'sem-tok',
      projectId: 1,
      allowedTemplateIds: [10],
      fetchFn: async () => ({
        status: 200,
        ok: true,
        text: async () => JSON.stringify({ id: 7, status: 'waiting' }),
      }),
    });
    const w3Codes = new Map<string, string>();
    const w3 = createWave3Handlers({
      planSigningSecret: w3Secret,
      exportDir: dir,
      clientPool: w3Pool,
      semaphoreClient: semMock,
      approvalCodeNotifier: (i) => w3Codes.set(i.planId, i.approvalCode),
      safeModeCallbacksFactory: () => ({
        takePreSnapshot: async () => 'snap-u',
        applyMutation: async () => {
          throw new ProxmoxSecurityError('UPID_TIMEOUT', 'Task timed out', EXIT_TRANSPORT);
        },
        verifyPostFix: async () => true,
        rollback: async () => true,
      }),
    });
    const adminCtx = {
      inventory: { targets: [roTarget, rwTarget] },
      toolsetProfile: 'full' as const,
      allowWrites: true,
      principal: {
        principalId: 'adm',
        authMethod: 'stdio_local' as const,
        role: 'admin' as const,
        scopes: new Set([
          'proxmox:read' as const,
          'proxmox:audit' as const,
          'proxmox:mutate' as const,
          'proxmox:semaphore' as const,
        ]),
        toolsetProfile: 'full' as const,
      },
    };
    await expect(w3.proxmox_apply_planned_change!({}, adminCtx)).rejects.toThrow(/plan_id/i);
    await expect(
      w3.proxmox_apply_planned_change!({ params: { plan_id: 'plan_nope' } }, adminCtx)
    ).rejects.toThrow(/not found/i);
    const pTimeout = await w3.proxmox_plan_remediation!(
      {
        target_id: 'pve-rw',
        params: {
          action: 'enable_datacenter_firewall',
          method: 'PUT',
          endpoint: '/api2/json/cluster/firewall/options',
          body: { enable: 1 },
          ttlSeconds: 120,
        },
      },
      adminCtx
    );
    const pTimeoutId = String(pTimeout.data.plan_id);
    await expect(
      w3.proxmox_apply_planned_change!(
        { params: { plan_id: pTimeoutId } },
        { inventory: adminCtx.inventory, toolsetProfile: 'full', allowWrites: true }
      )
    ).rejects.toThrow(/authenticated principal/i);
    const unknownEnv = await w3.proxmox_apply_planned_change!(
      { params: { plan_id: pTimeoutId, approval_code: w3Codes.get(pTimeoutId) } },
      adminCtx
    );
    expect(unknownEnv.summary).toContain('UNKNOWN');

    // Semaphore dry_run=true forces check mode, unknown target_id rejected, ro target_id blocked on apply
    const semDry = await w3.proxmox_semaphore_run_template!(
      { dry_run: true, params: { template_id: 10, mode: 'apply', message: 'check' } },
      adminCtx
    );
    expect(semDry.ok).toBe(true);
    await expect(
      w3.proxmox_semaphore_run_template!(
        { target_id: 'missing', params: { template_id: 10, mode: 'apply', dry_run_task_id: 1 } },
        adminCtx
      )
    ).rejects.toThrow(/Unknown target/i);
    await expect(
      w3.proxmox_semaphore_run_template!(
        { target_id: 'pve-ro', params: { template_id: 10, mode: 'apply', dry_run_task_id: 1 } },
        adminCtx
      )
    ).rejects.toThrow(/WRITES_DISABLED/i);

    // Live SARIF computation via clientPool + server elicitApprovalOverride wiring
    const liveSarif = await w3.proxmox_export_compliance_sarif!(
      { target_id: 'pve-ro', params: { output_dir: dir } },
      adminCtx
    );
    expect(liveSarif.ok).toBe(true);
    let elicitedMsg = '';
    const srvWithElicit = createProxmoxMcpServer({
      inventory: adminCtx.inventory,
      allowWrites: true,
      principal: adminCtx.principal,
      elicitApprovalOverride: async (msg) => {
        elicitedMsg = msg;
        return true;
      },
      handlers: {
        proxmox_get_cluster_health: async (_args, ctx) => {
          const ok = (await ctx.elicitApproval?.('confirm?')) ?? false;
          return {
            ok,
            tool: 'proxmox_get_cluster_health',
            status: 'OK',
            summary: 'ok',
            data: {},
            warnings: [],
          };
        },
      },
    });
    const [ct3, st3] = InMemoryTransport.createLinkedPair();
    await srvWithElicit.connect(st3);
    const c3 = new Client({ name: 'elicit-test', version: '1.0.0' });
    await c3.connect(ct3);
    try {
      const r = await c3.callTool({ name: 'proxmox_get_cluster_health', arguments: {} });
      expect((r.structuredContent as Record<string, unknown>).ok).toBe(true);
      expect(elicitedMsg).toBe('confirm?');
    } finally {
      await c3.close();
      await srvWithElicit.close();
    }

    // Semaphore check mode allowed when allowWrites=false; apply mode blocked as WRITES_DISABLED
    const semRoSrv = createProxmoxMcpServer({
      inventory: adminCtx.inventory,
      allowWrites: false,
      principal: adminCtx.principal,
      handlers: {
        proxmox_semaphore_run_template: w3.proxmox_semaphore_run_template!,
      },
    });
    const [ct4, st4] = InMemoryTransport.createLinkedPair();
    await semRoSrv.connect(st4);
    const c4 = new Client({ name: 'sem-ro-test', version: '1.0.0' });
    await c4.connect(ct4);
    try {
      const checkOk = await c4.callTool({
        name: 'proxmox_semaphore_run_template',
        arguments: { params: { template_id: 10, mode: 'check' } },
      });
      expect((checkOk.structuredContent as Record<string, unknown>).ok).toBe(true);
      const applyBlocked = await c4.callTool({
        name: 'proxmox_semaphore_run_template',
        arguments: { params: { template_id: 10, mode: 'apply', dry_run_task_id: 7 } },
      });
      expect((applyBlocked.structuredContent as Record<string, unknown>).status).toBe(
        'WRITES_DISABLED'
      );
      const snapBlocked = await c4.callTool({
        name: 'proxmox_manage_snapshot',
        arguments: {
          target_id: 'pve-ro',
          dry_run: false,
          params: { action: 'create', node: 'pve1', kind: 'qemu', vmid: 101, snapname: 'pre-1' },
        },
      });
      expect((snapBlocked.structuredContent as Record<string, unknown>).status).toBe(
        'WRITES_DISABLED'
      );
    } finally {
      await c4.close();
      await semRoSrv.close();
    }
  });
});
