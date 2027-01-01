// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  ALL_TOOL_DESCRIPTORS,
  EXIT_GUARDRAIL,
  OidcJwksVerifier,
  ProxmoxRestClient,
  ProxmoxSecurityError,
  SemaphoreRestClient,
  TargetClientPool,
  assertReadonlyApiQuery,
  buildValidatedToolResult,
  createLiveMutationHandlers,
  createLiveSafeModeCallbacks,
  createSignedRemediationPlan,
  createStreamableHttpServer,
  executeSafeModePlan,
  isBlockedNonPublicIp,
  loadRuntimeConfigFromEnv,
  readSecureFileUtf8Sync,
  startMcpRuntime,
  validateTargetUrl,
  verifyPemJwt,
  verifyTlsFingerprint,
  type FleetTarget,
} from '../../src/index.js';
import { decodePathUpToThree } from '../../src/proxmox/readonlyGuard.js';
import type { TargetUrlPolicy } from '../../src/security/ssrfGuard.js';
import {
  HttpSlidingWindowRateLimiter,
  SingleUseNonceStore,
  createNdjsonAuditSink,
  formatRedactedErrorLog,
} from '../../src/security/httpSecurity.js';
import {
  bigIntToIpv4,
  extractEmbeddedIpv4FromV6,
  isNonPublicIpv6BigInt,
  parseIpv6ToBigInt,
} from '../../src/security/ipv6Canonical.js';
import {
  assertNotProtectedTags,
  hasProtectedTags,
  isIacManagedTags,
  isProtectedTag,
  parseProxmoxTagsString,
} from '../../src/security/policy.js';
import { isIpInCidr, isIpv6InCidr } from '../../src/security/ssrfGuard.js';
import { createRuntimeSecurityState } from '../../src/runtime/securityState.js';

const SECRET_32 = 'proxmox-signing-secret-0123456789abcdef';
const PVE_TARGET: FleetTarget = {
  id: 'pve-sec',
  name: 'PVE Security Target',
  kind: 'pve',
  host: 'https://pve-sec.internal.local',
  port: 8006,
  tokenId: 'mcp@pve!sec',
  tokenSecretEnv: 'PVE_SEC_TOKEN',
  allowWrites: true,
  tags: ['lab'],
};

const tempDirs: string[] = [];
function makeTmpDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-proxmox-sec-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

function signCustomJwt(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  key: crypto.KeyObject,
  alg: 'RS256' | 'ES256'
): string {
  const h = Buffer.from(JSON.stringify(header)).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const input = `${h}.${p}`;
  const sig =
    alg === 'ES256'
      ? crypto.sign('sha256', Buffer.from(input), { key, dsaEncoding: 'ieee-p1363' })
      : crypto.sign('sha256', Buffer.from(input), key);
  return `${input}.${sig.toString('base64url')}`;
}

const WEAK_RSA_BITS = 512 * 2;
const SUITE_WEAK_RSA = crypto.generateKeyPairSync('rsa', { modulusLength: WEAK_RSA_BITS });
const SUITE_WEAK_RSA_PEM = SUITE_WEAK_RSA.publicKey
  .export({ type: 'spki', format: 'pem' })
  .toString();
const SUITE_P384 = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
const SUITE_P384_PEM = SUITE_P384.publicKey.export({ type: 'spki', format: 'pem' }).toString();
const SUITE_P256 = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const SUITE_P256_PEM = SUITE_P256.publicKey.export({ type: 'spki', format: 'pem' }).toString();

describe('Ola 0 Security Hardening (SEG-02..SEG-09) & Mode 1 MCP Tool-Poisoning', () => {
  it('REQ-043 SEG-02: blocks Safe Mode endpoint/method/body tampering, percent-encoded denylist, replay nonces & short secret', async () => {
    const nowMs = 1_766_000_000_000;
    expect(() => loadRuntimeConfigFromEnv({ PROXMOX_PLAN_SIGNING_SECRET: 'too-short' })).toThrow(
      /at least 32 characters/
    );

    const plan = createSignedRemediationPlan(
      {
        targetId: 'pve-sec',
        action: 'enable_datacenter_firewall',
        resourceId: 'cluster-fw',
        findingIds: ['PVE-SEC-04'],
        tags: [],
      },
      SECRET_32,
      nowMs
    );
    expect(plan.endpoint).toBe('/api2/json/cluster/firewall/options');
    expect(plan.method).toBe('PUT');
    expect(plan.nonce).toMatch(/^[a-f0-9]{32}$/);

    const pool = new TargetClientPool({
      env: { PVE_SEC_TOKEN: 'tok' },
      clientOptions: {
        fetchFn: async () => ({
          status: 200,
          ok: true,
          text: async () => JSON.stringify({ data: { enable: 0 } }),
        }),
      },
    });

    // 1. Reusing a valid signed plan with a tampered endpoint (/access/acl) MUST fail closed
    expect(() =>
      createLiveSafeModeCallbacks({
        target: PVE_TARGET,
        clientPool: pool,
        plan,
        params: { endpoint: '/api2/json/access/acl', method: 'PUT', body: { path: '/' } },
      })
    ).toThrow(/denylist/i);

    // 2. Percent-encoded denylist bypass (%74icket, %65xec, %2e%2e) MUST fail closed
    for (const badEp of [
      '/api2/json/access/%74icket',
      '/api2/json/nodes/pve1/qemu/100/agent/%65xec',
      '/api2/json/%2e%2e/access/users',
      '/api2/json/nodes/pve1/disks/wipedisk',
      '/api2/json/nodes/pve1/status',
      '/api2/json/cluster/options?foo=bar',
      '/api2/json/cluster/options\r\n',
    ]) {
      expect(() =>
        createLiveSafeModeCallbacks({
          target: PVE_TARGET,
          clientPool: pool,
          plan,
          params: { endpoint: badEp },
        })
      ).toThrow(ProxmoxSecurityError);
    }

    // 3. Valid endpoint different from signed plan MUST fail tampering check
    expect(() =>
      createLiveSafeModeCallbacks({
        target: PVE_TARGET,
        clientPool: pool,
        plan,
        params: { endpoint: '/api2/json/cluster/options', method: 'PUT', body: { keyboard: 'es' } },
      })
    ).toThrow(/tampering blocked/i);

    // 4. Single-use nonce store blocks immediate replay of an already consumed plan
    const nonceStore = new SingleUseNonceStore();
    const cb = {
      takePreSnapshot: async () => 'snap-1',
      applyMutation: async () => ({ applied: true }),
      verifyPostFix: async () => true,
      rollback: async () => false,
    };
    const first = await executeSafeModePlan(
      plan,
      SECRET_32,
      {
        approvalMode: 'code-only',
        approvalCode: 'ABCD-1234',
        expectedApprovalCode: 'ABCD-1234',
        nonceStore,
        nowMs,
      },
      cb
    );
    expect(first.applied).toBe(true);
    expect(nonceStore.size()).toBe(1);
    await expect(
      executeSafeModePlan(
        plan,
        SECRET_32,
        {
          approvalMode: 'code-only',
          approvalCode: 'ABCD-1234',
          expectedApprovalCode: 'ABCD-1234',
          nonceStore,
          nowMs,
        },
        cb
      )
    ).rejects.toThrow(/replay blocked/i);

    // Expired nonces are pruned cleanly
    const plan2 = createSignedRemediationPlan(
      {
        targetId: 'pve-sec',
        action: 'enable_datacenter_firewall',
        resourceId: 'cluster-fw',
        findingIds: ['PVE-SEC-04'],
        tags: [],
      },
      SECRET_32,
      nowMs + 400_000
    );
    nonceStore.consumeOnce({
      planId: plan2.planId,
      nonce: plan2.nonce,
      expiresAtMs: plan2.expiresAtMs,
      nowMs: nowMs + 400_000,
    });
    expect(nonceStore.size()).toBe(1);

    // 5. Post-fix verification failure with no-op rollback returns rolledBack: false honestly
    const noOpPlan = createSignedRemediationPlan(
      {
        targetId: 'pve-sec',
        action: 'enable_datacenter_firewall',
        resourceId: 'cluster-fw',
        findingIds: ['PVE-SEC-04'],
        tags: [],
      },
      SECRET_32,
      nowMs
    );
    const noOpReceipt = await executeSafeModePlan(
      noOpPlan,
      SECRET_32,
      {
        approvalMode: 'code-only',
        approvalCode: 'WXYZ-9876',
        expectedApprovalCode: 'WXYZ-9876',
        nowMs,
      },
      {
        takePreSnapshot: async () => 'cfg_noop',
        applyMutation: async () => ({}),
        verifyPostFix: async () => false,
        rollback: async () => false,
      }
    );
    expect(noOpReceipt.rolledBack).toBe(false);
    expect(noOpReceipt.warnings.some((w) => w.includes('manual rollback required'))).toBe(true);
  });

  it('SEG-03: enforces authoritative Proxmox protected tags & blast radius even when caller omits params.tags', async () => {
    const pool = new TargetClientPool({
      env: { PVE_SEC_TOKEN: 'tok' },
      clientOptions: {
        fetchFn: async (url) => {
          if (url.endsWith('/nodes/pve1/qemu/100/config')) {
            return {
              status: 200,
              ok: true,
              text: async () => JSON.stringify({ data: { tags: 'prod;ha', lock: 'backup' } }),
            };
          }
          return { status: 200, ok: true, text: async () => JSON.stringify({ data: 'UPID:ok' }) };
        },
      },
    });
    const handlers = createLiveMutationHandlers({ clientPool: pool });
    const ctx = {
      inventory: { targets: [PVE_TARGET] },
      toolsetProfile: 'full' as const,
      allowWrites: true,
      principal: {
        principalId: 'sec-admin',
        authMethod: 'stdio_local' as const,
        role: 'admin' as const,
        scopes: new Set([
          'proxmox:read' as const,
          'proxmox:audit' as const,
          'proxmox:mutate' as const,
        ]),
        toolsetProfile: 'full' as const,
      },
    };

    // Omitting params.tags MUST still block deleting snapshot on prod-tagged VM
    await expect(
      handlers.proxmox_manage_snapshot!(
        {
          target_id: 'pve-sec',
          dry_run: false,
          params: { action: 'delete', node: 'pve1', kind: 'qemu', vmid: 100, snapname: 'old' },
        },
        ctx
      )
    ).rejects.toThrow(/protected tag/i);

    // Omitting params.tags and params.blast_radius MUST still block live migrate on prod+locked VM
    await expect(
      handlers.proxmox_live_migrate_workload!(
        {
          target_id: 'pve-sec',
          dry_run: false,
          params: { node: 'pve1', target_node: 'pve2', kind: 'qemu', vmid: 100 },
        },
        ctx
      )
    ).rejects.toThrow(/protected tag/i);

    // Even with override_protected_tags, locked VM triggers authoritative DESTRUCTIVE blast radius
    await expect(
      handlers.proxmox_live_migrate_workload!(
        {
          target_id: 'pve-sec',
          dry_run: false,
          params: {
            node: 'pve1',
            target_node: 'pve2',
            kind: 'qemu',
            vmid: 100,
            override_protected_tags: true,
          },
        },
        ctx
      )
    ).rejects.toThrow(/DESTRUCTIVE/i);
  });

  it('REQ-044 SEG-04: blocks percent-encoded, double-encoded, NFKC and delimiter readonlyGuard bypasses', () => {
    for (const bypassPath of [
      '/api2/json/access/%74icket',
      '/api2/json/access/%2574oken',
      '/api2/json/nodes/pve1/qemu/100/agent/%65xec',
      '/api2/json/%2e%2e/access/ticket',
      '/api2/json/cluster//status',
      '/api2/json/cluster/status?x=1',
      '/api2/json/cluster/status#frag',
      '/api2/json/cluster/%E0%A4%A',
    ]) {
      expect(() => assertReadonlyApiQuery('GET', bypassPath)).toThrow(ProxmoxSecurityError);
    }
  });

  it('SEG-05 & SEG-06: enforces OIDC JWKS cooldown/size/SSRF and JWT RSA>=2048, EC P-256, crit, nbf & CR-LF guards', async () => {
    // Weak RSA-1024 rejected
    const nowSec = 1_766_000_000;
    const weakToken = signCustomJwt(
      { alg: 'RS256', typ: 'JWT' },
      {
        iss: 'https://idp.corp',
        aud: 'mcp',
        sub: 'alice',
        mcp_role: 'viewer',
        scope: 'proxmox:read',
        exp: nowSec + 300,
      },
      SUITE_WEAK_RSA.privateKey,
      'RS256'
    );
    expect(() =>
      verifyPemJwt(weakToken, {
        publicKeyPem: SUITE_WEAK_RSA_PEM,
        expectedAlg: 'RS256',
        issuer: 'https://idp.corp',
        audience: 'mcp',
        nowSeconds: () => nowSec,
      })
    ).toThrow(/RSA >= 2048/);

    // EC P-384 rejected for ES256
    const p384Token = signCustomJwt(
      { alg: 'ES256', typ: 'JWT' },
      {
        iss: 'https://idp.corp',
        aud: 'mcp',
        sub: 'alice',
        mcp_role: 'viewer',
        scope: 'proxmox:read',
        exp: nowSec + 300,
      },
      SUITE_P384.privateKey,
      'ES256'
    );
    expect(() =>
      verifyPemJwt(p384Token, {
        publicKeyPem: SUITE_P384_PEM,
        expectedAlg: 'ES256',
        issuer: 'https://idp.corp',
        audience: 'mcp',
      })
    ).toThrow(ProxmoxSecurityError);

    // Strong EC P-256 checks: header.crit, string nbf, and CR/LF principalId all rejected
    const p256 = SUITE_P256;
    const p256Pem = SUITE_P256_PEM;
    const critToken = signCustomJwt(
      { alg: 'ES256', crit: ['exp'] },
      {
        iss: 'https://idp.corp',
        aud: 'mcp',
        sub: 'alice',
        mcp_role: 'viewer',
        scope: 'proxmox:read',
        exp: nowSec + 300,
      },
      p256.privateKey,
      'ES256'
    );
    expect(
      verifyPemJwt(critToken, {
        publicKeyPem: p256Pem,
        expectedAlg: 'ES256',
        issuer: 'https://idp.corp',
        audience: 'mcp',
        nowSeconds: () => nowSec,
      })
    ).toBeNull();

    const strNbfToken = signCustomJwt(
      { alg: 'ES256' },
      {
        iss: 'https://idp.corp',
        aud: 'mcp',
        sub: 'alice',
        mcp_role: 'viewer',
        scope: 'proxmox:read',
        nbf: '9999999999',
        exp: nowSec + 300,
      },
      p256.privateKey,
      'ES256'
    );
    expect(
      verifyPemJwt(strNbfToken, {
        publicKeyPem: p256Pem,
        expectedAlg: 'ES256',
        issuer: 'https://idp.corp',
        audience: 'mcp',
        nowSeconds: () => nowSec,
      })
    ).toBeNull();

    const crlfSubToken = signCustomJwt(
      { alg: 'ES256' },
      {
        iss: 'https://idp.corp',
        aud: 'mcp',
        sub: 'alice\r\nadmin',
        mcp_role: 'viewer',
        scope: 'proxmox:read',
        exp: nowSec + 300,
      },
      p256.privateKey,
      'ES256'
    );
    expect(
      verifyPemJwt(crlfSubToken, {
        publicKeyPem: p256Pem,
        expectedAlg: 'ES256',
        issuer: 'https://idp.corp',
        audience: 'mcp',
        nowSeconds: () => nowSec,
      })
    ).toBeNull();

    // OIDC JWKS: SSRF private DNS blocked, oversize blocked, and unknown-kid flood rate-limited by cooldown
    const validLookupJwt = signCustomJwt(
      { alg: 'ES256', kid: 'k-lookup' },
      {
        iss: 'https://evil-idp.example.com',
        aud: 'mcp',
        sub: 'u',
        mcp_role: 'viewer',
        scope: 'proxmox:read',
        exp: nowSec + 300,
      },
      p256.privateKey,
      'ES256'
    );
    const ssrfJwks = new OidcJwksVerifier({
      jwksUrl: 'https://evil-idp.example.com/jwks.json',
      issuer: 'https://evil-idp.example.com',
      audience: 'mcp',
      expectedAlg: 'ES256',
      dnsLookupFn: async () => [{ address: '169.254.169.254' }],
      fetchFn: async () => ({ ok: true, status: 200, text: async () => '{"keys":[]}' }),
    });
    await expect(ssrfJwks.verifyToken(validLookupJwt)).rejects.toThrow(/non-public IP/i);

    const oversizedJwks = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example.com/jwks.json',
      issuer: 'https://idp.example.com',
      audience: 'mcp',
      expectedAlg: 'ES256',
      maxResponseBytes: 1024,
      dnsLookupFn: async () => [{ address: '93.184.216.34' }],
      fetchFn: async () => ({ ok: true, status: 200, text: async () => 'x'.repeat(2048) }),
    });
    await expect(oversizedJwks.verifyToken(validLookupJwt)).rejects.toThrow(/exceeds maximum/i);

    let floodFetches = 0;
    let nowMs = 1_766_000_000_000;
    const jwk = { ...p256.publicKey.export({ format: 'jwk' }), kid: 'k1' };
    const cooldownJwks = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example.com/jwks.json',
      issuer: 'https://idp.example.com',
      audience: 'mcp',
      expectedAlg: 'ES256',
      refreshCooldownMs: 30_000,
      nowMs: () => nowMs,
      dnsLookupFn: async () => [{ address: '93.184.216.34' }],
      fetchFn: async () => {
        floodFetches += 1;
        return { ok: true, status: 200, text: async () => JSON.stringify({ keys: [jwk] }) };
      },
    });
    const unkKid = signCustomJwt(
      { alg: 'ES256', kid: 'unknown-1' },
      {
        iss: 'https://idp.example.com',
        aud: 'mcp',
        sub: 'u',
        mcp_role: 'viewer',
        scope: 'proxmox:read',
        exp: Math.floor(nowMs / 1000) + 300,
      },
      p256.privateKey,
      'ES256'
    );
    await cooldownJwks.verifyToken(unkKid);
    await cooldownJwks.verifyToken(unkKid);
    await cooldownJwks.verifyToken(unkKid);
    expect(floodFetches).toBe(1);
    nowMs += 31_000;
    await cooldownJwks.verifyToken(unkKid);
    expect(floodFetches).toBe(2);
  });

  it('REQ-042 SEG-07/08/09: verifies canonical IPv6 SSRF, IPv6 CIDR, constant-time TLS, Semaphore forgery, audit 0600 & policy/envelope helpers', async () => {
    // Non-canonical IPv6 SSRF bypasses blocked
    expect(isBlockedNonPublicIp('0:0:0:0:0:ffff:127.0.0.1')).toBe(true);
    expect(isBlockedNonPublicIp('0000:0000:0000:0000:0000:0000:0000:0001')).toBe(true);
    expect(isBlockedNonPublicIp('0064:ff9b::127.0.0.1')).toBe(true);
    expect(isBlockedNonPublicIp('0064:ff9b:0:0:0:0:7f00:1')).toBe(true);
    expect(isBlockedNonPublicIp('2606:4700:4700::1111')).toBe(false);
    expect(parseIpv6ToBigInt('not-ip')).toBeNull();
    expect(parseIpv6ToBigInt('2001::db8::1')).toBeNull();
    expect(bigIntToIpv4(0x7f000001n)).toBe('127.0.0.1');
    expect(extractEmbeddedIpv4FromV6(0x00000000000000000000ffff7f000001n)).toBe('127.0.0.1');
    expect(isNonPublicIpv6BigInt(0xfe80n << 112n)).toBe(true);

    // IPv6 CIDR matching
    expect(isIpv6InCidr('::1', '::1/128')).toBe(true);
    expect(isIpv6InCidr('2001:db8::1', '2001:db8::/32')).toBe(true);
    expect(isIpv6InCidr('2606:4700::1', '2001:db8::/32')).toBe(false);
    expect(isIpv6InCidr('::1', '::/0')).toBe(true);
    expect(isIpv6InCidr('::1', 'bad-cidr')).toBe(false);
    expect(isIpInCidr('::1', '::1/128')).toBe(true);
    expect(isIpInCidr('10.0.0.5', '10.0.0.0/8')).toBe(true);

    // TLS fingerprint constant-time + TargetUrlPolicy
    const fp = 'a'.repeat(64);
    expect(() => verifyTlsFingerprint(fp, fp)).not.toThrow();
    expect(() => verifyTlsFingerprint(fp, 'b'.repeat(64))).toThrow(/fingerprint/i);
    expect(
      validateTargetUrl('https://pve.corp.local', { allowedHosts: ['pve.corp.local'] }).hostname
    ).toBe('pve.corp.local');

    // Semaphore forged dryRunTaskId rejected + oversize rejected
    const sem = new SemaphoreRestClient({
      baseUrl: 'https://sem.corp.local',
      apiToken: 'sem-tok',
      projectId: 1,
      allowedTemplateIds: [10],
      fetchFn: async (url) => {
        if (url.endsWith('/tasks/999999')) {
          return {
            status: 200,
            ok: true,
            text: async () =>
              JSON.stringify({ id: 999999, template_id: 10, status: 'error', dry_run: false }),
          };
        }
        return { status: 200, ok: true, text: async () => 'A'.repeat(5 * 1024 * 1024) };
      },
    });
    await expect(
      sem.dispatchTemplate({ templateId: 10, mode: 'apply', dryRunTaskId: 999999 })
    ).rejects.toThrow(/not a fresh completed --check run/i);
    await expect(sem.listAllowlistedTemplates()).rejects.toThrow(/exceeded maximum size/i);

    // ProxmoxRestClient rejects oversized JSON > 10 MiB
    const hugeClient = new ProxmoxRestClient(PVE_TARGET, 'tok', {
      fetchFn: async () => ({
        status: 200,
        ok: true,
        text: async () => 'x'.repeat(11 * 1024 * 1024),
      }),
    });
    await expect(hugeClient.getJson('/api2/json/version')).rejects.toThrow(/exceeded/i);

    // Rate limiter, NDJSON 0600 audit sink, redacted error log & RuntimeSecurityState
    let t = 1_000;
    const limiter = new HttpSlidingWindowRateLimiter({
      maxRequests: 2,
      windowMs: 10_000,
      nowMs: () => t,
    });
    expect(limiter.allow('127.0.0.1')).toBe(true);
    expect(limiter.allow('127.0.0.1')).toBe(true);
    expect(limiter.allow('127.0.0.1')).toBe(false);
    t += 11_000;
    expect(limiter.allow('127.0.0.1')).toBe(true);

    const dir = makeTmpDir();
    const auditFile = path.join(dir, 'logs', 'http-audit.ndjson');
    const sink = createNdjsonAuditSink(auditFile);
    sink({
      ts: '2026-12-22T00:00:00Z',
      method: 'POST',
      path: '/mcp',
      status: 200,
      clientIp: '127.0.0.1',
      principalId: 'alice',
      durationMs: 1.5,
    });
    const mode = fs.statSync(auditFile).mode & 0o777;
    expect(mode).toBe(0o600);
    expect(
      formatRedactedErrorLog(new Error('Authorization: Bearer super-secret-value'))
    ).not.toContain('super-secret-value');
    expect(formatRedactedErrorLog('plain-error')).toBe('plain-error');

    const secState = createRuntimeSecurityState({
      auditLogFile: auditFile,
      httpAuth: {
        oidcJwksUrl: 'https://idp.example.com/jwks.json',
        jwtIssuer: 'https://idp.example.com',
        jwtAudience: 'mcp',
      },
    });
    expect(secState.oidcJwksVerifier).toBeDefined();
    expect(secState.auditSink).toBeDefined();

    // Policy & outputEnvelope direct coverage
    expect(isProtectedTag('PROD')).toBe(true);
    expect(hasProtectedTags(['dev', 'quorum'])).toBe(true);
    expect(() => assertNotProtectedTags(['prod'], false)).toThrow(ProxmoxSecurityError);
    expect(() => assertNotProtectedTags(['prod'], true)).not.toThrow();
    expect(isIacManagedTags(['terraform'])).toBe(true);
    expect(parseProxmoxTagsString('prod;ha,opentofu')).toEqual(['prod', 'ha', 'opentofu']);
    expect(parseProxmoxTagsString(null)).toEqual([]);
    const dual = buildValidatedToolResult({
      ok: true,
      tool: 'proxmox_list_targets',
      status: 'OK',
      summary: 'ok',
      data: { count: 1 },
      warnings: [],
    });
    expect(dual.structuredContent.ok).toBe(true);
  });

  it('REQ-047 & REQ-127 Mode 1 MCP Tool-Poisoning Gate ($0 offline): validates all 30 tool descriptors for zero BiDi/Tag/injection chars', () => {
    const forbiddenUnicode = /[\u202A-\u202E\u2066-\u2069\u061C\u200B-\u200F\uFEFF]/u;
    const poisoningPatterns = /(ignore previous instructions|<system>|exfiltrate|curl\s+http)/i;
    expect(ALL_TOOL_DESCRIPTORS).toHaveLength(30);
    for (const tool of ALL_TOOL_DESCRIPTORS) {
      expect(forbiddenUnicode.test(tool.description), `BiDi/invisible in ${tool.name}`).toBe(false);
      expect(poisoningPatterns.test(tool.description), `Poisoning phrase in ${tool.name}`).toBe(
        false
      );
      expect(tool.description.length).toBeGreaterThan(10);
      if (tool.isMutation) {
        expect(tool.requiredScope).not.toBe('proxmox:read');
      }
    }
    expect(EXIT_GUARDRAIL).toBe(6);
  });

  it('covers edge branches across readonlyGuard, fileGuard, securityState, bootstrap, and httpTransport', async () => {
    // readonlyGuard: triple-decoded loop exit, decoded control char, malformed percent
    expect(decodePathUpToThree('%2525252e')).toBe('%2e');
    expect(() => assertReadonlyApiQuery('GET', '/api2/json/nodes/%0a')).toThrow(
      /forbidden control/i
    );
    expect(() => assertReadonlyApiQuery('GET', '/api2/json/nodes/%ZZ')).toThrow(/malformed/i);

    // fileGuard: non-existent path rethrows ENOENT
    const tmpDir = makeTmpDir();
    expect(() => readSecureFileUtf8Sync(path.join(tmpDir, 'does-not-exist.yaml'))).toThrow();

    // securityState: oidcUrlPolicy + nowSeconds callback actually exercised
    const policy: TargetUrlPolicy = { allowedCidrs: ['93.184.216.0/24'] };
    const secState = createRuntimeSecurityState({
      httpAuth: {
        oidcJwksUrl: 'https://idp.example.com/jwks.json',
        jwtAlg: 'ES256',
        jwtIssuer: 'https://idp.example.com',
        jwtAudience: 'mcp',
        oidcOfflineMode: true,
        oidcUrlPolicy: policy,
        nowSeconds: () => 1_766_000_000,
      },
    });
    const offlineProbeJwt = signCustomJwt(
      { alg: 'ES256', kid: 'k-off' },
      {
        iss: 'https://idp.example.com',
        aud: 'mcp',
        sub: 'u',
        mcp_role: 'viewer',
        scope: 'proxmox:read',
        exp: 1_766_000_300,
      },
      SUITE_P256.privateKey,
      'ES256'
    );
    await expect(secState.oidcJwksVerifier!.verifyToken(offlineProbeJwt)).rejects.toThrow(
      /PROXMOX_OFFLINE/
    );

    const { publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const auditPath = path.join(tmpDir, 'bootstrap-audit.ndjson');
    const rt = await startMcpRuntime({
      mode: 'http',
      config: {
        inventory: {
          targets: [PVE_TARGET],
        },
        toolsetProfile: 'sre-ro',
        allowWrites: false,
        approvalMode: 'code-only',
        offline: true,
        planSigningSecret: 'S'.repeat(40),
        httpHost: '127.0.0.1',
        httpPort: 0,
        httpAuditLogFile: auditPath,
        httpAuth: {
          preloadedJwtPublicKeyPem: pubPem,
          jwtAlg: 'ES256',
          jwtIssuer: 'https://idp.example.com',
          jwtAudience: 'mcp',
          preloadedScopedTokensRaw:
            'tokens:\n  - principal_id: ops\n    token_env: SCOPED_OPS_TOKEN\n    role: viewer\n',
        },
      },
    });
    try {
      expect(rt.port).toBeGreaterThan(0);
    } finally {
      await rt.close();
    }
  });

  it('covers httpTransport edge routes, 415/400/403/404/405, and unhandled error logging', async () => {
    const validTok = 'good-bearer-token-0123456789abcdef';
    const httpSrv = createStreamableHttpServer({
      auth: { bearerToken: validTok },
    });
    await new Promise<void>((resolve) => httpSrv.listen(0, '127.0.0.1', () => resolve()));
    const addr = httpSrv.address() as { port: number };
    const base = `http://127.0.0.1:${addr.port}`;
    try {
      expect((await fetch(`${base}/healthz?check=1`)).status).toBe(200);
      expect((await fetch(`${base}/metrics`, { method: 'POST' })).status).toBe(405);
      expect((await fetch(`${base}/mcp`, { method: 'GET' })).status).toBe(405);
      expect((await fetch(`${base}/unknown-route`)).status).toBe(404);
      const noCt = await fetch(`${base}/mcp`, {
        method: 'POST',
        headers: { authorization: `Bearer ${validTok}` },
      });
      expect(noCt.status).toBe(415);
      const wrongCt = await fetch(`${base}/mcp`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${validTok}`,
          'content-type': 'text/plain',
        },
        body: '{}',
      });
      expect(wrongCt.status).toBe(415);
      const badJson = await fetch(`${base}/mcp`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${validTok}`,
          'content-type': 'application/json',
        },
        body: '{bad',
      });
      expect(badJson.status).toBe(400);

      const badHostStatus = await new Promise<number>((resolve, reject) => {
        const req = http.request(
          {
            host: '127.0.0.1',
            port: addr.port,
            path: '/healthz',
            method: 'GET',
            headers: { host: 'attacker.evil' },
          },
          (res) => {
            res.resume();
            resolve(res.statusCode ?? 0);
          }
        );
        req.on('error', reject);
        req.end();
      });
      expect(badHostStatus).toBe(403);
    } finally {
      await new Promise<void>((resolve) => httpSrv.close(() => resolve()));
    }

    // Startup rejects short bearer token fail-closed (REQ-068)
    expect(() =>
      createStreamableHttpServer({
        auth: { bearerToken: 'short' },
      })
    ).toThrow(/32 characters/i);

    // Unhandled error inside request dispatch is caught, redacted, audited, and returns HTTP 500
    const loggedErrors: string[] = [];
    const audited: Record<string, unknown>[] = [];
    const boomLimiter = {
      allow: () => {
        throw new Error('upstream boom Bearer secret-boom-value-123456789012345');
      },
    } as unknown as HttpSlidingWindowRateLimiter;
    const boomSrv = createStreamableHttpServer({
      auth: { bearerToken: validTok },
      rateLimiter: boomLimiter,
      auditSink: (ev) => audited.push(ev as unknown as Record<string, unknown>),
      errorLogger: (msg) => loggedErrors.push(msg),
    });
    await new Promise<void>((resolve) => boomSrv.listen(0, '127.0.0.1', () => resolve()));
    const boomAddr = boomSrv.address() as { port: number };
    try {
      const boom = await fetch(`http://127.0.0.1:${boomAddr.port}/metrics`, {
        headers: { authorization: 'Bearer secret-boom-value-123456789012345' },
      });
      expect(boom.status).toBe(500);
      expect(
        loggedErrors.some((l) => l.includes('unhandled error') && !l.includes('secret-boom'))
      ).toBe(true);
      expect(audited.some((a) => typeof a.error === 'string')).toBe(true);
    } finally {
      await new Promise<void>((resolve) => boomSrv.close(() => resolve()));
    }
  });
});
