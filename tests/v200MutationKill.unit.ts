// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { FleetTarget } from '../src/config/inventory.js';
import { createLiveMutationHandlers } from '../src/mcp/liveMutationHandlers.js';
import { createLiveRoHandlers } from '../src/mcp/liveRoHandlers.js';
import { createWave3Handlers } from '../src/mcp/wave3Handlers.js';
import { collectPbsCisFull, collectPveCisFull } from '../src/proxmox/liveCisCollector.js';
import {
  TargetClientPool,
  collectLiveFleetSnapshot,
  collectLiveTaskLogs,
} from '../src/proxmox/liveCollector.js';
import { PlanStore, generateIndependentApprovalCode } from '../src/proxmox/planStore.js';
import { ProxmoxRestClient } from '../src/proxmox/restClient.js';
import { createSignedRemediationPlan } from '../src/proxmox/safeMode.js';
import {
  createFullRuntimeHandlers,
  loadRuntimeConfigFromEnv,
  startMcpRuntime,
} from '../src/runtime/bootstrap.js';
import { createRuntimeSecurityState } from '../src/runtime/securityState.js';
import { EXIT_GUARDRAIL, ProxmoxSecurityError } from '../src/security/errors.js';
import {
  HttpSlidingWindowRateLimiter,
  SingleUseNonceStore,
  createNdjsonAuditSink,
  formatRedactedErrorLog,
} from '../src/security/httpSecurity.js';
import {
  createPublicKeyObject,
  extractJwtHeaderKid,
  parseJwtHeaderForLookup,
  verifyJwtWithKey,
  verifyPemJwt,
} from '../src/security/jwtVerifier.js';
import { OidcJwksVerifier } from '../src/security/oidcJwks.js';
import { normalizePagination, paginateList } from '../src/security/pagination.js';
import {
  authenticateCompiledHttpRequestAsync,
  authenticateHttpRequest,
  parseMcpScopesCsv,
  parseToolsetProfile,
  validateAndCompileHttpAuth,
  type ScopedPrincipal,
} from '../src/security/rbac.js';
import type { ProxmoxServerContext } from '../src/server.js';
import { SemaphoreRestClient } from '../src/semaphore/client.js';

const SECRET_32 = 'super-strong-signing-secret-0123456789abcdef';
const BEARER_32 = 'FAKE_TEST_ONLY_BEARER_TOKEN_0123456789ABCDEF';
const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-proxmox-mk200-'));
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

function makeTarget(overrides: Partial<FleetTarget> = {}): FleetTarget {
  return {
    id: 'pve-mk',
    name: 'PVE Mutation Kill',
    kind: 'pve',
    host: 'https://pve-mk.internal',
    port: 8006,
    tokenId: 'auditor@pve!ro',
    tokenSecretEnv: 'PVE_MK_SECRET',
    allowWrites: true,
    tags: ['lab'],
    ...overrides,
  };
}

function makeAdminPrincipal(overrides: Partial<ScopedPrincipal> = {}): ScopedPrincipal {
  return {
    principalId: 'mk-admin',
    role: 'admin',
    scopes: new Set(['proxmox:read', 'proxmox:audit', 'proxmox:mutate', 'proxmox:semaphore']),
    toolsetProfile: 'full',
    authMethod: 'scoped_token_env',
    ...overrides,
  };
}

function signEs256Jwt(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  privateKey: crypto.KeyObject
): string {
  const h = Buffer.from(JSON.stringify(header), 'utf8').toString('base64url');
  const p = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto
    .sign('sha256', Buffer.from(`${h}.${p}`, 'utf8'), {
      key: privateKey,
      dsaEncoding: 'ieee-p1363',
    })
    .toString('base64url');
  return `${h}.${p}.${sig}`;
}

describe('v2.0.0 Mutation Kill Suite — PlanStore, Pagination, HttpSecurity & SecurityState', () => {
  it('kills PlanStore Base32 formatting, normalization, expiry boundary & capacity eviction mutants', () => {
    const code1 = generateIndependentApprovalCode();
    const code2 = generateIndependentApprovalCode();
    expect(code1).toMatch(
      /^[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{2}$/
    );
    expect(code1).toHaveLength(32);
    expect(code1).not.toBe(code2);

    const store = new PlanStore(2);
    const p1 = createSignedRemediationPlan(
      {
        targetId: 'pve-mk',
        action: 'enable_datacenter_firewall',
        resourceId: 'cluster',
        findingIds: ['PVE-SEC-04'],
        tags: [],
        ttlSeconds: 10,
      },
      SECRET_32,
      1_000
    );
    const p2 = createSignedRemediationPlan(
      {
        targetId: 'pve-mk',
        action: 'enable_datacenter_firewall',
        resourceId: 'cluster-2',
        findingIds: ['PVE-SEC-04'],
        tags: [],
        ttlSeconds: 60,
      },
      SECRET_32,
      1_000
    );
    const p3 = createSignedRemediationPlan(
      {
        targetId: 'pve-mk',
        action: 'enable_datacenter_firewall',
        resourceId: 'cluster-3',
        findingIds: ['PVE-SEC-04'],
        tags: [],
        ttlSeconds: 60,
      },
      SECRET_32,
      2_000
    );
    const r1 = store.put(p1, SECRET_32, 1_000);
    const r2 = store.put(p2, SECRET_32, 1_000);
    expect(store.size()).toBe(2);
    // Exact boundary expiresAtMs === nowMs is still valid (not expired)
    expect(store.peek(p1.planId, p1.expiresAtMs)).not.toBeNull();
    expect(store.peek(p1.planId, p1.expiresAtMs + 1)).toBeNull();

    // Storing p3 at p1.expiresAtMs + 1 prunes expired p1 and keeps active p2
    const r3 = store.put(p3, SECRET_32, p1.expiresAtMs + 1);
    expect(store.size()).toBe(2);
    expect(store.peek(p2.planId, p1.expiresAtMs + 1)).not.toBeNull();
    expect(store.peek(p3.planId, p1.expiresAtMs + 1)).not.toBeNull();

    // Storing p4 while both p2 & p3 are active evicts oldest active (p2)
    const p4 = createSignedRemediationPlan(
      {
        targetId: 'pve-mk',
        action: 'enable_datacenter_firewall',
        resourceId: 'cluster-4',
        findingIds: ['PVE-SEC-04'],
        tags: [],
        ttlSeconds: 60,
      },
      SECRET_32,
      12_000
    );
    const r4 = store.put(p4, SECRET_32, 12_000);
    expect(store.size()).toBe(2);
    expect(store.peek(p2.planId, 12_000)).toBeNull();
    expect(store.peek(p3.planId, 12_000)).not.toBeNull();
    expect(store.peek(p4.planId, 12_000)).not.toBeNull();

    // Normalization: lowercase + spaces + removed hyphen matches stored Base32 hash
    const messyCode = `  ${r3.approvalCode.replace('-', ' ').toLowerCase()}  `;
    const consumed = store.consume({
      planId: p3.planId,
      approvalCode: messyCode,
      signingSecret: SECRET_32,
      nowMs: 12_000,
      requireCode: true,
    });
    expect(consumed.planId).toBe(p3.planId);
    expect(store.size()).toBe(1);

    // Wrong code fails closed with EXIT_GUARDRAIL and does NOT consume plan
    expect(() =>
      store.consume({
        planId: p4.planId,
        approvalCode: 'ZZZZ-ZZZZ',
        signingSecret: SECRET_32,
        nowMs: 12_000,
        requireCode: true,
      })
    ).toThrow(ProxmoxSecurityError);
    expect(store.peek(p4.planId, 12_000)).not.toBeNull();

    // Consume p4 without code when requireCode=false, then replay rejected
    const consumed4 = store.consume({
      planId: p4.planId,
      signingSecret: SECRET_32,
      nowMs: p4.expiresAtMs,
      requireCode: false,
    });
    expect(consumed4.planId).toBe(p4.planId);
    expect(r1.approvalCode).toMatch(
      /^[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{2}$/
    );
    expect(r2.approvalCode).not.toBe(r4.approvalCode);
  });

  it('kills pagination, rate limiter, nonce store, audit sink & securityState mutants', () => {
    expect(normalizePagination(undefined, 12)).toEqual({ limit: 50, offset: 12 });
    expect(normalizePagination(5, -3)).toEqual({ limit: 5, offset: 0 });
    expect(normalizePagination('bad' as unknown as number, 'bad' as unknown as number)).toEqual({
      limit: 50,
      offset: 0,
    });
    expect(paginateList([1, 2, 3], 2, 1)).toEqual({
      items: [2, 3],
      total: 3,
      limit: 2,
      offset: 1,
      hasMore: false,
    });
    expect(paginateList([1, 2, 3, 4], 2, 1)).toEqual({
      items: [2, 3],
      total: 4,
      limit: 2,
      offset: 1,
      hasMore: true,
    });

    // Nonce store exact expiry boundary (exp === nowMs still active; exp < nowMs pruned)
    const nonces = new SingleUseNonceStore();
    nonces.consumeOnce({ planId: 'p1', nonce: 'n1', expiresAtMs: 5_000, nowMs: 1_000 });
    expect(() =>
      nonces.consumeOnce({ planId: 'p1', nonce: 'n1', expiresAtMs: 5_000, nowMs: 5_000 })
    ).toThrow(ProxmoxSecurityError);
    nonces.consumeOnce({ planId: 'p1', nonce: 'n1', expiresAtMs: 9_000, nowMs: 5_001 });
    expect(nonces.size()).toBe(1);

    // Rate limiter: window clamp >= 1000ms, cutoff boundary, maxBuckets pruning & LRU eviction
    let now = 10_000;
    const rl = new HttpSlidingWindowRateLimiter({
      maxRequests: 2,
      windowMs: 50, // clamped to 1000ms
      maxBuckets: 2,
      nowMs: () => now,
    });
    expect(rl.allow('ip-a')).toBe(true);
    expect(rl.allow('ip-a')).toBe(true);
    expect(rl.allow('ip-a')).toBe(false);
    // At +999ms still within 1000ms clamped window
    now += 999;
    expect(rl.allow('ip-a')).toBe(false);
    // At +1ms (exact cutoff = 10_000, ts 10_000 <= cutoff pruned!)
    now += 1;
    expect(rl.allow('ip-a')).toBe(true);
    expect(rl.allow('ip-b')).toBe(true);
    expect(rl.bucketCount()).toBe(2);
    // Third active bucket evicts oldest ('ip-a')
    expect(rl.allow('ip-c')).toBe(true);
    expect(rl.bucketCount()).toBe(2);
    // Advance past window so ip-b & ip-c expire, then new bucket prunes them
    now += 2_000;
    expect(rl.allow('ip-d')).toBe(true);
    expect(rl.bucketCount()).toBe(1);

    // NDJSON audit sink: mkdir 0700, close() idempotency, error log truncation to 300 chars
    const dir = makeTempDir();
    const auditFile = path.join(dir, 'nested', 'audit.ndjson');
    const errors: unknown[] = [];
    const sink = createNdjsonAuditSink(auditFile, (e) => errors.push(e));
    expect(Object.keys(sink)).not.toContain('close');
    sink({
      ts: '2026-12-23T00:00:00Z',
      method: 'POST',
      path: '/mcp',
      status: 200,
      clientIp: '127.0.0.1',
      principalId: 'tester',
      durationMs: 3,
    });
    void sink.close?.();
    void sink.close?.();
    expect(errors).toHaveLength(0);
    expect(fs.statSync(path.dirname(auditFile)).mode & 0o777).toBe(0o700);
    expect(fs.statSync(auditFile).mode & 0o777).toBe(0o600);
    expect(formatRedactedErrorLog(new Error('x'.repeat(400)))).toHaveLength(300);

    // Security state: incomplete OIDC config yields no verifier; complete config creates one
    expect(
      createRuntimeSecurityState({ httpAuth: { oidcJwksUrl: 'https://idp.example/jwks' } })
        .oidcJwksVerifier
    ).toBeUndefined();
    expect(
      createRuntimeSecurityState({
        httpAuth: {
          oidcJwksUrl: 'https://idp.example/jwks',
          jwtIssuer: 'https://idp.example',
        },
      }).oidcJwksVerifier
    ).toBeUndefined();
    const completeState = createRuntimeSecurityState({
      httpAuth: {
        oidcJwksUrl: 'https://idp.example/jwks',
        jwtIssuer: 'https://idp.example',
        jwtAudience: 'mcp-proxmox-rest',
      },
    });
    expect(completeState.oidcJwksVerifier).toBeInstanceOf(OidcJwksVerifier);
    const prebuilt = completeState.oidcJwksVerifier!;
    expect(
      createRuntimeSecurityState({ httpAuth: { oidcJwksVerifier: prebuilt } }).oidcJwksVerifier
    ).toBe(prebuilt);
  });
});

describe('v2.0.0 Mutation Kill Suite — RBAC, JWT & OIDC JWKS', () => {
  it('kills RBAC profile/scope parsing, bearer extraction & auth validation mutants', async () => {
    expect(parseToolsetProfile('  SRE-RO  ')).toBe('sre-ro');
    expect(() => parseToolsetProfile('invalid-prof')).toThrow(/PROXMOX_TOOLSET_PROFILE/);

    expect([...parseMcpScopesCsv(undefined)]).toEqual(['proxmox:read', 'proxmox:audit']);
    expect([...parseMcpScopesCsv('   ')]).toEqual(['proxmox:read', 'proxmox:audit']);
    expect([...parseMcpScopesCsv(' proxmox:read , , proxmox:mutate ')]).toEqual([
      'proxmox:read',
      'proxmox:mutate',
    ]);
    expect(() => parseMcpScopesCsv('proxmox:bogus')).toThrow(/Unknown MCP scope/);

    // Bearer header whitespace/case/empty handling
    expect(
      authenticateHttpRequest(`  bearer   ${BEARER_32}  `, { bearerToken: BEARER_32 })
    ).not.toBeNull();
    expect(authenticateHttpRequest('Bearer    ', { bearerToken: BEARER_32 })).toBeNull();
    expect(authenticateHttpRequest(`Basic ${BEARER_32}`, { bearerToken: BEARER_32 })).toBeNull();

    // Preloaded invalid YAML throws INVALID_CONFIG
    expect(() =>
      authenticateHttpRequest(`Bearer ${BEARER_32}`, {
        preloadedScopedTokensRaw: 'tokens: not-an-array',
      })
    ).toThrow(/Invalid scoped RBAC tokens file/);

    // Missing jwtIssuer vs missing jwtAudience independently
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', {
      namedCurve: 'prime256v1',
    });
    const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const dir = makeTempDir();
    const pemFile = path.join(dir, 'jwt.pem');
    fs.writeFileSync(pemFile, pubPem, { mode: 0o600 });
    fs.chmodSync(pemFile, 0o600);

    expect(() =>
      validateAndCompileHttpAuth({ jwtPubkeyFile: pemFile, jwtIssuer: 'https://iss' })
    ).toThrow(/PROXMOX_JWT_ISSUER/);
    expect(() =>
      validateAndCompileHttpAuth({ jwtPubkeyFile: pemFile, jwtAudience: 'aud' })
    ).toThrow(/PROXMOX_JWT_ISSUER/);
    expect(() =>
      validateAndCompileHttpAuth({
        oidcJwksUrl: 'https://idp.example/jwks',
        jwtIssuer: 'https://idp.example',
      })
    ).toThrow(/PROXMOX_JWT_AUDIENCE/);

    // Compiled auth with ES256 PEM verifies token with space-separated scope & invalid profile fallback
    const compiled = validateAndCompileHttpAuth({
      jwtPubkeyFile: pemFile,
      jwtIssuer: 'https://iss.example',
      jwtAudience: 'mcp-proxmox-rest',
      jwtAlg: 'ES256',
      nowSeconds: () => 2_000,
    });
    const tok = signEs256Jwt(
      { alg: 'ES256', typ: 'JWT', kid: '  k1  ' },
      {
        iss: 'https://iss.example',
        aud: 'mcp-proxmox-rest',
        sub: 'alice',
        mcp_role: 'operator',
        scope: '  proxmox:read   proxmox:mutate   proxmox:invalid  ',
        mcp_profile: 'nonexistent-profile',
        nbf: 1_900,
        exp: 2_500,
      },
      privateKey
    );
    const principal = await authenticateCompiledHttpRequestAsync(`Bearer ${tok}`, compiled);
    expect(principal?.principalId).toBe('alice');
    expect(principal?.toolsetProfile).toBe('full');
    expect([...(principal?.scopes ?? [])]).toEqual(['proxmox:read', 'proxmox:mutate']);

    // Valid mcp_profile preserved
    const tokProf = signEs256Jwt(
      { alg: 'ES256', typ: 'JWT' },
      {
        iss: 'https://iss.example',
        aud: ['other', 'mcp-proxmox-rest'],
        sub: 'bob',
        mcp_role: 'secops',
        scopes: ['proxmox:read', '', 123, 'proxmox:audit'],
        mcp_profile: 'secops-audit',
        exp: 2_500,
      },
      privateKey
    );
    const p2 = await authenticateCompiledHttpRequestAsync(`Bearer ${tokProf}`, compiled);
    expect(p2?.toolsetProfile).toBe('secops-audit');
    expect([...(p2?.scopes ?? [])]).toEqual(['proxmox:read', 'proxmox:audit']);
  });

  it('kills jwtVerifier structural, claim, key-strength & OidcJwks stale-if-error/DNS mutants', async () => {
    const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const ec384 = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
    // eslint-disable-next-line sonarjs/no-weak-keys -- intentional weak RSA key rejection test
    const rsa1024 = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
    const ecPem = ec.publicKey.export({ type: 'spki', format: 'pem' }).toString();

    expect(() =>
      createPublicKeyObject(
        ec384.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
        'ES256'
      )
    ).toThrow(ProxmoxSecurityError);
    expect(() =>
      createPublicKeyObject(
        rsa1024.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
        'RS256'
      )
    ).toThrow(ProxmoxSecurityError);
    expect(() => createPublicKeyObject(ecPem, 'RS256')).toThrow(ProxmoxSecurityError);

    // Structural rejections
    const cfg = {
      expectedAlg: 'ES256' as const,
      issuer: 'https://iss',
      audience: 'aud',
      nowSeconds: () => 2_000,
    };
    for (const bad of [
      'only.two',
      'a.b.c.d',
      'a..c',
      'a.b!.c',
      `${Buffer.from('[]').toString('base64url')}.${Buffer.from('{}').toString('base64url')}.sig`,
      `${Buffer.from('{}').toString('base64url')}.${Buffer.from('null').toString('base64url')}.sig`,
    ]) {
      expect(verifyJwtWithKey(bad, ec.publicKey, cfg)).toBeNull();
      expect(parseJwtHeaderForLookup(bad, 'ES256')).toEqual({ valid: false });
    }

    // Header kid trimming & crit rejection
    const withSpacedKid = signEs256Jwt(
      { alg: 'ES256', kid: '  my-kid  ' },
      {
        iss: 'https://iss',
        aud: 'aud',
        sub: 'u1',
        mcp_role: 'viewer',
        scopes: ['proxmox:read'],
        exp: 2_500,
      },
      ec.privateKey
    );
    expect(extractJwtHeaderKid(withSpacedKid)).toBe('my-kid');
    expect(parseJwtHeaderForLookup(withSpacedKid, 'ES256')).toEqual({
      valid: true,
      kid: '  my-kid  ',
    });

    const withBlankKid = signEs256Jwt(
      { alg: 'ES256', kid: '   ' },
      {
        iss: 'https://iss',
        aud: 'aud',
        sub: 'u1',
        mcp_role: 'viewer',
        scopes: ['proxmox:read'],
        exp: 2_500,
      },
      ec.privateKey
    );
    expect(extractJwtHeaderKid(withBlankKid)).toBeUndefined();

    const noKid = signEs256Jwt(
      { alg: 'ES256' },
      {
        iss: 'https://iss',
        aud: 'aud',
        sub: 'u1',
        mcp_role: 'viewer',
        scopes: ['proxmox:read'],
        exp: 2_500,
      },
      ec.privateKey
    );
    expect(parseJwtHeaderForLookup(noKid, 'ES256')).toEqual({ valid: true });

    const withCrit = signEs256Jwt(
      { alg: 'ES256', crit: ['exp'] },
      {
        iss: 'https://iss',
        aud: 'aud',
        sub: 'u1',
        mcp_role: 'viewer',
        scopes: ['proxmox:read'],
        exp: 2_500,
      },
      ec.privateKey
    );
    expect(parseJwtHeaderForLookup(withCrit, 'ES256')).toEqual({ valid: false });
    expect(verifyJwtWithKey(withCrit, ec.publicKey, cfg)).toBeNull();

    // Non-numeric nbf / exp / control chars in sub / wrong alg
    for (const payload of [
      {
        iss: 'https://iss',
        aud: 'aud',
        sub: 'u1',
        mcp_role: 'viewer',
        scopes: ['proxmox:read'],
        nbf: '100',
        exp: 2_500,
      },
      {
        iss: 'https://iss',
        aud: 'aud',
        sub: 'u1',
        mcp_role: 'viewer',
        scopes: ['proxmox:read'],
        exp: '2500',
      },
      {
        iss: 'https://iss',
        aud: 'aud',
        sub: 'bad\nuser',
        mcp_role: 'viewer',
        scopes: ['proxmox:read'],
        exp: 2_500,
      },
      {
        iss: 'https://iss',
        aud: 'wrong',
        sub: 'u1',
        mcp_role: 'viewer',
        scopes: ['proxmox:read'],
        exp: 2_500,
      },
    ]) {
      const t = signEs256Jwt({ alg: 'ES256' }, payload, ec.privateKey);
      expect(verifyPemJwt(t, { ...cfg, publicKeyPem: ecPem })).toBeNull();
    }
    expect(verifyJwtWithKey(noKid, ec384.publicKey, cfg)).toBeNull();

    // OIDC JWKS: stale-if-error works on transient error, NOT on ProxmoxSecurityError, and DNS empty rejected
    let nowMs = 10_000;
    let mode: 'ok' | 'neterr' | 'badjson' | 'huge' = 'ok';
    const jwk = {
      ...(ec.publicKey.export({ format: 'jwk' }) as Record<string, unknown>),
      kid: 'k1',
    };
    const verifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example/.well-known/jwks.json',
      issuer: 'https://iss',
      audience: 'aud',
      expectedAlg: 'ES256',
      cacheTtlSeconds: 5,
      staleIfErrorMs: 60_000,
      refreshCooldownMs: 1_000,
      maxResponseBytes: 2_048,
      nowMs: () => nowMs,
      dnsLookupFn: async () => [{ address: '93.184.216.34' }],
      fetchFn: async () => {
        if (mode === 'neterr') {
          throw new Error('upstream reset');
        }
        if (mode === 'badjson') {
          return { ok: true, status: 200, text: async () => '[]' };
        }
        if (mode === 'huge') {
          return { ok: true, status: 200, text: async () => 'x'.repeat(3_000) };
        }
        return { ok: true, status: 200, text: async () => JSON.stringify({ keys: [jwk] }) };
      },
    });
    const signed = signEs256Jwt(
      { alg: 'ES256', kid: 'k1' },
      {
        iss: 'https://iss',
        aud: 'aud',
        sub: 'oidc-u',
        mcp_role: 'viewer',
        scopes: ['proxmox:read'],
        exp: 100,
      },
      ec.privateKey
    );
    expect(await verifier.verifyToken(signed)).not.toBeNull();

    // Expire positive cache (5s), keep within stale window (60s) -> transient error serves stale
    nowMs = 20_000;
    mode = 'neterr';
    expect(await verifier.verifyToken(signed)).not.toBeNull();

    // Exceeding byte cap throws ProxmoxSecurityError (must NOT serve stale!)
    nowMs = 25_000;
    mode = 'huge';
    await expect(verifier.verifyToken(signed)).rejects.toMatchObject({ code: 'SSRF_BLOCKED' });

    // Empty DNS result rejected
    const badDnsVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example/.well-known/jwks.json',
      issuer: 'https://iss',
      audience: 'aud',
      expectedAlg: 'ES256',
      nowMs: () => 10_000,
      dnsLookupFn: async () => [],
      fetchFn: async () => ({
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ keys: [jwk] }),
      }),
    });
    await expect(badDnsVerifier.verifyToken(signed)).rejects.toMatchObject({
      code: 'SSRF_BLOCKED',
    });

    // Non-object JSON keys handled gracefully -> null verification
    const badJsonVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example/.well-known/jwks.json',
      issuer: 'https://iss',
      audience: 'aud',
      expectedAlg: 'ES256',
      nowMs: () => 10_000,
      dnsLookupFn: async () => [{ address: '93.184.216.34' }],
      fetchFn: async () => ({ ok: true, status: 200, text: async () => '[]' }),
    });
    expect(await badJsonVerifier.verifyToken(signed)).toBeNull();
  });
});

describe('v2.0.0 Mutation Kill Suite — Bootstrap, Live RO/Mutation/Wave3 Handlers & Collectors', () => {
  it('kills bootstrap env parsing, port/int bounds, optional extras & stdio/HTTP wiring mutants', async () => {
    const dir = makeTempDir();
    const auditLog = path.join(dir, 'audit.ndjson');
    const cfg = loadRuntimeConfigFromEnv({
      PROXMOX_TOOLSET_PROFILE: 'full',
      PROXMOX_ALLOW_WRITES: 'false',
      PROXMOX_APPROVAL_MODE: 'code-only',
      PROXMOX_OFFLINE: 'false',
      PROXMOX_NVD_ENABLED: 'true',
      PROXMOX_ALLOWED_CIDRS: '10.0.0.0/24, ,192.168.1.0/24',
      PROXMOX_HTTP_HOST: '  127.0.0.1  ',
      PROXMOX_HTTP_PORT: '0',
      PROXMOX_HTTP_ALLOWED_HOSTS: 'localhost,127.0.0.1',
      PROXMOX_HTTP_ALLOWED_CIDRS: '127.0.0.0/8',
      PROXMOX_HTTP_TRUSTED_PROXIES: '127.0.0.1/32',
      PROXMOX_HTTP_PUBLIC_ORIGIN: 'https://mcp.internal',
      PROXMOX_HTTP_AUDIT_LOG_FILE: auditLog,
      PROXMOX_HTTP_TOKEN: BEARER_32,
      SEMAPHORE_URL: 'https://sem.internal',
      SEMAPHORE_API_TOKEN: 'sem-tok-123',
      SEMAPHORE_PROJECT_ID: '7',
      SEMAPHORE_ALLOWED_TEMPLATE_IDS: '10, 22',
    });
    expect(cfg.approvalMode).toBe('code-only');
    expect(cfg.httpPort).toBe(0);
    expect(cfg.httpHost).toBe('127.0.0.1');
    expect(cfg.nvdEnabled).toBe(true);
    expect(cfg.allowedCidrs).toEqual(['10.0.0.0/24', '192.168.1.0/24']);
    expect(cfg.httpAllowedHosts).toEqual(['localhost', '127.0.0.1']);
    expect(cfg.httpAllowedClientCidrs).toEqual(['127.0.0.0/8']);
    expect(cfg.httpTrustedProxies).toEqual(['127.0.0.1/32']);
    expect(cfg.httpPublicOrigin).toBe('https://mcp.internal');
    expect(cfg.httpAuditLogFile).toBe(auditLog);
    expect(cfg.semaphoreClient).toBeDefined();

    // Boundary ports and strict fail-closed invalid env values (REQ-110)
    expect(loadRuntimeConfigFromEnv({ PROXMOX_HTTP_PORT: '65535' }).httpPort).toBe(65_535);
    expect(() => loadRuntimeConfigFromEnv({ PROXMOX_HTTP_PORT: '65536' })).toThrow(
      ProxmoxSecurityError
    );
    expect(() => loadRuntimeConfigFromEnv({ PROXMOX_HTTP_PORT: '-1' })).toThrow(
      ProxmoxSecurityError
    );
    expect(() => loadRuntimeConfigFromEnv({ PROXMOX_HTTP_PORT: '80.5' })).toThrow(
      ProxmoxSecurityError
    );
    expect(() => loadRuntimeConfigFromEnv({ PROXMOX_APPROVAL_MODE: 'bogus' })).toThrow(
      ProxmoxSecurityError
    );
    expect(() =>
      loadRuntimeConfigFromEnv({
        SEMAPHORE_URL: 'https://sem.internal',
        SEMAPHORE_API_TOKEN: 'sem-tok-123',
        SEMAPHORE_ALLOWED_TEMPLATE_IDS: '0',
      })
    ).toThrow(ProxmoxSecurityError);
    expect(loadRuntimeConfigFromEnv({ PROXMOX_APPROVAL_MODE: 'auto' }).approvalMode).toBe('auto');
    expect(
      loadRuntimeConfigFromEnv({ PROXMOX_APPROVAL_MODE: 'elicitation-required' }).approvalMode
    ).toBe('elicitation-required');
    expect(
      loadRuntimeConfigFromEnv({ SEMAPHORE_URL: 'https://sem.internal' }).semaphoreClient
    ).toBeUndefined();

    // proxmox_list_targets reports tls_pinned truthfully
    const handlers = createFullRuntimeHandlers({
      ...cfg,
      inventory: {
        targets: [
          makeTarget({ id: 'pinned', tlsFingerprintSha256: 'AA:'.repeat(31) + 'AA' }),
          makeTarget({ id: 'unpinned' }),
        ],
      },
    });
    const listRes = await handlers.proxmox_list_targets!(
      {},
      {
        inventory: {
          targets: [
            makeTarget({ id: 'pinned', tlsFingerprintSha256: 'AA:'.repeat(31) + 'AA' }),
            makeTarget({ id: 'unpinned' }),
          ],
        },
        toolsetProfile: 'full',
        allowWrites: false,
      }
    );
    const items = listRes.data.targets as Array<{ id: string; tls_pinned: boolean }>;
    expect(items).toEqual([
      expect.objectContaining({ id: 'pinned', tls_pinned: true }),
      expect.objectContaining({ id: 'unpinned', tls_pinned: false }),
    ]);

    // startMcpRuntime with HTTP forwards publicOrigin, trustedProxies & closes cleanly
    const httpRt = await startMcpRuntime({ mode: 'http', config: cfg });
    try {
      const meta = await fetch(
        `http://127.0.0.1:${httpRt.port}/.well-known/oauth-protected-resource`
      );
      const body = (await meta.json()) as { resource: string };
      expect(body.resource).toBe('https://mcp.internal/mcp');
      expect(meta.headers.get('strict-transport-security')).toContain('max-age=');
    } finally {
      await httpRt.close();
    }
  });

  it('kills liveRoHandlers docs filters, query allowlist, HA N+1 boundary & task log params mutants', async () => {
    const requestedUrls: string[] = [];
    const pool = new TargetClientPool({
      env: { PVE_MK_SECRET: 'secret-mk' },
      clientOptions: {
        dnsLookupFn: async () => [{ address: '10.0.0.10', family: 4 }],
        fetchFn: async (url) => {
          requestedUrls.push(url);
          if (url.includes('/tasks/UPID')) {
            return {
              ok: true,
              status: 200,
              text: async () => JSON.stringify({ data: [{ t: 'ok' }] }),
            };
          }
          if (url.includes('/tasks')) {
            return {
              ok: true,
              status: 200,
              text: async () =>
                JSON.stringify({
                  data: [{ upid: 'UPID:pve1:001:002:003:vzdump::root@pam:', status: 'OK' }],
                }),
            };
          }
          return {
            ok: true,
            status: 200,
            text: async () => JSON.stringify({ data: { ok: true } }),
          };
        },
      },
    });
    const target = makeTarget();
    const ctx: ProxmoxServerContext = {
      inventory: { targets: [target] },
      toolsetProfile: 'full',
      allowWrites: false,
      principal: makeAdminPrincipal(),
    };
    const handlers = createLiveRoHandlers({ clientPool: pool, docsOffline: true });

    // Query allowlist: undefined, null, empty object, valid query, forbidden query
    const q1 = await handlers.proxmox_query_readonly!(
      { params: { path: '/api2/json/version', query: {} } },
      ctx
    );
    expect((q1.data.plan as { apiPath: string }).apiPath).toBe('/api2/json/version');
    const q2 = await handlers.proxmox_query_readonly!(
      { params: { path: '/api2/json/cluster/tasks', query: { limit: 5, source: 'all' } } },
      ctx
    );
    expect((q2.data.plan as { apiPath: string }).apiPath).toBe(
      '/api2/json/cluster/tasks?limit=5&source=all'
    );
    await expect(
      handlers.proxmox_query_readonly!(
        { params: { path: '/api2/json/version', query: { evil: '1' } } },
        ctx
      )
    ).rejects.toMatchObject({ code: 'PERMISSION_DENIED' });

    // HA N+1 boundary: 1 online node -> false; 2 online nodes exact equality -> true; > used -> false
    const ha1 = await handlers.proxmox_inspect_ha_and_replication!(
      {
        params: {
          snapshot: {
            quorate: true,
            nodes: [
              {
                node: 'pve1',
                online: true,
                cpuRatio: 0.1,
                memRatio: 0.5,
                ramTotalGb: 64.14,
                ramUsedGb: 32.06,
                certNotAfterEpochMs: Date.now() + 9e9,
              },
              {
                node: 'pve2',
                online: false,
                cpuRatio: 0,
                memRatio: 0,
                ramTotalGb: 64,
                ramUsedGb: 0,
                certNotAfterEpochMs: Date.now() + 9e9,
              },
            ],
            storagePools: [],
            disks: [],
            workloads: [],
            datacenterFirewallEnabled: true,
            firewallRules: [],
            pbsDatastores: [],
            backups: [],
            snapshots: [],
          },
        },
      },
      ctx
    );
    expect(ha1.data.n_plus_one_failover_safe).toBe(false);
    expect(ha1.data.total_ram_gb).toBe(64.1);
    expect(ha1.data.used_ram_gb).toBe(32.1);

    const haExact = await handlers.proxmox_inspect_ha_and_replication!(
      {
        params: {
          snapshot: {
            quorate: true,
            nodes: [
              {
                node: 'pve1',
                online: true,
                cpuRatio: 0.1,
                memRatio: 0.5,
                ramTotalGb: 64,
                ramUsedGb: 32,
                certNotAfterEpochMs: Date.now() + 9e9,
              },
              {
                node: 'pve2',
                online: true,
                cpuRatio: 0.1,
                memRatio: 0.5,
                ramTotalGb: 64,
                ramUsedGb: 32,
                certNotAfterEpochMs: Date.now() + 9e9,
              },
            ],
            storagePools: [],
            disks: [],
            workloads: [],
            datacenterFirewallEnabled: true,
            firewallRules: [],
            pbsDatastores: [],
            backups: [],
            snapshots: [],
          },
        },
      },
      ctx
    );
    expect(haExact.data.n_plus_one_failover_safe).toBe(true);

    // Task logs with node, limit & upid
    const logs = await handlers.proxmox_get_task_logs!(
      { limit: 3, params: { node: 'pve1', upid: 'UPID:pve1:001:002:003:vzdump::root@pam:' } },
      ctx
    );
    expect(logs.ok).toBe(true);
    expect(requestedUrls.some((u) => u.includes('/nodes/pve1/tasks?limit=3'))).toBe(true);
    expect(requestedUrls.some((u) => u.includes('/tasks/UPID'))).toBe(true);

    // Docs search & topic with every product/kind/max_results/max_characters variant
    for (const product of ['all', 'pve', 'pbs', 'invalid']) {
      for (const kind of ['all', 'api', 'guide', 'invalid']) {
        const sr = await handlers.proxmox_search_docs!(
          { target_id: 'pve-mk', params: { query: 'cluster', product, kind, max_results: 2 } },
          ctx
        );
        expect(sr.ok).toBe(true);
      }
    }
    const topicRes = await handlers.proxmox_get_doc_topic!(
      { params: { doc_path_or_url: '/cluster/status', product: 'pve', max_characters: 512 } },
      ctx
    );
    expect(topicRes.ok).toBe(true);
  });

  it('kills liveMutationHandlers & wave3Handlers branches, validation & rollback paths', async () => {
    const calls: Array<{ method: string; url: string; body?: string }> = [];
    const pool = new TargetClientPool({
      env: { PVE_MK_SECRET: 'secret-mk' },
      clientOptions: {
        dnsLookupFn: async () => [{ address: '10.0.0.10', family: 4 }],
        fetchFn: async (url, init) => {
          calls.push({ method: init.method, url, ...(init.body ? { body: init.body } : {}) });
          if (url.endsWith('/config')) {
            return {
              ok: true,
              status: 200,
              text: async () => JSON.stringify({ data: { tags: 'dev', lock: '' } }),
            };
          }
          if (url.includes('/status') && url.includes('/tasks/')) {
            return {
              ok: true,
              status: 200,
              text: async () => JSON.stringify({ data: { status: 'stopped', exitstatus: 'OK' } }),
            };
          }
          if (url.includes('/log')) {
            return { ok: true, status: 200, text: async () => JSON.stringify({ data: [] }) };
          }
          return {
            ok: true,
            status: 200,
            text: async () => JSON.stringify({ data: 'UPID:pve1:001:002:003:snap::root@pam:' }),
          };
        },
      },
    });
    const target = makeTarget();
    const ctx: ProxmoxServerContext = {
      inventory: { targets: [target] },
      toolsetProfile: 'full',
      allowWrites: true,
      principal: makeAdminPrincipal(),
    };
    const mutHandlers = createLiveMutationHandlers({
      clientPool: pool,
      pollOptions: { sleepFn: async () => {} },
    });

    // Invalid vmid rejected
    for (const badVmid of [99, 100.5, '100', undefined]) {
      await expect(
        mutHandlers.proxmox_manage_snapshot!(
          { params: { node: 'pve1', vmid: badVmid, action: 'create', snapname: 's1' } },
          ctx
        )
      ).rejects.toMatchObject({ code: 'INVALID_CONFIG' });
    }
    // Missing principal fails closed
    await expect(
      mutHandlers.proxmox_manage_snapshot!(
        { dry_run: false, params: { node: 'pve1', vmid: 101, action: 'create', snapname: 's1' } },
        { inventory: ctx.inventory, toolsetProfile: 'full', allowWrites: true }
      )
    ).rejects.toMatchObject({ code: 'PERMISSION_DENIED' });

    // Live LXC snapshot create, rollback & delete
    const cRes = await mutHandlers.proxmox_manage_snapshot!(
      {
        dry_run: false,
        params: {
          node: 'pve1',
          kind: 'lxc',
          vmid: 101,
          action: 'create',
          snapname: 's1',
        },
      },
      ctx
    );
    expect(cRes.data.executed).toBe(true);
    expect(
      calls.some(
        (c) => c.method === 'POST' && c.url.endsWith('/lxc/101/snapshot') && c.body?.includes('s1')
      )
    ).toBe(true);

    const rbRes = await mutHandlers.proxmox_manage_snapshot!(
      {
        dry_run: false,
        params: {
          node: 'pve1',
          kind: 'lxc',
          vmid: 101,
          action: 'rollback',
          snapname: 's1',
        },
      },
      ctx
    );
    expect(rbRes.data.executed).toBe(true);
    expect(calls.some((c) => c.method === 'POST' && c.url.endsWith('/snapshot/s1/rollback'))).toBe(
      true
    );

    const delRes = await mutHandlers.proxmox_manage_snapshot!(
      {
        dry_run: false,
        params: {
          node: 'pve1',
          kind: 'qemu',
          vmid: 101,
          action: 'delete',
          snapname: 's1',
        },
      },
      ctx
    );
    expect(delRes.data.executed).toBe(true);
    expect(
      calls.some((c) => c.method === 'DELETE' && c.url.endsWith('/qemu/101/snapshot/s1'))
    ).toBe(true);

    // Backup dry_run & live vzdump body
    const bkDry = await mutHandlers.proxmox_trigger_backup_or_verify!(
      { params: { mode: 'vzdump', node: 'pve1', vmid: 101 } },
      ctx
    );
    expect(bkDry.data).toMatchObject({ dry_run: true, target_id: 'pve-mk', mode: 'vzdump' });
    const bkLive = await mutHandlers.proxmox_trigger_backup_or_verify!(
      { dry_run: false, params: { mode: 'vzdump', node: 'pve1', vmid: 101 } },
      ctx
    );
    expect(bkLive.data.executed).toBe(true);
    expect(
      calls.some((c) => c.url.endsWith('/vzdump') && c.body?.includes('"storage":"pbs"'))
    ).toBe(true);

    // Live migrate dry_run & DESTRUCTIVE ceph_degraded block
    const migDry = await mutHandlers.proxmox_live_migrate_workload!(
      {
        params: {
          node: 'pve1',
          kind: 'lxc',
          vmid: 101,
          target_node: 'pve2',
          total_voting_nodes: 3,
          online_voting_nodes: 3,
          cluster_ram_total_gb: 256,
          cluster_ram_used_gb: 64,
          target_node_ram_total_gb: 64,
        },
      },
      ctx
    );
    expect(migDry.data).toMatchObject({ dry_run: true, target_id: 'pve-mk', target_node: 'pve2' });
    await expect(
      mutHandlers.proxmox_live_migrate_workload!(
        {
          dry_run: false,
          params: {
            node: 'pve1',
            vmid: 101,
            target_node: 'pve2',
            blast_radius: {
              action: 'live_migrate',
              totalVotingNodes: 3,
              onlineVotingNodes: 3,
              nodesRemovedByAction: 0,
              clusterRamTotalGb: 256,
              clusterRamUsedGb: 64,
              targetNodeRamTotalGb: 64,
              cephDegraded: true,
            },
          },
        },
        ctx
      )
    ).rejects.toMatchObject({ code: 'PERMISSION_DENIED' });

    // Wave3 handlers: plan with method/endpoint/body/ttlSeconds/tags, missing plan_id, Semaphore dry_run_task_id/message
    const sem = new SemaphoreRestClient({
      baseUrl: 'https://sem.internal',
      apiToken: 'sem-secret',
      projectId: 1,
      allowedTemplateIds: [10],
      fetchFn: async (url, init) => {
        if (init.method === 'GET' && url.includes('/tasks/55')) {
          return {
            ok: true,
            status: 200,
            text: async () =>
              JSON.stringify({
                id: 55,
                template_id: 10,
                status: 'success',
                dry_run: true,
                end: new Date().toISOString(),
              }),
          };
        }
        return {
          ok: true,
          status: 201,
          text: async () => JSON.stringify({ id: 56, template_id: 10, status: 'waiting' }),
        };
      },
    });
    const exportDir = makeTempDir();
    const w3 = createWave3Handlers({
      planSigningSecret: SECRET_32,
      approvalMode: 'code-only',
      planStore: new PlanStore(),
      exportDir,
      approvalCodeNotifier: () => {},
      semaphoreClient: sem,
    });
    const planned = await w3.proxmox_plan_remediation!(
      {
        target_id: 'pve-mk',
        params: {
          action: 'enable_datacenter_firewall',
          method: 'PUT',
          endpoint: '/api2/json/cluster/firewall/options',
          body: { enable: 1 },
          ttlSeconds: 120,
          tags: ['managed-by:opentofu'],
          finding_ids: ['PVE-SEC-04'],
        },
      },
      ctx
    );
    expect(planned.data.finding_ids).toEqual(['PVE-SEC-04']);
    expect(planned.data.tags).toEqual(['managed-by:opentofu']);
    expect(planned.data.iac_hcl_snippet).toBeDefined();

    await expect(w3.proxmox_apply_planned_change!({ params: {} }, ctx)).rejects.toMatchObject({
      code: 'INVALID_CONFIG',
    });
    const sarifOut = await w3.proxmox_export_compliance_sarif!(
      { params: { output_dir: exportDir } },
      ctx
    );
    expect(sarifOut.data.findingCount).toBe(30);
    expect(String(sarifOut.data.sarifPath)).toContain(exportDir);

    const semRes = await w3.proxmox_semaphore_run_template!(
      { params: { template_id: 10, mode: 'check', message: 'audit check' } },
      ctx
    );
    expect(semRes.ok).toBe(true);
    const semApply = await w3.proxmox_semaphore_run_template!(
      {
        target_id: 'pve-mk',
        params: { template_id: 10, mode: 'apply', dry_run_task_id: 55, message: 'apply fix' },
      },
      ctx
    );
    expect(semApply.ok).toBe(true);
  });

  it('kills liveCisCollector & liveCollector edge-case mutants (403, CIRCUIT_OPEN, notifications, PBS crypt/verify)', async () => {
    const nowMs = Date.UTC(2026, 11, 23, 0, 0, 0);
    const makeMockClient = (
      routes: Readonly<Record<string, { status?: number; data?: unknown; throwErr?: Error }>>
    ): ProxmoxRestClient =>
      new ProxmoxRestClient(makeTarget(), 'tok', {
        dnsLookupFn: async () => [{ address: '10.0.0.10', family: 4 }],
        fetchFn: async (url) => {
          const u = new URL(url);
          const key = `${u.pathname}${u.search}`;
          const entry = routes[key] ?? routes[u.pathname];
          if (entry?.throwErr) {
            throw entry.throwErr;
          }
          const status = entry?.status ?? 200;
          return {
            ok: status >= 200 && status < 300,
            status,
            text: async () => JSON.stringify({ data: entry?.data ?? [] }),
          };
        },
      });

    // PVE CIS: notification enabled vs disabled, ACL / Administrator fail, cert expiry <= 30d, CIRCUIT_OPEN -> FAIL_CLOSED
    const pveClient = makeMockClient({
      '/api2/json/nodes': {
        data: [
          { node: 'pve1', status: 'online', maxmem: 100, mem: 60 },
          { node: 'pve2', status: 'online', maxmem: 100, mem: 40 },
        ],
      },
      '/api2/json/access/users?full=1': {
        data: [{ userid: 'old@pve', enable: 0, expire: Math.floor(nowMs / 1000) - 100 }],
      },
      '/api2/json/access/tfa': {
        throwErr: new ProxmoxSecurityError('CIRCUIT_OPEN', 'breaker open', EXIT_GUARDRAIL),
      },
      '/api2/json/access/acl': { data: [{ path: '/', roleid: 'Administrator' }] },
      '/api2/json/cluster/options': { data: {} },
      '/api2/json/cluster/notifications/targets': { data: [{ name: 'smtp', disable: false }] },
      '/api2/json/cluster/firewall/options': { data: { enable: 1, policy_in: 'DROP' } },
      '/api2/json/cluster/firewall/rules': {
        data: [{ enable: 1, action: 'REJECT', type: 'in', source: '0.0.0.0/0', macro: 'SSH' }],
      },
      '/api2/json/cluster/status': { data: [{ type: 'cluster', quorate: 1 }] },
      '/api2/json/cluster/config/nodes': {
        data: [{ ring0_addr: '10.0.0.1', ring1_addr: '10.0.1.1' }],
      },
      '/api2/json/cluster/resources': {
        data: [{ type: 'lxc', node: 'pve1', vmid: 200, status: 'running' }],
      },
      '/api2/json/nodes/pve1/lxc/200/config': { status: 403 },
      '/api2/json/nodes/pve1/lxc/200/firewall/options': { status: 403 },
      '/api2/json/nodes/pve1/certificates/info': {
        data: [{ notafter: Math.floor((nowMs + 10 * 86_400_000) / 1000) }],
      },
      '/api2/json/nodes/pve1/ceph/status': { data: { health: { status: 'HEALTH_WARN' } } },
    });
    const pveCis = await collectPveCisFull(pveClient, nowMs);
    expect(pveCis.circuitOpenEndpoints).toContain('access_tfa');
    expect(pveCis.forbiddenEndpoints).toContain('workloads_lxc');
    expect(pveCis.forbiddenEndpoints).toContain('firewall_rules');
    expect(pveCis.checks['PVE-SEC-10']).toBe(false);
    expect(pveCis.checks['PVE-SEC-07']).toBe(false);
    expect(pveCis.checks['PVE-SEC-15']).toBe(true);
    expect(pveCis.checks['PVE-HA-01']).toBe(true);
    expect(pveCis.checks['PVE-HA-03']).toBe(true);
    expect(pveCis.checks['PVE-HA-04']).toBe(true);

    // PBS CIS: WARNINGS verify state passes, crypt-mode encrypt passes, stale verify fails
    const pbsClient = makeMockClient({
      '/api2/json/admin/datastore': { data: [{ name: 'store1' }] },
      '/api2/json/status/datastore-usage': { data: [{ store: 'store1', used: 10, total: 100 }] },
      '/api2/json/admin/verify': {
        data: [
          {
            store: 'store1',
            'last-run-state': 'WARNINGS: 1',
            'last-run-endtime': Math.floor(nowMs / 1000) - 3600,
          },
        ],
      },
      '/api2/json/admin/prune': { data: [{ store: 'store1' }] },
      '/api2/json/admin/sync': { data: [{ store: 'store1' }] },
      '/api2/json/admin/datastore/store1/snapshots': {
        data: [
          { 'backup-id': '101', 'crypt-mode': 'encrypt', 'backup-time': Math.floor(nowMs / 1000) },
        ],
      },
    });
    const pbsCis = await collectPbsCisFull(pbsClient, nowMs);
    expect(pbsCis.checks['PBS-BAK-02']).toBe(true);
    expect(pbsCis.checks['PBS-BAK-04']).toBe(true);

    // LiveCollector: PBS dedupFactor, Ceph HEALTH_WARN, shared storage dedup & task logs fallback node
    const snap = await collectLiveFleetSnapshot(pveClient, makeTarget(), nowMs);
    expect(snap.cephHealth).toBe('HEALTH_WARN');
    const emptyNodeClient = makeMockClient({ '/api2/json/nodes': { data: [] } });
    const fallbackLogs = await collectLiveTaskLogs(emptyNodeClient, makeTarget(), { upid: '   ' });
    expect(fallbackLogs.node).toBe('pve');
  });
});
