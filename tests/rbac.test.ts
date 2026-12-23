// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { ProxmoxSecurityError } from '../src/security/errors.js';
import { createPublicKeyObject, verifyPemJwt } from '../src/security/jwtVerifier.js';
import {
  ROLE_DEFAULT_SCOPES,
  authenticateHttpRequest,
  parseToolsetProfile,
  principalHasScope,
} from '../src/security/rbac.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-proxmox-rbac-'));
  tempDirs.push(dir);
  return dir;
}

function signTestJwt(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  privateKey: crypto.KeyObject,
  alg: 'ES256' | 'RS256'
): string {
  const h = Buffer.from(JSON.stringify(header)).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const data = Buffer.from(`${h}.${p}`, 'utf8');
  const sig =
    alg === 'ES256'
      ? crypto.sign('sha256', data, { key: privateKey, dsaEncoding: 'ieee-p1363' })
      : crypto.sign('sha256', data, privateKey);
  return `${h}.${p}.${sig.toString('base64url')}`;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('REQ-007 & REQ-009: RBAC, toolset profiles, scoped tokens & ES256/RS256 JWT verification', () => {
  it('REQ-007: validates all 5 toolset profiles and rejects invalid profile names', () => {
    expect(parseToolsetProfile(undefined)).toBe('full');
    expect(parseToolsetProfile('   ')).toBe('full');
    expect(parseToolsetProfile('SRE-RO')).toBe('sre-ro');
    expect(parseToolsetProfile('secops-audit')).toBe('secops-audit');
    expect(parseToolsetProfile('pbs-backup')).toBe('pbs-backup');
    expect(parseToolsetProfile('vmware-migration')).toBe('vmware-migration');
    expect(() => parseToolsetProfile('unknown-profile')).toThrowError(ProxmoxSecurityError);
  });

  it('REQ-009: verifies ES256 and RS256 PEM JWTs with skew, audience, issuer, nbf, role, and scopes', () => {
    const ecPair = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const ecPubPem = ecPair.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const rsaPair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const rsaPubPem = rsaPair.publicKey.export({ type: 'spki', format: 'pem' }).toString();

    const now = 1_750_000_000;
    const ecToken = signTestJwt(
      { alg: 'ES256', typ: 'JWT' },
      {
        iss: 'https://idp.corp.local',
        aud: ['mcp-proxmox-rest'],
        sub: 'alice@corp.local',
        exp: now - 20, // within <= 30s skew
        nbf: now + 20, // within <= 30s skew
        mcp_role: 'secops',
        mcp_profile: 'secops-audit',
        scope: 'proxmox:read proxmox:audit',
      },
      ecPair.privateKey,
      'ES256'
    );

    const claims = verifyPemJwt(ecToken, {
      publicKeyPem: ecPubPem,
      expectedAlg: 'ES256',
      issuer: 'https://idp.corp.local',
      audience: 'mcp-proxmox-rest',
      nowSeconds: () => now,
    });
    expect(claims?.principalId).toBe('alice@corp.local');
    expect(claims?.role).toBe('secops');
    expect(claims?.scopes).toEqual(['proxmox:read', 'proxmox:audit']);
    expect(claims?.toolsetProfile).toBe('secops-audit');

    // Expired beyond 30s skew fails
    expect(
      verifyPemJwt(ecToken, {
        publicKeyPem: ecPubPem,
        expectedAlg: 'ES256',
        issuer: 'https://idp.corp.local',
        audience: 'mcp-proxmox-rest',
        nowSeconds: () => now + 60,
      })
    ).toBeNull();

    // nbf too far in future fails
    expect(
      verifyPemJwt(ecToken, {
        publicKeyPem: ecPubPem,
        expectedAlg: 'ES256',
        issuer: 'https://idp.corp.local',
        audience: 'mcp-proxmox-rest',
        nowSeconds: () => now - 60,
      })
    ).toBeNull();

    // RS256 valid token with scopes array
    const rsaToken = signTestJwt(
      { alg: 'RS256', typ: 'JWT' },
      {
        iss: 'https://idp.corp.local',
        aud: 'mcp-proxmox-rest',
        preferred_username: 'bob',
        exp: now + 300,
        mcp_role: 'admin',
        scopes: ['proxmox:read', 'proxmox:mutate'],
      },
      rsaPair.privateKey,
      'RS256'
    );
    const dir = makeTempDir();
    const rsaPubPath = path.join(dir, 'jwt.pub');
    fs.writeFileSync(rsaPubPath, rsaPubPem, { mode: 0o600 });
    fs.chmodSync(rsaPubPath, 0o600);

    const principal = authenticateHttpRequest(`Bearer ${rsaToken}`, {
      jwtPubkeyFile: rsaPubPath,
      jwtAlg: 'RS256',
      jwtIssuer: 'https://idp.corp.local',
      jwtAudience: 'mcp-proxmox-rest',
      nowSeconds: () => now,
    });
    expect(principal?.principalId).toBe('bob');
    expect(principal?.authMethod).toBe('jwt_pem');
    expect(principal && principalHasScope(principal, 'proxmox:mutate')).toBe(true);
    expect(principal && principalHasScope(principal, 'proxmox:semaphore')).toBe(false);

    // Mismatched alg/key type throws INVALID_CONFIG
    expect(() => createPublicKeyObject(ecPubPem, 'RS256')).toThrowError(ProxmoxSecurityError);

    // Malformed / wrong alg / wrong sig / missing claims return null
    expect(
      verifyPemJwt('not-a-jwt', {
        publicKeyPem: ecPubPem,
        expectedAlg: 'ES256',
        issuer: 'x',
        audience: 'y',
      })
    ).toBeNull();
    expect(
      verifyPemJwt(`${ecToken.slice(0, -4)}AAAA`, {
        publicKeyPem: ecPubPem,
        expectedAlg: 'ES256',
        issuer: 'https://idp.corp.local',
        audience: 'mcp-proxmox-rest',
        nowSeconds: () => now,
      })
    ).toBeNull();
    expect(
      verifyPemJwt(rsaToken, {
        publicKeyPem: ecPubPem,
        expectedAlg: 'ES256',
        issuer: 'https://idp.corp.local',
        audience: 'mcp-proxmox-rest',
        nowSeconds: () => now,
      })
    ).toBeNull();

    const invalidRoleToken = signTestJwt(
      { alg: 'RS256' },
      {
        iss: 'https://idp.corp.local',
        aud: 'mcp-proxmox-rest',
        sub: 'ghost',
        exp: now + 300,
        mcp_role: 'superroot',
        scope: 'proxmox:read',
      },
      rsaPair.privateKey,
      'RS256'
    );
    expect(
      authenticateHttpRequest(`Bearer ${invalidRoleToken}`, {
        jwtPubkeyFile: rsaPubPath,
        jwtAlg: 'RS256',
        jwtIssuer: 'https://idp.corp.local',
        jwtAudience: 'mcp-proxmox-rest',
        nowSeconds: () => now,
      })
    ).toBeNull();
  });

  it('REQ-009: authenticates 0600 scoped token YAML and >=32-char static bearer tokens', () => {
    const dir = makeTempDir();
    const scopedPath = path.join(dir, 'rbac.yaml');
    fs.writeFileSync(
      scopedPath,
      `
tokens:
  - principal_id: sre-bot
    token_env: SRE_BOT_TOKEN
    role: operator
    toolset_profile: pbs-backup
`
    );
    fs.chmodSync(scopedPath, 0o600);

    const longTok = 'a'.repeat(36);
    const principal = authenticateHttpRequest(`Bearer ${longTok}`, {
      scopedTokensFile: scopedPath,
      env: { SRE_BOT_TOKEN: longTok },
    });
    expect(principal?.principalId).toBe('sre-bot');
    expect(principal?.authMethod).toBe('scoped_token_env');
    expect(principal?.toolsetProfile).toBe('pbs-backup');
    expect(principal && principalHasScope(principal, 'proxmox:mutate')).toBe(true);

    // Wrong token fails
    expect(
      authenticateHttpRequest(`Bearer ${'b'.repeat(36)}`, {
        scopedTokensFile: scopedPath,
        env: { SRE_BOT_TOKEN: longTok },
      })
    ).toBeNull();

    // Missing header or non-Bearer fails
    expect(authenticateHttpRequest(undefined, { bearerToken: longTok })).toBeNull();
    expect(authenticateHttpRequest('Basic dXNlcjpwYXNz', { bearerToken: longTok })).toBeNull();

    // Static bearer >= 32 chars succeeds; < 32 chars throws
    const staticPrincipal = authenticateHttpRequest(`Bearer ${longTok}`, {
      bearerToken: longTok,
      defaultRole: 'secops',
      defaultToolsetProfile: 'secops-audit',
    });
    expect(staticPrincipal?.authMethod).toBe('bearer_token');
    expect([...(staticPrincipal?.scopes ?? [])]).toEqual([...ROLE_DEFAULT_SCOPES.secops]);

    expect(() =>
      authenticateHttpRequest('Bearer short-token', { bearerToken: 'short-token' })
    ).toThrowError(ProxmoxSecurityError);

    // Invalid YAML schema throws INVALID_CONFIG
    const badPath = path.join(dir, 'bad-rbac.yaml');
    fs.writeFileSync(badPath, 'tokens: []\n');
    fs.chmodSync(badPath, 0o600);
    expect(() =>
      authenticateHttpRequest(`Bearer ${longTok}`, { scopedTokensFile: badPath })
    ).toThrowError(ProxmoxSecurityError);

    // Edge cases: empty bearer value, static bearer mismatch, default viewer role
    expect(authenticateHttpRequest('Bearer    ', { bearerToken: longTok })).toBeNull();
    expect(
      authenticateHttpRequest(`Bearer ${'z'.repeat(36)}`, { bearerToken: longTok })
    ).toBeNull();
    const defaultViewer = authenticateHttpRequest(`Bearer ${longTok}`, { bearerToken: longTok });
    expect(defaultViewer?.role).toBe('viewer');
    expect(defaultViewer?.toolsetProfile).toBe('full');
  });

  it('REQ-009: rejects malformed JWT segments, non-object payloads, missing exp/aud/principal/scopes, and invalid scopes', () => {
    const ecPair = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const ecPubPem = ecPair.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const now = Math.floor(Date.now() / 1000);
    const baseCfg = {
      publicKeyPem: ecPubPem,
      expectedAlg: 'ES256' as const,
      issuer: 'https://idp.corp.local',
      audience: 'mcp-proxmox-rest',
    };

    expect(verifyPemJwt('bad!char.payload.sig', baseCfg)).toBeNull();
    const nonJsonSeg = Buffer.from('not-json').toString('base64url');
    const arraySeg = Buffer.from('[1,2]').toString('base64url');
    expect(verifyPemJwt(`${nonJsonSeg}.${arraySeg}.sig`, baseCfg)).toBeNull();

    const badAud = signTestJwt(
      { alg: 'ES256' },
      {
        iss: baseCfg.issuer,
        aud: 12345,
        sub: 'u',
        exp: now + 60,
        mcp_role: 'viewer',
        scope: 'proxmox:read',
      },
      ecPair.privateKey,
      'ES256'
    );
    expect(verifyPemJwt(badAud, baseCfg)).toBeNull();

    const badExp = signTestJwt(
      { alg: 'ES256' },
      {
        iss: baseCfg.issuer,
        aud: baseCfg.audience,
        sub: 'u',
        exp: 'soon',
        mcp_role: 'viewer',
        scope: 'proxmox:read',
      },
      ecPair.privateKey,
      'ES256'
    );
    expect(verifyPemJwt(badExp, baseCfg)).toBeNull();

    const missingSub = signTestJwt(
      { alg: 'ES256' },
      {
        iss: baseCfg.issuer,
        aud: baseCfg.audience,
        exp: now + 60,
        mcp_role: 'viewer',
        scope: 'proxmox:read',
      },
      ecPair.privateKey,
      'ES256'
    );
    expect(verifyPemJwt(missingSub, baseCfg)).toBeNull();

    const missingScopes = signTestJwt(
      { alg: 'ES256' },
      { iss: baseCfg.issuer, aud: baseCfg.audience, sub: 'u', exp: now + 60, mcp_role: 'viewer' },
      ecPair.privateKey,
      'ES256'
    );
    expect(verifyPemJwt(missingScopes, baseCfg)).toBeNull();

    const badRoleType = signTestJwt(
      { alg: 'ES256' },
      {
        iss: baseCfg.issuer,
        aud: baseCfg.audience,
        sub: 'u',
        exp: now + 60,
        mcp_role: 999,
        scope: 'proxmox:read',
      },
      ecPair.privateKey,
      'ES256'
    );
    expect(verifyPemJwt(badRoleType, baseCfg)).toBeNull();

    const dir = makeTempDir();
    const pubFile = path.join(dir, 'ec.pub');
    fs.writeFileSync(pubFile, ecPubPem, { mode: 0o600 });
    fs.chmodSync(pubFile, 0o600);

    const unknownScopesOnly = signTestJwt(
      { alg: 'ES256' },
      {
        iss: baseCfg.issuer,
        aud: baseCfg.audience,
        sub: 'u',
        exp: now + 60,
        mcp_role: 'viewer',
        scope: 'other:scope',
      },
      ecPair.privateKey,
      'ES256'
    );
    expect(
      authenticateHttpRequest(`Bearer ${unknownScopesOnly}`, {
        jwtPubkeyFile: pubFile,
        jwtAlg: 'ES256',
        jwtIssuer: baseCfg.issuer,
        jwtAudience: baseCfg.audience,
      })
    ).toBeNull();

    const unknownProfileFallback = signTestJwt(
      { alg: 'ES256' },
      {
        iss: baseCfg.issuer,
        aud: baseCfg.audience,
        email: 'ops@corp.local',
        exp: now + 60,
        mcp_role: 'viewer',
        mcp_profile: 'nonexistent-profile',
        scope: 'proxmox:read',
      },
      ecPair.privateKey,
      'ES256'
    );
    const p = authenticateHttpRequest(`Bearer ${unknownProfileFallback}`, {
      jwtPubkeyFile: pubFile,
      jwtAlg: 'ES256',
      jwtIssuer: baseCfg.issuer,
      jwtAudience: baseCfg.audience,
      defaultToolsetProfile: 'sre-ro',
    });
    expect(p?.principalId).toBe('ops@corp.local');
    expect(p?.toolsetProfile).toBe('sre-ro');

    const validProfileJwt = signTestJwt(
      { alg: 'ES256' },
      {
        iss: baseCfg.issuer,
        aud: baseCfg.audience,
        sub: 'mig-user',
        exp: now + 60,
        mcp_role: 'secops',
        mcp_profile: 'vmware-migration',
        scope: 'proxmox:read proxmox:audit',
      },
      ecPair.privateKey,
      'ES256'
    );
    const p2 = authenticateHttpRequest(`Bearer ${validProfileJwt}`, {
      jwtPubkeyFile: pubFile,
      jwtAlg: 'ES256',
      jwtIssuer: baseCfg.issuer,
      jwtAudience: baseCfg.audience,
    });
    expect(p2?.toolsetProfile).toBe('vmware-migration');

    const scopedExplicit = path.join(dir, 'rbac-explicit.yaml');
    fs.writeFileSync(
      scopedExplicit,
      `
tokens:
  - principal_id: explicit-auditor
    token_env: EXPLICIT_AUD_TOK
    role: secops
    scopes:
      - proxmox:read
`
    );
    fs.chmodSync(scopedExplicit, 0o600);
    const tok32 = 'k'.repeat(32);
    const expPrincipal = authenticateHttpRequest(`Bearer ${tok32}`, {
      scopedTokensFile: scopedExplicit,
      env: { EXPLICIT_AUD_TOK: tok32 },
      defaultToolsetProfile: 'secops-audit',
    });
    expect(expPrincipal?.toolsetProfile).toBe('secops-audit');
    expect([...(expPrincipal?.scopes ?? [])]).toEqual(['proxmox:read']);
  });
});
