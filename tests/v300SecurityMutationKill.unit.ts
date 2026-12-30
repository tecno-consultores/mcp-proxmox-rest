// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Targeted mutation-killing unit suite for Stryker security shard (REQ-120):
// errors.ts, fileGuard.ts, httpSecurity.ts, jwtVerifier.ts, externalFetch.ts, oidcJwks.ts.

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { EXIT_GUARDRAIL, ProxmoxSecurityError } from '../src/security/errors.js';
import {
  assertAllowedNvdUrl,
  assertAllowedProxmoxDocUrl,
  createPinnedIpAgent,
  isBlockedNonPublicIp,
  safeExternalFetch,
} from '../src/security/externalFetch.js';
import { readSecureFileUtf8Sync } from '../src/security/fileGuard.js';
import {
  createNdjsonAuditSink,
  HttpSlidingWindowRateLimiter,
  SingleUseNonceStore,
} from '../src/security/httpSecurity.js';
import { isStrongJwtPublicKey, verifyJwtWithKey } from '../src/security/jwtVerifier.js';
import { OidcJwksVerifier } from '../src/security/oidcJwks.js';

const TEMP_DIRS: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  TEMP_DIRS.push(dir);
  return dir;
}

afterEach(() => {
  while (TEMP_DIRS.length > 0) {
    const dir = TEMP_DIRS.pop();
    if (dir !== undefined) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

function signEcJwt(
  privateKey: crypto.KeyObject,
  header: Record<string, unknown>,
  payload: Record<string, unknown>
): string {
  const h = Buffer.from(JSON.stringify(header)).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto
    .sign('sha256', Buffer.from(`${h}.${p}`), { key: privateKey, dsaEncoding: 'ieee-p1363' })
    .toString('base64url');
  return `${h}.${p}.${sig}`;
}

function captureSecurityError(fn: () => unknown): ProxmoxSecurityError {
  try {
    fn();
  } catch (err) {
    if (err instanceof ProxmoxSecurityError) {
      return err;
    }
    throw err;
  }
  throw new Error('Expected ProxmoxSecurityError to be thrown');
}

describe('REQ-120 Security Shard Mutation Kill Suite', () => {
  it('kills errors.ts, fileGuard.ts & httpSecurity.ts survived mutants', async () => {
    // 1. errors.ts
    const errObj = new ProxmoxSecurityError('PERMISSION_DENIED', 'denied', EXIT_GUARDRAIL);
    expect(errObj.name).toBe('ProxmoxSecurityError');
    expect(errObj.code).toBe('PERMISSION_DENIED');
    expect(errObj.exitCode).toBe(EXIT_GUARDRAIL);

    // 2. fileGuard.ts: exact maxBytes boundary, dev/ino independent checks, path traversal & win32 skip
    const dir = makeTempDir('mcp-sec-mk-');
    const secFile = path.join(dir, 'secret.txt');
    fs.writeFileSync(secFile, '0123456789', { mode: 0o600 });
    fs.chmodSync(secFile, 0o600);
    expect(readSecureFileUtf8Sync(secFile, { maxBytes: 10 })).toBe('0123456789');

    const tooBigErr = captureSecurityError(() => readSecureFileUtf8Sync(secFile, { maxBytes: 9 }));
    expect(tooBigErr.code).toBe('RESPONSE_TOO_LARGE');

    const realStat = fs.statSync(secFile);
    const diffInoErr = captureSecurityError(() =>
      readSecureFileUtf8Sync(secFile, {
        statSyncFn: () => ({ dev: realStat.dev, ino: realStat.ino + 1 }),
      })
    );
    expect(diffInoErr.code).toBe('SYMLINK_FORBIDDEN');

    const diffDevErr = captureSecurityError(() =>
      readSecureFileUtf8Sync(secFile, {
        statSyncFn: () => ({ dev: realStat.dev + 1, ino: realStat.ino }),
      })
    );
    expect(diffDevErr.code).toBe('SYMLINK_FORBIDDEN');

    const uidErr = captureSecurityError(() =>
      readSecureFileUtf8Sync(secFile, { expectedUid: 65534 })
    );
    expect(uidErr.code).toBe('PERMISSION_DENIED');

    const wideFile = path.join(dir, 'wide.txt');
    fs.writeFileSync(wideFile, 'ok', { mode: 0o644 });
    fs.chmodSync(wideFile, 0o644);
    expect(captureSecurityError(() => readSecureFileUtf8Sync(wideFile)).code).toBe(
      'PERMISSION_DENIED'
    );
    expect(readSecureFileUtf8Sync(wideFile, { platform: 'win32' })).toBe('ok');

    // allowedBaseDir confinement: exact parent '..', external path, and legitimate '..dotfile'
    const subDir = path.join(dir, 'base');
    fs.mkdirSync(subDir);
    const dotFile = path.join(subDir, '..safe.json');
    fs.writeFileSync(dotFile, '{}', { mode: 0o600 });
    fs.chmodSync(dotFile, 0o600);
    expect(readSecureFileUtf8Sync(dotFile, { allowedBaseDir: subDir })).toBe('{}');
    expect(
      captureSecurityError(() => readSecureFileUtf8Sync(secFile, { allowedBaseDir: subDir })).code
    ).toBe('SYMLINK_FORBIDDEN');
    expect(
      captureSecurityError(() => readSecureFileUtf8Sync(dir, { allowedBaseDir: subDir })).code
    ).toBe('PERMISSION_DENIED');

    // 3. httpSecurity.ts: SingleUseNonceStore code, exact cutoff boundary & NDJSON error hooks / non-enumerable
    const nonces = new SingleUseNonceStore(2);
    nonces.consumeOnce({ planId: 'p1', nonce: 'n1', expiresAtMs: 5000, nowMs: 1000 });
    const replayErr = captureSecurityError(() =>
      nonces.consumeOnce({ planId: 'p1', nonce: 'n1', expiresAtMs: 5000, nowMs: 1000 })
    );
    expect(replayErr.code).toBe('PERMISSION_DENIED');

    let rlClock = 1000;
    const rl = new HttpSlidingWindowRateLimiter({
      maxRequests: 1,
      windowMs: 1000,
      maxBuckets: 2,
      nowMs: () => rlClock,
    });
    expect(rl.allow('10.0.0.1')).toBe(true);
    rlClock = 1999;
    expect(rl.allow('10.0.0.1')).toBe(false);
    // Exact boundary: cutoff = 2000 - 1000 = 1000, ts (1000) <= cutoff -> expired!
    rlClock = 2000;
    expect(rl.allow('10.0.0.1')).toBe(true);
    expect(rl.allow('10.0.0.2')).toBe(true);
    expect(rl.allow('10.0.0.1')).toBe(false);
    expect(rl.allow('10.0.0.2')).toBe(false);

    const logPath = path.join(dir, 'audit-dir-target');
    fs.mkdirSync(logPath); // writing NDJSON to a directory triggers open/write error
    const ctorErrs: unknown[] = [];
    const hookedErrs: unknown[] = [];
    const badSink = createNdjsonAuditSink(logPath, (e) => ctorErrs.push(e));
    expect(Object.keys(badSink)).not.toContain('registerErrorHook');
    badSink.registerErrorHook?.((e) => hookedErrs.push(e));
    badSink({
      ts: '2026-01-01T00:00:00Z',
      method: 'GET',
      path: '/mcp',
      status: 200,
      clientIp: '127.0.0.1',
      principalId: 'ops-test',
      durationMs: 1,
    });
    expect(ctorErrs.length).toBeGreaterThan(0);
    expect(hookedErrs.length).toBeGreaterThan(0);
    void badSink.close?.();
  });

  it('kills jwtVerifier.ts survived mutants (malformed segments, boundaries, scopes, key strength)', () => {
    const { publicKey: ecPub, privateKey: ecPriv } = crypto.generateKeyPairSync('ec', {
      namedCurve: 'P-256',
    });
    const { publicKey: ec384Pub } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' });
    const weakRsaModulus = Number('1024');
    const { publicKey: rsaWeakPub } = crypto.generateKeyPairSync('rsa', {
      modulusLength: weakRsaModulus,
    });

    expect(isStrongJwtPublicKey(ecPub, 'ES256')).toBe(true);
    expect(isStrongJwtPublicKey(ec384Pub, 'ES256')).toBe(false);
    expect(isStrongJwtPublicKey(ecPub, 'RS256')).toBe(false);
    expect(isStrongJwtPublicKey(rsaWeakPub, 'RS256')).toBe(false);

    const nowSec = 1_700_000_000;
    const baseOpts = {
      expectedAlg: 'ES256' as const,
      issuer: 'https://idp.example',
      audience: 'mcp',
      nowSeconds: () => nowSec,
    };

    // Malformed token structures & non-object JSON segments
    expect(verifyJwtWithKey('a.b', ecPub, baseOpts)).toBeNull();
    expect(verifyJwtWithKey('a.b.c.d', ecPub, baseOpts)).toBeNull();
    expect(verifyJwtWithKey('a..c', ecPub, baseOpts)).toBeNull();
    expect(verifyJwtWithKey('a!.b.c', ecPub, baseOpts)).toBeNull();
    const arrSeg = Buffer.from('[]').toString('base64url');
    const nullSeg = Buffer.from('null').toString('base64url');
    expect(verifyJwtWithKey(`${arrSeg}.${arrSeg}.sig`, ecPub, baseOpts)).toBeNull();
    expect(verifyJwtWithKey(`${nullSeg}.${nullSeg}.sig`, ecPub, baseOpts)).toBeNull();

    const makeBasePayload = (extra: Record<string, unknown> = {}) => ({
      iss: 'https://idp.example',
      aud: 'mcp',
      sub: 'user-1',
      exp: nowSec + 120,
      iat: nowSec,
      mcp_role: 'secops',
      scope: 'proxmox:read   proxmox:audit',
      ...extra,
    });

    // Multi-space scope splitting & scopes[] filtering non-strings/empty strings
    const multiSpaceTok = signEcJwt(ecPriv, { alg: 'ES256', typ: 'JWT' }, makeBasePayload());
    const verifiedMulti = verifyJwtWithKey(multiSpaceTok, ecPub, baseOpts);
    expect(verifiedMulti?.scopes).toEqual(['proxmox:read', 'proxmox:audit']);

    const arrayScopeTok = signEcJwt(
      ecPriv,
      { alg: 'ES256', typ: 'JWT' },
      makeBasePayload({ scope: '', scopes: [42, '', 'proxmox:read', null] })
    );
    expect(verifyJwtWithKey(arrayScopeTok, ecPub, baseOpts)?.scopes).toEqual(['proxmox:read']);

    // Exact 30-second skew boundaries for nbf, iat, exp + non-numeric values
    const okBoundaries = signEcJwt(
      ecPriv,
      { alg: 'ES256', typ: 'JWT' },
      makeBasePayload({ nbf: nowSec + 30, iat: nowSec + 30, exp: nowSec - 30 })
    );
    expect(verifyJwtWithKey(okBoundaries, ecPub, baseOpts)).not.toBeNull();

    const badNbf = signEcJwt(
      ecPriv,
      { alg: 'ES256', typ: 'JWT' },
      makeBasePayload({ nbf: nowSec + 31 })
    );
    expect(verifyJwtWithKey(badNbf, ecPub, baseOpts)).toBeNull();

    const badNbfType = signEcJwt(
      ecPriv,
      { alg: 'ES256', typ: 'JWT' },
      makeBasePayload({ nbf: 'soon' })
    );
    expect(verifyJwtWithKey(badNbfType, ecPub, baseOpts)).toBeNull();

    const badIat = signEcJwt(
      ecPriv,
      { alg: 'ES256', typ: 'JWT' },
      makeBasePayload({ iat: nowSec + 31 })
    );
    expect(verifyJwtWithKey(badIat, ecPub, baseOpts)).toBeNull();

    const badIatType = signEcJwt(
      ecPriv,
      { alg: 'ES256', typ: 'JWT' },
      makeBasePayload({ iat: 'now' })
    );
    expect(verifyJwtWithKey(badIatType, ecPub, baseOpts)).toBeNull();

    const badExp = signEcJwt(
      ecPriv,
      { alg: 'ES256', typ: 'JWT' },
      makeBasePayload({ exp: nowSec - 31 })
    );
    expect(verifyJwtWithKey(badExp, ecPub, baseOpts)).toBeNull();

    const badExpType = signEcJwt(
      ecPriv,
      { alg: 'ES256', typ: 'JWT' },
      makeBasePayload({ exp: 'later' })
    );
    expect(verifyJwtWithKey(badExpType, ecPub, baseOpts)).toBeNull();

    // Missing iat still permitted
    const noIat = signEcJwt(
      ecPriv,
      { alg: 'ES256', typ: 'JWT' },
      makeBasePayload({ iat: undefined })
    );
    expect(verifyJwtWithKey(noIat, ecPub, baseOpts)).not.toBeNull();
  });

  it('kills externalFetch.ts & oidcJwks.ts survived mutants', async () => {
    // 1. externalFetch.ts: IPv6 zone stripping, exact SSRF messages/codes, explicit :443 & non-443 port
    expect(isBlockedNonPublicIp('fe80::1%eth0')).toBe(true);
    expect(isBlockedNonPublicIp('2001:4860:4860::8888%eth0')).toBe(false);
    expect(isBlockedNonPublicIp('not-an-ip-at-all')).toBe(true);

    expect(
      assertAllowedProxmoxDocUrl('https://pve.proxmox.com:443/pve-docs/chapter-pve-firewall.html')
        .hostname
    ).toBe('pve.proxmox.com');

    const errMalformed = captureSecurityError(() =>
      assertAllowedProxmoxDocUrl('https://pve.proxmox.com/pve-docs/%E0%A4%A')
    );
    expect(errMalformed.code).toBe('SSRF_BLOCKED');
    expect(errMalformed.message).toContain('Malformed percent-encoding');

    const errBackslash = captureSecurityError(() =>
      assertAllowedProxmoxDocUrl('https://pve.proxmox.com/pve-docs/a\\b.html')
    );
    expect(errBackslash.code).toBe('SSRF_BLOCKED');
    expect(errBackslash.message).toContain('control characters or backslashes');

    const errTraversal = captureSecurityError(() =>
      assertAllowedProxmoxDocUrl('https://pve.proxmox.com/pve-docs/a/../b.html')
    );
    expect(errTraversal.code).toBe('SSRF_BLOCKED');
    expect(errTraversal.message).toContain('Path traversal');

    const errDotSeg = captureSecurityError(() =>
      assertAllowedProxmoxDocUrl('https://pve.proxmox.com/pve-docs/./b.html')
    );
    expect(errDotSeg.code).toBe('SSRF_BLOCKED');

    const errUserinfo = captureSecurityError(() =>
      assertAllowedProxmoxDocUrl('https://user:pass@pve.proxmox.com/pve-docs/a.html')
    );
    expect(errUserinfo.code).toBe('CLEARTEXT_SECRET_FORBIDDEN');
    expect(errUserinfo.message).toContain('Userinfo credentials');

    const errPort = captureSecurityError(() =>
      assertAllowedProxmoxDocUrl('https://pve.proxmox.com:8443/pve-docs/a.html')
    );
    expect(errPort.code).toBe('SSRF_BLOCKED');
    expect(errPort.message).toContain('port 443');

    expect(assertAllowedProxmoxDocUrl('pve-docs/a.html').href).toBe(
      'https://pve.proxmox.com/pve-docs/a.html'
    );
    const errNoSchemeTrav = captureSecurityError(() =>
      assertAllowedProxmoxDocUrl('pve-docs/../secret.html')
    );
    expect(errNoSchemeTrav.code).toBe('SSRF_BLOCKED');

    const errBadChars = captureSecurityError(() =>
      assertAllowedProxmoxDocUrl('https://pve.proxmox.com/pve-docs/a%5Cb.html')
    );
    expect(errBadChars.code).toBe('SSRF_BLOCKED');
    expect(errBadChars.message).toContain('forbidden characters');

    // safeExternalFetch exact maxBytes boundary
    const exactUrl = new URL('https://pve.proxmox.com/pve-docs/index.html');
    const okRes = await safeExternalFetch(exactUrl, {
      maxBytes: 5,
      dnsLookupFn: async () => [{ address: '93.184.216.34' }],
      fetchFn: async () => new Response('12345', { status: 200 }),
    });
    expect(okRes.body).toBe('12345');
    await expect(
      safeExternalFetch(exactUrl, {
        maxBytes: 5,
        dnsLookupFn: async () => [{ address: '93.184.216.34' }],
        fetchFn: async () => new Response('123456', { status: 200 }),
      })
    ).rejects.toMatchObject({ code: 'RESPONSE_TOO_LARGE' });

    // 2. oidcJwks.ts: inFlightFetch dedup, use/alg filtering, mixed public+private DNS, IPv6 bracket strip, maxResponseBytes clamp & staleIfErrorMs=0
    const { publicKey: ecPub, privateKey: ecPriv } = crypto.generateKeyPairSync('ec', {
      namedCurve: 'P-256',
    });
    const jwkBase = ecPub.export({ format: 'jwk' }) as Record<string, unknown>;
    const nowSec = Math.floor(Date.now() / 1000);
    const makeTok = (kid: string) =>
      signEcJwt(
        ecPriv,
        { alg: 'ES256', typ: 'JWT', kid },
        {
          iss: 'https://idp.example',
          aud: 'mcp',
          sub: 'u-oidc',
          exp: nowSec + 300,
          iat: nowSec - 5,
          mcp_role: 'viewer',
          scope: 'proxmox:read',
        }
      );

    // Concurrent stampede dedup (inFlightFetch) using deterministic deferred gate (zero setTimeout)
    let fetchCount = 0;
    let releaseDedupFetch!: () => void;
    const dedupGate = new Promise<void>((r) => {
      releaseDedupFetch = r;
    });
    let markDedupStarted!: () => void;
    const dedupStarted = new Promise<void>((r) => {
      markDedupStarted = r;
    });
    const dedupVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example/jwks.json',
      issuer: 'https://idp.example',
      audience: 'mcp',
      expectedAlg: 'ES256',
      dnsLookupFn: async () => [{ address: '93.184.216.34' }],
      fetchFn: async () => {
        fetchCount += 1;
        markDedupStarted();
        await dedupGate;
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({ keys: [{ ...jwkBase, kid: 'k1', use: 'sig', alg: 'ES256' }] }),
        };
      },
    });
    const dedupP1 = dedupVerifier.verifyToken(makeTok('k1'));
    await dedupStarted;
    const dedupP2 = dedupVerifier.verifyToken(makeTok('k1'));
    releaseDedupFetch();
    const [pA, pB] = await Promise.all([dedupP1, dedupP2]);
    expect(pA?.principalId).toBe('u-oidc');
    expect(pB?.principalId).toBe('u-oidc');
    expect(fetchCount).toBe(1);

    // Mixed public + private DNS record MUST fail with SSRF_BLOCKED (kills records.every mutant!)
    const mixedDnsVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example/jwks.json',
      issuer: 'https://idp.example',
      audience: 'mcp',
      expectedAlg: 'ES256',
      urlPolicy: { allowedCidrs: [] },
      dnsLookupFn: async () => [{ address: '93.184.216.34' }, { address: '127.0.0.1' }],
      fetchFn: async () => ({ ok: true, status: 200, text: async () => '{"keys":[]}' }),
    });
    await expect(mixedDnsVerifier.verifyToken(makeTok('k1'))).rejects.toMatchObject({
      code: 'SSRF_BLOCKED',
    });

    // IPv6 literal URL strips brackets before DNS lookup + maxResponseBytes clamps minimum to 1024
    let seenDnsHost = '';
    const v6Body = JSON.stringify({
      keys: [{ ...jwkBase, kid: 'k6', use: 'sig', alg: 'ES256' }],
    });
    const v6Verifier = new OidcJwksVerifier({
      jwksUrl: 'https://[2001:4860:4860::8888]/jwks.json',
      issuer: 'https://idp.example',
      audience: 'mcp',
      expectedAlg: 'ES256',
      maxResponseBytes: 10, // clamped UP to 1024 -> valid ~250-byte body MUST succeed!
      dnsLookupFn: async (h) => {
        seenDnsHost = h;
        return [{ address: '2001:4860:4860::8888' }];
      },
      fetchFn: async () => ({ ok: true, status: 200, text: async () => v6Body }),
    });
    expect((await v6Verifier.verifyToken(makeTok('k6')))?.principalId).toBe('u-oidc');
    expect(seenDnsHost).toBe('2001:4860:4860::8888');

    // Exact 1024-byte response passes; 1025-byte response fails with RESPONSE_TOO_LARGE
    const padTo = (targetLen: number): string => {
      const base = JSON.stringify({ keys: [{ ...jwkBase, kid: 'k1', use: 'sig', alg: 'ES256' }] });
      return `${base}${' '.repeat(Math.max(0, targetLen - base.length))}`;
    };
    const exact1024Verifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example/jwks.json',
      issuer: 'https://idp.example',
      audience: 'mcp',
      expectedAlg: 'ES256',
      maxResponseBytes: 1024,
      dnsLookupFn: async () => [{ address: '93.184.216.34' }],
      fetchFn: async () => ({ ok: true, status: 200, text: async () => padTo(1024) }),
    });
    expect(await exact1024Verifier.verifyToken(makeTok('k1'))).not.toBeNull();

    const over1024Verifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example/jwks.json',
      issuer: 'https://idp.example',
      audience: 'mcp',
      expectedAlg: 'ES256',
      maxResponseBytes: 1024,
      dnsLookupFn: async () => [{ address: '93.184.216.34' }],
      fetchFn: async () => ({ ok: true, status: 200, text: async () => padTo(1025) }),
    });
    await expect(over1024Verifier.verifyToken(makeTok('k1'))).rejects.toMatchObject({
      code: 'SSRF_BLOCKED',
    });

    // Rejects use='enc', mismatched alg, null JSON, non-array keys, and respects staleIfErrorMs=0
    let clockMs = Date.now();
    let mode: 'ok' | 'enc' | 'null' | 'nonarr' | 'err' = 'enc';
    const edgeVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example/jwks.json',
      issuer: 'https://idp.example',
      audience: 'mcp',
      expectedAlg: 'ES256',
      cacheTtlSeconds: 1,
      staleIfErrorMs: 0,
      nowMs: () => clockMs,
      dnsLookupFn: async () => [{ address: '93.184.216.34' }],
      fetchFn: async () => {
        if (mode === 'err') throw new Error('network-down');
        if (mode === 'null') return { ok: true, status: 200, text: async () => 'null' };
        if (mode === 'nonarr') return { ok: true, status: 200, text: async () => '{"keys":"bad"}' };
        if (mode === 'enc') {
          return {
            ok: true,
            status: 200,
            text: async () =>
              JSON.stringify({
                keys: [
                  { ...jwkBase, kid: 'k-enc', use: 'enc', alg: 'ES256' },
                  { ...jwkBase, kid: 'k-alg', use: 'sig', alg: 'RS256' },
                ],
              }),
          };
        }
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({ keys: [{ ...jwkBase, kid: 'k1', use: 'sig', alg: 'ES256' }] }),
        };
      },
    });
    expect(await edgeVerifier.verifyToken(makeTok('k-enc'))).toBeNull();
    clockMs += 60_000;
    mode = 'null';
    expect(await edgeVerifier.verifyToken(makeTok('k1'))).toBeNull();
    clockMs += 60_000;
    mode = 'nonarr';
    expect(await edgeVerifier.verifyToken(makeTok('k1'))).toBeNull();
    clockMs += 60_000;
    mode = 'ok';
    expect(await edgeVerifier.verifyToken(makeTok('k1'))).not.toBeNull();
    // Advance past cacheTtlSeconds (1s) and staleIfErrorMs (0) -> remote error MUST NOT serve stale cache!
    clockMs += 60_000;
    mode = 'err';
    await expect(edgeVerifier.verifyToken(makeTok('k1'))).rejects.toThrow(/network-down/);

    // allowedCidrs enforcement on OIDC JWKS
    const cidrVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.corp.local/jwks.json',
      issuer: 'https://idp.example',
      audience: 'mcp',
      expectedAlg: 'ES256',
      urlPolicy: { allowedHosts: ['idp.corp.local'], allowedCidrs: ['10.20.0.0/16'] },
      dnsLookupFn: async () => [{ address: '10.99.0.1' }],
      fetchFn: async () => ({ ok: true, status: 200, text: async () => '{"keys":[]}' }),
    });
    await expect(cidrVerifier.verifyToken(makeTok('k1'))).rejects.toMatchObject({
      code: 'SSRF_BLOCKED',
    });

    // Extra externalFetch.ts kills: NVD URL validation, offlineMode, live AbortSignal & createPinnedIpAgent lookup
    expect(
      assertAllowedNvdUrl('  https://services.nvd.nist.gov/rest/json/cves/2.0/sub  ').pathname
    ).toBe('/rest/json/cves/2.0/sub');
    expect(
      captureSecurityError(() =>
        assertAllowedNvdUrl('http://services.nvd.nist.gov/rest/json/cves/2.0')
      )
    ).toMatchObject({ code: 'HTTPS_REQUIRED', message: 'NVD feed requires HTTPS.' });
    expect(
      captureSecurityError(() => assertAllowedNvdUrl('https://evil.example/rest/json/cves/2.0'))
    ).toMatchObject({ code: 'SSRF_BLOCKED' });
    const badNvdPath = captureSecurityError(() =>
      assertAllowedNvdUrl('https://services.nvd.nist.gov/other/rest/json/cves/2.0/')
    );
    expect(badNvdPath.code).toBe('SSRF_BLOCKED');
    expect(badNvdPath.message).toContain('NVD feed URL path');

    await expect(safeExternalFetch(exactUrl, { offlineMode: true })).rejects.toMatchObject({
      code: 'OFFLINE_BLOCKED',
    });

    const liveAbort = new AbortController();
    let seenAbortedInFetch = false;
    let markListenerAttached!: () => void;
    const listenerAttached = new Promise<void>((r) => {
      markListenerAttached = r;
    });
    const abortPromise = safeExternalFetch(exactUrl, {
      signal: liveAbort.signal,
      dnsLookupFn: async () => [{ address: '93.184.216.34' }],
      fetchFn: (_u, init) =>
        new Promise((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => {
            seenAbortedInFetch = true;
            reject(new Error('live-aborted'));
          });
          markListenerAttached();
        }),
    });
    await listenerAttached;
    liveAbort.abort();
    await expect(abortPromise).rejects.toThrow(/live-aborted/);
    expect(seenAbortedInFetch).toBe(true);

    // createPinnedIpAgent lookup(all=true & all=false) verified via hard assertions (never silently skipped)
    const agent = createPinnedIpAgent('93.184.216.34');
    try {
      const sym = Object.getOwnPropertySymbols(agent).find((s) => s.description === 'options');
      expect(sym).toBeDefined();
      const connectOpt = (
        agent as unknown as Record<symbol, { connect?: { lookup?: (...args: unknown[]) => void } }>
      )[sym!]?.connect;
      const lookupFn = connectOpt?.lookup;
      expect(typeof lookupFn).toBe('function');
      const toErr = (e: unknown): Error => (e instanceof Error ? e : new Error(String(e)));
      const allRes = await new Promise<unknown>((resolve, reject) =>
        lookupFn!('example.com', { all: true }, (e: unknown, addrs: unknown) =>
          e ? reject(toErr(e)) : resolve(addrs)
        )
      );
      expect(allRes).toEqual([{ address: '93.184.216.34', family: 4 }]);
      const singleRes = await new Promise<unknown>((resolve, reject) =>
        lookupFn!('example.com', {}, (e: unknown, addr: unknown, fam: unknown) =>
          e ? reject(toErr(e)) : resolve([addr, fam])
        )
      );
      expect(singleRes).toEqual(['93.184.216.34', 4]);
    } finally {
      await agent.close();
    }

    // Extra oidcJwks.ts kills: fetch init contract, exact stale boundary, cooldown boundary, >64 kid eviction retry & timeoutMs abort
    let seenInit: { redirect?: string; signal?: AbortSignal; dispatcher?: unknown } | undefined;
    let boundaryClock = Date.now();
    let failRemote = false;
    let boundaryFetches = 0;
    const boundaryVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example/jwks.json',
      issuer: 'https://idp.example',
      audience: 'mcp',
      expectedAlg: 'ES256',
      cacheTtlSeconds: 10,
      staleIfErrorMs: 20_000,
      refreshCooldownMs: 5_000,
      nowMs: () => boundaryClock,
      dnsLookupFn: async () => [{ address: '93.184.216.34' }],
      fetchFn: async (_url, init) => {
        seenInit = init;
        boundaryFetches += 1;
        if (failRemote) {
          return {
            ok: true,
            status: 200,
            text: async () =>
              JSON.stringify({ keys: [{ ...jwkBase, kid: 'bad-enc', use: 'enc', alg: 'ES256' }] }),
          };
        }
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({ keys: [{ ...jwkBase, kid: 'k1', use: 'sig', alg: 'ES256' }] }),
        };
      },
    });
    expect(await boundaryVerifier.verifyToken(makeTok('k1'))).not.toBeNull();
    expect(seenInit?.redirect).toBe('error');
    expect(seenInit?.signal).toBeInstanceOf(AbortSignal);
    expect(seenInit?.dispatcher).toBeUndefined();

    // Advance to exact staleUntilMs (now + 10_000 + 20_000 = +30_000): unusable keys MUST preserve stale cache!
    failRemote = true;
    boundaryClock += 30_000;
    expect(await boundaryVerifier.verifyToken(makeTok('k1'))).not.toBeNull();
    const fetchesAtFailure = boundaryFetches;

    // Advance exact refreshCooldownMs (+5_000 -> past staleUntilMs AND past cooldown): MUST retry remote and fail!
    boundaryClock += 5_000;
    expect(await boundaryVerifier.verifyToken(makeTok('k1'))).toBeNull();
    expect(boundaryFetches).toBeGreaterThan(fetchesAtFailure);

    // 64-entry unknownKidCooldown LRU eviction: after 65 distinct unknown kids, 'unk-0' is evicted and triggers retry
    let kidRetryFetches = 0;
    const kidEvictVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example/jwks.json',
      issuer: 'https://idp.example',
      audience: 'mcp',
      expectedAlg: 'ES256',
      refreshCooldownMs: 60_000,
      dnsLookupFn: async () => [{ address: '93.184.216.34' }],
      fetchFn: async () => {
        kidRetryFetches += 1;
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({ keys: [{ ...jwkBase, kid: 'k1', use: 'sig', alg: 'ES256' }] }),
        };
      },
    });
    expect(await kidEvictVerifier.verifyToken(makeTok('k1'))).not.toBeNull();
    for (let i = 0; i < 65; i += 1) {
      expect(await kidEvictVerifier.verifyToken(makeTok(`unk-${i}`))).toBeNull();
    }
    const fetchesBeforeReprobe = kidRetryFetches;
    // unk-0 was evicted from the 64-entry map -> reprobing unk-0 MUST perform a remote fetch!
    expect(await kidEvictVerifier.verifyToken(makeTok('unk-0'))).toBeNull();
    expect(kidRetryFetches).toBe(fetchesBeforeReprobe + 1);

    // timeoutMs actually aborts the AbortController signal
    let jwksAborted = false;
    const timeoutVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example/jwks.json',
      issuer: 'https://idp.example',
      audience: 'mcp',
      expectedAlg: 'ES256',
      timeoutMs: 25,
      dnsLookupFn: async () => [{ address: '93.184.216.34' }],
      fetchFn: (_u, init) =>
        new Promise((_res, rej) => {
          init.signal.addEventListener('abort', () => {
            jwksAborted = true;
            rej(new Error('jwks-timeout-abort'));
          });
        }),
    });
    await expect(timeoutVerifier.verifyToken(makeTok('k1'))).rejects.toThrow(/jwks-timeout-abort/);
    expect(jwksAborted).toBe(true);
  });
});
