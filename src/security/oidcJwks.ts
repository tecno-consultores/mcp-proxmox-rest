// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as dns from 'node:dns';
import { fetch as undiciFetch } from 'undici';
import { EXIT_GUARDRAIL, ProxmoxSecurityError } from './errors.js';
import { isBlockedNonPublicIp, type DnsLookupAllFn } from './externalFetch.js';
import {
  extractJwtHeaderKid,
  isStrongJwtPublicKey,
  verifyJwtWithKey,
  type JwtSupportedAlg,
  type VerifiedJwtClaims,
} from './jwtVerifier.js';
import { validateTargetUrl, type TargetUrlPolicy } from './ssrfGuard.js';

export interface JwksFetchResponse {
  readonly ok: boolean;
  readonly status: number;
  readonly text: () => Promise<string>;
}

export type JwksFetchFn = (
  url: string,
  init: { readonly signal: AbortSignal; readonly redirect?: 'error' }
) => Promise<JwksFetchResponse>;

export interface OidcJwksConfig {
  readonly jwksUrl: string;
  readonly issuer: string;
  readonly audience: string;
  readonly expectedAlg?: JwtSupportedAlg;
  readonly offlineMode?: boolean;
  readonly urlPolicy?: TargetUrlPolicy;
  readonly cacheTtlSeconds?: number;
  readonly refreshCooldownMs?: number;
  readonly maxResponseBytes?: number;
  readonly timeoutMs?: number;
  readonly nowMs?: () => number;
  readonly fetchFn?: JwksFetchFn;
  readonly dnsLookupFn?: DnsLookupAllFn;
}

interface JwkEntry {
  readonly kid?: string;
  readonly kty?: string;
  readonly [key: string]: unknown;
}

interface CachedJwks {
  readonly expiresAtMs: number;
  readonly keys: readonly JwkEntry[];
}

const MAX_CACHE_TTL_SECONDS = 3600;
const DEFAULT_CACHE_TTL_SECONDS = 300;
const DEFAULT_REFRESH_COOLDOWN_MS = 30_000;
const DEFAULT_MAX_JWKS_BYTES = 256 * 1024;
const DEFAULT_TIMEOUT_MS = 10_000;

/* v8 ignore next 6 */
function defaultJwksFetch(
  url: string,
  init: { readonly signal: AbortSignal; readonly redirect?: 'error' }
): Promise<JwksFetchResponse> {
  return undiciFetch(url, { method: 'GET', redirect: 'error', signal: init.signal });
}

/* v8 ignore next 3 */
function defaultDnsLookup(hostname: string): Promise<readonly { readonly address: string }[]> {
  return dns.promises.lookup(hostname, { all: true, verbatim: true });
}

function clampCacheTtlMs(rawSeconds?: number): number {
  const sec = rawSeconds ?? DEFAULT_CACHE_TTL_SECONDS;
  return Math.min(Math.max(1, sec), MAX_CACHE_TTL_SECONDS) * 1000;
}

function parseJwkKeyObject(jwk: JwkEntry, expectedAlg: JwtSupportedAlg): crypto.KeyObject | null {
  try {
    const key = crypto.createPublicKey({ key: jwk as crypto.JsonWebKey, format: 'jwk' });
    return isStrongJwtPublicKey(key, expectedAlg) ? key : null;
  } catch {
    return null;
  }
}

function selectMatchingJwk(keys: readonly JwkEntry[], kid?: string): JwkEntry | null {
  if (kid !== undefined) {
    return keys.find((k) => k.kid === kid) ?? null;
  }
  return keys.length === 1 ? (keys[0] ?? null) : null;
}

function parseJwksDocument(rawJson: string, maxBytes: number): readonly JwkEntry[] {
  if (Buffer.byteLength(rawJson, 'utf8') > maxBytes) {
    throw new ProxmoxSecurityError(
      'SSRF_BLOCKED',
      `OIDC JWKS response exceeds maximum allowed size (${maxBytes} bytes).`,
      EXIT_GUARDRAIL
    );
  }
  const parsed: unknown = JSON.parse(rawJson);
  if (parsed === null || typeof parsed !== 'object') {
    return [];
  }
  const keys = (parsed as Record<string, unknown>).keys;
  return Array.isArray(keys) ? (keys as JwkEntry[]) : [];
}

function hasNonEmptyList(list?: readonly string[]): boolean {
  return list !== undefined && list.length > 0;
}

function hasExplicitAllowlist(policy?: TargetUrlPolicy): boolean {
  if (policy === undefined) {
    return false;
  }
  return hasNonEmptyList(policy.allowedHosts) || hasNonEmptyList(policy.allowedCidrs);
}

async function assertJwksDestinationPublic(
  parsedUrl: URL,
  policy: TargetUrlPolicy,
  dnsLookup: DnsLookupAllFn
): Promise<void> {
  if (hasExplicitAllowlist(policy)) {
    return;
  }
  const host = parsedUrl.hostname.replace(/^\[|\]$/g, '');
  const records = await dnsLookup(host);
  if (records.length === 0 || records.some((r) => isBlockedNonPublicIp(r.address))) {
    throw new ProxmoxSecurityError(
      'SSRF_BLOCKED',
      `OIDC JWKS host '${host}' resolved to a blocked non-public IP address.`,
      EXIT_GUARDRAIL
    );
  }
}

function resolveVerifierLimits(config: OidcJwksConfig) {
  return {
    cacheTtlMs: clampCacheTtlMs(config.cacheTtlSeconds),
    refreshCooldownMs: Math.max(0, config.refreshCooldownMs ?? DEFAULT_REFRESH_COOLDOWN_MS),
    maxResponseBytes: Math.max(1024, config.maxResponseBytes ?? DEFAULT_MAX_JWKS_BYTES),
    timeoutMs: config.timeoutMs ?? DEFAULT_TIMEOUT_MS,
  };
}

export class OidcJwksVerifier {
  private readonly config: OidcJwksConfig;
  private readonly expectedAlg: JwtSupportedAlg;
  private readonly cacheTtlMs: number;
  private readonly refreshCooldownMs: number;
  private readonly maxResponseBytes: number;
  private readonly timeoutMs: number;
  private readonly nowMs: () => number;
  private readonly fetchFn: JwksFetchFn;
  private readonly dnsLookupFn: DnsLookupAllFn;
  private cache: CachedJwks | null = null;
  private lastRefreshMs = -Infinity;

  public constructor(config: OidcJwksConfig) {
    const limits = resolveVerifierLimits(config);
    this.config = config;
    this.expectedAlg = config.expectedAlg ?? 'RS256';
    this.cacheTtlMs = limits.cacheTtlMs;
    this.refreshCooldownMs = limits.refreshCooldownMs;
    this.maxResponseBytes = limits.maxResponseBytes;
    this.timeoutMs = limits.timeoutMs;
    this.nowMs = config.nowMs ?? (() => Date.now());
    this.fetchFn = config.fetchFn ?? defaultJwksFetch;
    this.dnsLookupFn = config.dnsLookupFn ?? defaultDnsLookup;
  }

  private async fetchRemoteKeys(): Promise<readonly JwkEntry[]> {
    const policy: TargetUrlPolicy = {
      ...this.config.urlPolicy,
      offlineMode: this.config.offlineMode ?? false,
      isExternalFeed: true,
    };
    const parsedUrl = validateTargetUrl(this.config.jwksUrl, policy);
    await assertJwksDestinationPublic(parsedUrl, policy, this.dnsLookupFn);
    this.lastRefreshMs = this.nowMs();
    return this.downloadJwks(parsedUrl.toString());
  }

  private async downloadJwks(safeUrl: string): Promise<readonly JwkEntry[]> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const res = await this.fetchFn(safeUrl, { signal: controller.signal, redirect: 'error' });
      if (!res.ok) {
        return [];
      }
      const keys = parseJwksDocument(await res.text(), this.maxResponseBytes);
      this.cache = { expiresAtMs: this.nowMs() + this.cacheTtlMs, keys };
      return keys;
    } finally {
      clearTimeout(timer);
    }
  }

  private canForceRefresh(): boolean {
    return this.nowMs() - this.lastRefreshMs >= this.refreshCooldownMs;
  }

  private hasFreshCache(): boolean {
    const now = this.nowMs();
    return this.cache !== null && now < this.cache.expiresAtMs;
  }

  private getCachedKeys(): readonly JwkEntry[] {
    return this.cache?.keys ?? [];
  }

  private async loadCachedOrFetchKeys(): Promise<readonly JwkEntry[]> {
    return this.hasFreshCache() ? this.getCachedKeys() : this.fetchRemoteKeys();
  }

  private async refreshKeysWithCooldown(): Promise<readonly JwkEntry[]> {
    return this.canForceRefresh() ? this.fetchRemoteKeys() : this.getCachedKeys();
  }

  private async findKeyObject(kid?: string): Promise<crypto.KeyObject | null> {
    let keys = await this.loadCachedOrFetchKeys();
    let match = selectMatchingJwk(keys, kid);
    if (match === null && kid !== undefined) {
      keys = await this.refreshKeysWithCooldown();
      match = selectMatchingJwk(keys, kid);
    }
    return match === null ? null : parseJwkKeyObject(match, this.expectedAlg);
  }

  public async verifyToken(token: string): Promise<VerifiedJwtClaims | null> {
    const kid = extractJwtHeaderKid(token);
    const key = await this.findKeyObject(kid);
    if (key === null) {
      return null;
    }
    const nowSec = () => Math.floor(this.nowMs() / 1000);
    return verifyJwtWithKey(token, key, {
      expectedAlg: this.expectedAlg,
      issuer: this.config.issuer,
      audience: this.config.audience,
      nowSeconds: nowSec,
    });
  }
}
