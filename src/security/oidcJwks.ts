// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as dns from 'node:dns';
import { fetch as undiciFetch, type Dispatcher } from 'undici';
import { EXIT_GUARDRAIL, ProxmoxSecurityError } from './errors.js';
import {
  createPinnedIpAgent,
  isBlockedNonPublicIp,
  readStreamBounded,
  type DnsLookupAllFn,
} from './externalFetch.js';
import {
  isStrongJwtPublicKey,
  parseJwtHeaderForLookup,
  verifyJwtWithKey,
  type JwtSupportedAlg,
  type VerifiedJwtClaims,
} from './jwtVerifier.js';
import { assertTargetDnsAllowed, validateTargetUrl, type TargetUrlPolicy } from './ssrfGuard.js';

export interface JwksFetchResponse {
  readonly ok: boolean;
  readonly status: number;
  readonly body?: ReadableStream<Uint8Array> | null;
  readonly text: () => Promise<string>;
}

export type JwksFetchFn = (
  url: string,
  init: {
    readonly signal: AbortSignal;
    readonly redirect?: 'error';
    readonly dispatcher?: Dispatcher;
  }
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
  readonly staleIfErrorMs?: number;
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
  readonly staleUntilMs: number;
  readonly keys: readonly JwkEntry[];
}

const MAX_CACHE_TTL_SECONDS = 3600;
const DEFAULT_CACHE_TTL_SECONDS = 300;
const DEFAULT_REFRESH_COOLDOWN_MS = 30_000;
const DEFAULT_STALE_IF_ERROR_MS = 15 * 60_000;
const DEFAULT_MAX_JWKS_BYTES = 256 * 1024;
const DEFAULT_TIMEOUT_MS = 10_000;
const MAX_UNKNOWN_KID_ENTRIES = 64;

function defaultJwksFetch(
  url: string,
  init: {
    readonly signal: AbortSignal;
    readonly redirect?: 'error';
    readonly dispatcher?: Dispatcher;
  }
): Promise<JwksFetchResponse> {
  return undiciFetch(url, {
    method: 'GET',
    redirect: 'error',
    signal: init.signal,
    ...(init.dispatcher ? { dispatcher: init.dispatcher } : {}),
  });
}

function defaultDnsLookup(hostname: string): Promise<readonly { readonly address: string }[]> {
  return dns.promises.lookup(hostname, { all: true, verbatim: true });
}

function clampCacheTtlMs(rawSeconds?: number): number {
  const sec = rawSeconds ?? DEFAULT_CACHE_TTL_SECONDS;
  return Math.min(Math.max(1, sec), MAX_CACHE_TTL_SECONDS) * 1000;
}

function isJwkMetadataCompatible(jwk: JwkEntry, expectedAlg: JwtSupportedAlg): boolean {
  if (jwk.use !== undefined && jwk.use !== 'sig') {
    return false;
  }
  if (jwk.alg !== undefined && jwk.alg !== expectedAlg) {
    return false;
  }
  return true;
}

function parseJwkKeyObject(jwk: JwkEntry, expectedAlg: JwtSupportedAlg): crypto.KeyObject | null {
  if (!isJwkMetadataCompatible(jwk, expectedAlg)) {
    return null;
  }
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

async function readJwksBounded(
  res: JwksFetchResponse,
  maxBytes: number,
  controller: AbortController
): Promise<string> {
  if (res.body !== undefined && res.body !== null) {
    return readStreamBounded(res.body, maxBytes, controller);
  }
  const raw = await res.text();
  if (Buffer.byteLength(raw, 'utf8') > maxBytes) {
    throw new ProxmoxSecurityError(
      'SSRF_BLOCKED',
      `OIDC JWKS response exceeds maximum allowed size (${maxBytes} bytes).`,
      EXIT_GUARDRAIL
    );
  }
  return raw;
}

function parseJwksDocument(rawJson: string): readonly JwkEntry[] {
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

function hasExplicitAllowlist(policy: TargetUrlPolicy): boolean {
  return hasNonEmptyList(policy.allowedHosts) || hasNonEmptyList(policy.allowedCidrs);
}

async function resolvePublicJwksAddress(
  host: string,
  dnsLookup: DnsLookupAllFn
): Promise<string | undefined> {
  const records = await dnsLookup(host);
  if (records.length === 0 || records.some((r) => isBlockedNonPublicIp(r.address))) {
    throw new ProxmoxSecurityError(
      'SSRF_BLOCKED',
      `OIDC JWKS host '${host}' resolved to a blocked non-public IP address.`,
      EXIT_GUARDRAIL
    );
  }
  return records[0]?.address;
}

async function resolveJwksPinnedAddress(
  parsedUrl: URL,
  policy: TargetUrlPolicy,
  dnsLookup: DnsLookupAllFn
): Promise<string | undefined> {
  if (hasNonEmptyList(policy.allowedCidrs)) {
    return assertTargetDnsAllowed(parsedUrl, policy, dnsLookup);
  }
  if (hasExplicitAllowlist(policy)) {
    return undefined;
  }
  return resolvePublicJwksAddress(parsedUrl.hostname.replace(/^\[|\]$/g, ''), dnsLookup);
}

function resolveVerifierLimits(config: OidcJwksConfig) {
  return {
    cacheTtlMs: clampCacheTtlMs(config.cacheTtlSeconds),
    refreshCooldownMs: Math.max(0, config.refreshCooldownMs ?? DEFAULT_REFRESH_COOLDOWN_MS),
    staleIfErrorMs: Math.max(0, config.staleIfErrorMs ?? DEFAULT_STALE_IF_ERROR_MS),
    maxResponseBytes: Math.max(1024, config.maxResponseBytes ?? DEFAULT_MAX_JWKS_BYTES),
    timeoutMs: config.timeoutMs ?? DEFAULT_TIMEOUT_MS,
  };
}

export class OidcJwksVerifier {
  private readonly config: OidcJwksConfig;
  private readonly expectedAlg: JwtSupportedAlg;
  private readonly cacheTtlMs: number;
  private readonly refreshCooldownMs: number;
  private readonly staleIfErrorMs: number;
  private readonly maxResponseBytes: number;
  private readonly timeoutMs: number;
  private readonly nowMs: () => number;
  private readonly fetchFn: JwksFetchFn;
  private readonly dnsLookupFn: DnsLookupAllFn;
  private readonly usesDefaultFetch: boolean;
  private cache: CachedJwks | null = null;
  private inFlightFetch: Promise<readonly JwkEntry[]> | null = null;
  private lastFailureMs = -Infinity;
  private readonly unknownKidCooldown = new Map<string, number>();

  public constructor(config: OidcJwksConfig) {
    const limits = resolveVerifierLimits(config);
    this.config = config;
    this.expectedAlg = config.expectedAlg ?? 'RS256';
    this.cacheTtlMs = limits.cacheTtlMs;
    this.refreshCooldownMs = limits.refreshCooldownMs;
    this.staleIfErrorMs = limits.staleIfErrorMs;
    this.maxResponseBytes = limits.maxResponseBytes;
    this.timeoutMs = limits.timeoutMs;
    this.nowMs = config.nowMs ?? (() => Date.now());
    this.usesDefaultFetch = config.fetchFn === undefined;
    this.fetchFn = config.fetchFn ?? defaultJwksFetch;
    this.dnsLookupFn = config.dnsLookupFn ?? defaultDnsLookup;
  }

  private getUsableStaleKeys(): readonly JwkEntry[] {
    if (this.cache !== null && this.nowMs() <= this.cache.staleUntilMs) {
      return this.cache.keys;
    }
    return [];
  }

  private isInFailureCooldown(): boolean {
    return this.nowMs() - this.lastFailureMs < this.refreshCooldownMs;
  }

  private isKidInCooldown(kid: string): boolean {
    const failedAt = this.unknownKidCooldown.get(kid);
    if (failedAt === undefined) {
      return false;
    }
    if (this.nowMs() - failedAt < this.refreshCooldownMs) {
      return true;
    }
    this.unknownKidCooldown.delete(kid);
    return false;
  }

  private recordUnknownKid(kid: string): void {
    if (this.unknownKidCooldown.size >= MAX_UNKNOWN_KID_ENTRIES) {
      const oldest = this.unknownKidCooldown.keys().next().value;
      if (oldest !== undefined) {
        this.unknownKidCooldown.delete(oldest);
      }
    }
    this.unknownKidCooldown.set(kid, this.nowMs());
  }

  private buildSyncUrlPolicy(policy: TargetUrlPolicy): TargetUrlPolicy {
    if (policy.allowedCidrs === undefined || policy.allowedCidrs.length === 0) {
      return policy;
    }
    return {
      offlineMode: Boolean(policy.offlineMode),
      isExternalFeed: Boolean(policy.isExternalFeed),
      ...(policy.allowedHosts !== undefined && policy.allowedHosts.length > 0
        ? { allowedHosts: policy.allowedHosts }
        : {}),
    };
  }

  private async fetchRemoteKeys(): Promise<readonly JwkEntry[]> {
    if (this.inFlightFetch !== null) {
      return this.inFlightFetch;
    }
    const policy: TargetUrlPolicy = {
      ...this.config.urlPolicy,
      offlineMode: this.config.offlineMode ?? false,
      isExternalFeed: true,
    };
    const parsedUrl = validateTargetUrl(this.config.jwksUrl, this.buildSyncUrlPolicy(policy));
    const task = this.downloadJwksWithDns(parsedUrl, policy).finally(() => {
      this.inFlightFetch = null;
    });
    this.inFlightFetch = task;
    return task;
  }

  private async invokeFetch(
    safeUrl: string,
    signal: AbortSignal,
    pinnedIp?: string
  ): Promise<JwksFetchResponse> {
    if (!this.usesDefaultFetch || pinnedIp === undefined) {
      return this.fetchFn(safeUrl, { signal, redirect: 'error' });
    }
    const dispatcher = createPinnedIpAgent(pinnedIp);
    try {
      return await this.fetchFn(safeUrl, { signal, redirect: 'error', dispatcher });
    } finally {
      void dispatcher.close().catch(() => undefined);
    }
  }

  private handleRemoteFailure(err: unknown): readonly JwkEntry[] {
    this.lastFailureMs = this.nowMs();
    const stale = this.getUsableStaleKeys();
    if (stale.length > 0 && !(err instanceof ProxmoxSecurityError)) {
      return stale;
    }
    throw err;
  }

  private commitParsedKeys(keys: readonly JwkEntry[]): readonly JwkEntry[] {
    const usable = keys.filter((k) => isJwkMetadataCompatible(k, this.expectedAlg));
    if (usable.length === 0) {
      this.lastFailureMs = this.nowMs();
      return this.getUsableStaleKeys();
    }
    const now = this.nowMs();
    this.cache = {
      expiresAtMs: now + this.cacheTtlMs,
      staleUntilMs: now + this.cacheTtlMs + this.staleIfErrorMs,
      keys: usable,
    };
    return usable;
  }

  private async downloadJwksWithDns(
    parsedUrl: URL,
    policy: TargetUrlPolicy
  ): Promise<readonly JwkEntry[]> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const pinnedIp = await resolveJwksPinnedAddress(parsedUrl, policy, this.dnsLookupFn);
      const res = await this.invokeFetch(parsedUrl.toString(), controller.signal, pinnedIp);
      if (!res.ok) {
        this.lastFailureMs = this.nowMs();
        return this.getUsableStaleKeys();
      }
      const rawJson = await readJwksBounded(res, this.maxResponseBytes, controller);
      return this.commitParsedKeys(parseJwksDocument(rawJson));
    } catch (err) {
      return this.handleRemoteFailure(err);
    } finally {
      clearTimeout(timer);
    }
  }

  private hasFreshCache(): boolean {
    return this.cache !== null && this.nowMs() < this.cache.expiresAtMs;
  }

  private async loadCachedOrFetchKeys(): Promise<{
    readonly keys: readonly JwkEntry[];
    readonly fromCache: boolean;
  }> {
    if (this.hasFreshCache()) {
      return { keys: this.cache!.keys, fromCache: true };
    }
    if (this.isInFailureCooldown()) {
      return { keys: this.getUsableStaleKeys(), fromCache: true };
    }
    return { keys: await this.fetchRemoteKeys(), fromCache: false };
  }

  private async refreshForUnknownKid(kid: string): Promise<readonly JwkEntry[]> {
    if (this.isInFailureCooldown() || this.isKidInCooldown(kid)) {
      return this.getUsableStaleKeys();
    }
    const keys = await this.fetchRemoteKeys();
    if (selectMatchingJwk(keys, kid) === null) {
      this.recordUnknownKid(kid);
    }
    return keys;
  }

  private async resolveMissingKid(kid: string, fromCache: boolean): Promise<JwkEntry | null> {
    if (!fromCache) {
      this.recordUnknownKid(kid);
      return null;
    }
    return selectMatchingJwk(await this.refreshForUnknownKid(kid), kid);
  }

  private async findKeyObject(kid?: string): Promise<crypto.KeyObject | null> {
    const loaded = await this.loadCachedOrFetchKeys();
    let match = selectMatchingJwk(loaded.keys, kid);
    if (match === null && kid !== undefined) {
      match = await this.resolveMissingKid(kid, loaded.fromCache);
    }
    return match === null ? null : parseJwkKeyObject(match, this.expectedAlg);
  }

  public async verifyToken(token: string): Promise<VerifiedJwtClaims | null> {
    const header = parseJwtHeaderForLookup(token, this.expectedAlg);
    if (!header.valid) {
      return null;
    }
    const key = await this.findKeyObject(header.kid);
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
