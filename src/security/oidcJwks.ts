// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import { fetch as undiciFetch } from 'undici';
import {
  extractJwtHeaderKid,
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
  init: { readonly signal: AbortSignal }
) => Promise<JwksFetchResponse>;

export interface OidcJwksConfig {
  readonly jwksUrl: string;
  readonly issuer: string;
  readonly audience: string;
  readonly expectedAlg?: JwtSupportedAlg;
  readonly offlineMode?: boolean;
  readonly urlPolicy?: TargetUrlPolicy;
  readonly cacheTtlSeconds?: number;
  readonly timeoutMs?: number;
  readonly nowMs?: () => number;
  readonly fetchFn?: JwksFetchFn;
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
const DEFAULT_TIMEOUT_MS = 10_000;

/* v8 ignore next 6 */
function defaultJwksFetch(
  url: string,
  init: { readonly signal: AbortSignal }
): Promise<JwksFetchResponse> {
  return undiciFetch(url, { method: 'GET', signal: init.signal });
}

function clampCacheTtlMs(rawSeconds?: number): number {
  const sec = rawSeconds ?? DEFAULT_CACHE_TTL_SECONDS;
  return Math.min(Math.max(1, sec), MAX_CACHE_TTL_SECONDS) * 1000;
}

function parseJwkKeyObject(jwk: JwkEntry, expectedAlg: JwtSupportedAlg): crypto.KeyObject | null {
  try {
    const key = crypto.createPublicKey({ key: jwk as crypto.JsonWebKey, format: 'jwk' });
    const expectedType = expectedAlg === 'ES256' ? 'ec' : 'rsa';
    return key.asymmetricKeyType === expectedType ? key : null;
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

function parseJwksDocument(rawJson: string): readonly JwkEntry[] {
  const parsed: unknown = JSON.parse(rawJson);
  if (parsed === null || typeof parsed !== 'object') {
    return [];
  }
  const keys = (parsed as Record<string, unknown>).keys;
  return Array.isArray(keys) ? (keys as JwkEntry[]) : [];
}

export class OidcJwksVerifier {
  private readonly config: OidcJwksConfig;
  private readonly expectedAlg: JwtSupportedAlg;
  private readonly cacheTtlMs: number;
  private readonly timeoutMs: number;
  private readonly nowMs: () => number;
  private readonly fetchFn: JwksFetchFn;
  private cache: CachedJwks | null = null;

  public constructor(config: OidcJwksConfig) {
    this.config = config;
    this.expectedAlg = config.expectedAlg ?? 'RS256';
    this.cacheTtlMs = clampCacheTtlMs(config.cacheTtlSeconds);
    this.timeoutMs = config.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.nowMs = config.nowMs ?? (() => Date.now());
    this.fetchFn = config.fetchFn ?? defaultJwksFetch;
  }

  private async fetchRemoteKeys(): Promise<readonly JwkEntry[]> {
    const policy: TargetUrlPolicy = {
      ...this.config.urlPolicy,
      offlineMode: this.config.offlineMode ?? false,
      isExternalFeed: true,
    };
    const safeUrl = validateTargetUrl(this.config.jwksUrl, policy).toString();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const res = await this.fetchFn(safeUrl, { signal: controller.signal });
      if (!res.ok) {
        return [];
      }
      const keys = parseJwksDocument(await res.text());
      this.cache = { expiresAtMs: this.nowMs() + this.cacheTtlMs, keys };
      return keys;
    } finally {
      clearTimeout(timer);
    }
  }

  private async resolveKeys(forceRefresh = false): Promise<readonly JwkEntry[]> {
    if (!forceRefresh && this.cache !== null && this.nowMs() < this.cache.expiresAtMs) {
      return this.cache.keys;
    }
    return this.fetchRemoteKeys();
  }

  private async findKeyObject(kid?: string): Promise<crypto.KeyObject | null> {
    let keys = await this.resolveKeys(false);
    let match = selectMatchingJwk(keys, kid);
    if (match === null && kid !== undefined) {
      keys = await this.resolveKeys(true);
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
