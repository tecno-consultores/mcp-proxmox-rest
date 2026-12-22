// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import {
  HttpSlidingWindowRateLimiter,
  SingleUseNonceStore,
  createNdjsonAuditSink,
  type AuditSinkFn,
  type RateLimitOptions,
} from '../security/httpSecurity.js';
import { OidcJwksVerifier } from '../security/oidcJwks.js';
import type { HttpAuthConfig } from '../security/rbac.js';

export interface RuntimeSecurityState {
  readonly nonceStore: SingleUseNonceStore;
  readonly rateLimiter: HttpSlidingWindowRateLimiter;
  readonly oidcJwksVerifier?: OidcJwksVerifier;
  readonly auditSink?: AuditSinkFn;
}

export interface SecurityStateBuildOptions {
  readonly httpAuth?: HttpAuthConfig;
  readonly rateLimit?: RateLimitOptions;
  readonly auditLogFile?: string;
}

function hasOidcSettings(auth?: HttpAuthConfig): auth is HttpAuthConfig {
  return Boolean(auth?.oidcJwksUrl && auth.jwtIssuer && auth.jwtAudience);
}

function createOidcVerifierFromAuth(auth: HttpAuthConfig): OidcJwksVerifier {
  return new OidcJwksVerifier({
    jwksUrl: auth.oidcJwksUrl!,
    issuer: auth.jwtIssuer!,
    audience: auth.jwtAudience!,
    expectedAlg: auth.jwtAlg ?? 'RS256',
    offlineMode: auth.oidcOfflineMode ?? false,
    ...(auth.oidcUrlPolicy ? { urlPolicy: auth.oidcUrlPolicy } : {}),
    ...(auth.nowSeconds ? { nowMs: () => auth.nowSeconds!() * 1000 } : {}),
  });
}

function buildOptionalOidcVerifier(auth?: HttpAuthConfig): OidcJwksVerifier | undefined {
  if (auth?.oidcJwksVerifier !== undefined) {
    return auth.oidcJwksVerifier;
  }
  return hasOidcSettings(auth) ? createOidcVerifierFromAuth(auth) : undefined;
}

export function createRuntimeSecurityState(
  options: SecurityStateBuildOptions = {}
): RuntimeSecurityState {
  const oidcJwksVerifier = buildOptionalOidcVerifier(options.httpAuth);
  const auditSink = options.auditLogFile ? createNdjsonAuditSink(options.auditLogFile) : undefined;
  return {
    nonceStore: new SingleUseNonceStore(),
    rateLimiter: new HttpSlidingWindowRateLimiter(options.rateLimit),
    ...(oidcJwksVerifier ? { oidcJwksVerifier } : {}),
    ...(auditSink ? { auditSink } : {}),
  };
}
