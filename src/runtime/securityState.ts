// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { PlanStore } from '../proxmox/planStore.js';
import {
  HttpSlidingWindowRateLimiter,
  SingleUseNonceStore,
  createNdjsonAuditSink,
  type AuditSinkFn,
  type RateLimitOptions,
} from '../security/httpSecurity.js';
import type { OidcJwksVerifier } from '../security/oidcJwks.js';
import { createOidcVerifierFromConfig, type HttpAuthConfig } from '../security/rbac.js';

export interface RuntimeSecurityState {
  readonly nonceStore: SingleUseNonceStore;
  readonly planStore: PlanStore;
  readonly rateLimiter: HttpSlidingWindowRateLimiter;
  readonly oidcJwksVerifier?: OidcJwksVerifier;
  readonly auditSink?: AuditSinkFn;
}

export interface SecurityStateBuildOptions {
  readonly httpAuth?: HttpAuthConfig;
  readonly rateLimit?: RateLimitOptions;
  readonly auditLogFile?: string;
}

function hasCompleteOidcConfig(auth: HttpAuthConfig): boolean {
  return (
    auth.oidcJwksVerifier !== undefined ||
    (Boolean(auth.oidcJwksUrl) && Boolean(auth.jwtIssuer) && Boolean(auth.jwtAudience))
  );
}

function buildOptionalOidcVerifier(auth?: HttpAuthConfig): OidcJwksVerifier | undefined {
  if (!auth) {
    return undefined;
  }
  return hasCompleteOidcConfig(auth) ? createOidcVerifierFromConfig(auth) : undefined;
}

export function createRuntimeSecurityState(
  options: SecurityStateBuildOptions = {}
): RuntimeSecurityState {
  const oidcJwksVerifier = buildOptionalOidcVerifier(options.httpAuth);
  const auditSink = options.auditLogFile ? createNdjsonAuditSink(options.auditLogFile) : undefined;
  return {
    nonceStore: new SingleUseNonceStore(),
    planStore: new PlanStore(),
    rateLimiter: new HttpSlidingWindowRateLimiter(options.rateLimit),
    ...(oidcJwksVerifier ? { oidcJwksVerifier } : {}),
    ...(auditSink ? { auditSink } : {}),
  };
}
