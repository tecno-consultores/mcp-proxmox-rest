// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';
import { EXIT_CONFIG, EXIT_GUARDRAIL, ProxmoxSecurityError } from './errors.js';
import { readSecureFileUtf8Sync, type SecureFileReadOptions } from './fileGuard.js';
import { verifyPemJwt, type JwtSupportedAlg, type VerifiedJwtClaims } from './jwtVerifier.js';
import { OidcJwksVerifier } from './oidcJwks.js';
import type { TargetUrlPolicy } from './ssrfGuard.js';

export const TOOLSET_PROFILE_NAMES = [
  'full',
  'sre-ro',
  'secops-audit',
  'pbs-backup',
  'vmware-migration',
] as const;
export type ToolsetProfileName = (typeof TOOLSET_PROFILE_NAMES)[number];

export const OPERATOR_ROLES = ['viewer', 'secops', 'operator', 'admin'] as const;
export type OperatorRole = (typeof OPERATOR_ROLES)[number];

export const MCP_SCOPES = [
  'proxmox:read',
  'proxmox:audit',
  'proxmox:mutate',
  'proxmox:semaphore',
] as const;
export type McpScope = (typeof MCP_SCOPES)[number];

export type AuthMethod = 'bearer_token' | 'scoped_token_env' | 'jwt_pem' | 'jwt_oidc_jwks';

export interface ScopedPrincipal {
  readonly principalId: string;
  readonly authMethod: AuthMethod;
  readonly role: OperatorRole;
  readonly scopes: ReadonlySet<McpScope>;
  readonly toolsetProfile: ToolsetProfileName;
}

export interface HttpAuthConfig {
  readonly bearerToken?: string;
  readonly defaultRole?: OperatorRole;
  readonly defaultToolsetProfile?: ToolsetProfileName;
  readonly scopedTokensFile?: string;
  readonly preloadedScopedTokensRaw?: string;
  readonly jwtPubkeyFile?: string;
  readonly preloadedJwtPublicKeyPem?: string;
  readonly oidcJwksUrl?: string;
  readonly oidcJwksVerifier?: OidcJwksVerifier;
  readonly oidcOfflineMode?: boolean;
  readonly oidcUrlPolicy?: TargetUrlPolicy;
  readonly jwtAlg?: JwtSupportedAlg;
  readonly jwtIssuer?: string;
  readonly jwtAudience?: string;
  readonly env?: NodeJS.ProcessEnv;
  readonly fileOptions?: SecureFileReadOptions;
  readonly nowSeconds?: () => number;
}

export const ROLE_DEFAULT_SCOPES: Readonly<Record<OperatorRole, readonly McpScope[]>> =
  Object.freeze({
    viewer: Object.freeze(['proxmox:read'] as const),
    secops: Object.freeze(['proxmox:read', 'proxmox:audit'] as const),
    operator: Object.freeze(['proxmox:read', 'proxmox:mutate'] as const),
    admin: Object.freeze([
      'proxmox:read',
      'proxmox:audit',
      'proxmox:mutate',
      'proxmox:semaphore',
    ] as const),
  });

const MIN_BEARER_LENGTH = 32;
const PROFILE_SET: ReadonlySet<string> = new Set(TOOLSET_PROFILE_NAMES);
const ROLE_SET: ReadonlySet<string> = new Set(OPERATOR_ROLES);
const SCOPE_SET: ReadonlySet<string> = new Set(MCP_SCOPES);

const ScopedTokenEntrySchema = z
  .object({
    principal_id: z.string().min(1).max(128),
    token_env: z.string().regex(/^[A-Z_][A-Z0-9_]*$/),
    role: z.enum(OPERATOR_ROLES),
    scopes: z.array(z.enum(MCP_SCOPES)).min(1).optional(),
    toolset_profile: z.enum(TOOLSET_PROFILE_NAMES).optional(),
  })
  .strict();

const ScopedTokensFileSchema = z
  .object({
    tokens: z.array(ScopedTokenEntrySchema).min(1),
  })
  .strict();

type ScopedTokenEntry = z.infer<typeof ScopedTokenEntrySchema>;

export function parseToolsetProfile(raw: string | undefined): ToolsetProfileName {
  if (raw === undefined || raw.trim() === '') {
    return 'full';
  }
  const normalized = raw.trim().toLowerCase();
  if (!PROFILE_SET.has(normalized)) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `Unknown PROXMOX_TOOLSET_PROFILE '${raw}'; expected one of ${TOOLSET_PROFILE_NAMES.join(', ')}.`,
      EXIT_CONFIG
    );
  }
  return normalized as ToolsetProfileName;
}

export function principalHasScope(principal: ScopedPrincipal, scope: McpScope): boolean {
  return principal.scopes.has(scope);
}

function sha256Digest(value: string): Buffer {
  return crypto.createHash('sha256').update(value, 'utf8').digest();
}

function constantTimeEquals(a: string, b: string): boolean {
  return crypto.timingSafeEqual(sha256Digest(a), sha256Digest(b));
}

function extractBearerValue(authHeader: string | undefined): string | null {
  if (authHeader === undefined) {
    return null;
  }
  const trimmed = authHeader.trim();
  if (!trimmed.toLowerCase().startsWith('bearer ')) {
    return null;
  }
  const candidate = trimmed.slice(7).trim();
  return candidate.length > 0 ? candidate : null;
}

function filterValidScopes(rawScopes: readonly string[]): Set<McpScope> {
  const valid = new Set<McpScope>();
  for (const s of rawScopes) {
    if (SCOPE_SET.has(s)) {
      valid.add(s as McpScope);
    }
  }
  return valid;
}

function resolveJwtProfile(
  claimProfile: string | undefined,
  defaultProfile: ToolsetProfileName
): ToolsetProfileName {
  if (claimProfile !== undefined && PROFILE_SET.has(claimProfile)) {
    return claimProfile as ToolsetProfileName;
  }
  return defaultProfile;
}

function buildPrincipalFromJwt(
  claims: VerifiedJwtClaims,
  defaultProfile: ToolsetProfileName,
  authMethod: 'jwt_pem' | 'jwt_oidc_jwks' = 'jwt_pem'
): ScopedPrincipal | null {
  if (!ROLE_SET.has(claims.role)) {
    return null;
  }
  const scopes = filterValidScopes(claims.scopes);
  if (scopes.size === 0) {
    return null;
  }
  return {
    principalId: claims.principalId,
    authMethod,
    role: claims.role as OperatorRole,
    scopes,
    toolsetProfile: resolveJwtProfile(claims.toolsetProfile, defaultProfile),
  };
}

function hasJwtConfig(config: HttpAuthConfig): boolean {
  const hasPem = Boolean(config.preloadedJwtPublicKeyPem || config.jwtPubkeyFile);
  return Boolean(hasPem && config.jwtIssuer && config.jwtAudience);
}

function resolveJwtPublicKeyPem(config: HttpAuthConfig): string {
  return (
    config.preloadedJwtPublicKeyPem ??
    readSecureFileUtf8Sync(config.jwtPubkeyFile!, config.fileOptions)
  );
}

function tryAuthenticateJwt(
  token: string,
  config: HttpAuthConfig,
  defaultProfile: ToolsetProfileName
): ScopedPrincipal | null {
  if (!hasJwtConfig(config)) {
    return null;
  }
  const claims = verifyPemJwt(token, {
    publicKeyPem: resolveJwtPublicKeyPem(config),
    expectedAlg: config.jwtAlg ?? 'ES256',
    issuer: config.jwtIssuer!,
    audience: config.jwtAudience!,
    ...(config.nowSeconds ? { nowSeconds: config.nowSeconds } : {}),
  });
  return claims === null ? null : buildPrincipalFromJwt(claims, defaultProfile);
}

function isMatchingScopedEntry(
  token: string,
  entry: ScopedTokenEntry,
  env: NodeJS.ProcessEnv
): boolean {
  const expected = env[entry.token_env];
  return (
    expected !== undefined &&
    expected.length >= MIN_BEARER_LENGTH &&
    constantTimeEquals(token, expected)
  );
}

function toScopedPrincipal(
  entry: ScopedTokenEntry,
  defaultProfile: ToolsetProfileName
): ScopedPrincipal {
  return {
    principalId: entry.principal_id,
    authMethod: 'scoped_token_env',
    role: entry.role,
    scopes: new Set<McpScope>(entry.scopes ?? ROLE_DEFAULT_SCOPES[entry.role]),
    toolsetProfile: entry.toolset_profile ?? defaultProfile,
  };
}

function resolveScopedTokensRaw(config: HttpAuthConfig): string | null {
  if (config.preloadedScopedTokensRaw !== undefined) {
    return config.preloadedScopedTokensRaw;
  }
  return config.scopedTokensFile
    ? readSecureFileUtf8Sync(config.scopedTokensFile, config.fileOptions)
    : null;
}

function tryAuthenticateScopedFile(
  token: string,
  config: HttpAuthConfig,
  defaultProfile: ToolsetProfileName
): ScopedPrincipal | null {
  const raw = resolveScopedTokensRaw(config);
  if (raw === null) {
    return null;
  }
  const parsed = ScopedTokensFileSchema.safeParse(parseYaml(raw));
  if (!parsed.success) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      'Invalid scoped RBAC tokens file.',
      EXIT_CONFIG
    );
  }
  const env = config.env ?? process.env;
  const matched = parsed.data.tokens.find((entry) => isMatchingScopedEntry(token, entry, env));
  return matched ? toScopedPrincipal(matched, defaultProfile) : null;
}

function tryAuthenticateStaticBearer(
  token: string,
  config: HttpAuthConfig,
  defaultProfile: ToolsetProfileName
): ScopedPrincipal | null {
  if (config.bearerToken === undefined) {
    return null;
  }
  if (config.bearerToken.length < MIN_BEARER_LENGTH) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `Static bearer token must be at least ${MIN_BEARER_LENGTH} characters.`,
      EXIT_GUARDRAIL
    );
  }
  if (!constantTimeEquals(token, config.bearerToken)) {
    return null;
  }
  const role = config.defaultRole ?? 'viewer';
  return {
    principalId: 'static-bearer',
    authMethod: 'bearer_token',
    role,
    scopes: new Set<McpScope>(ROLE_DEFAULT_SCOPES[role]),
    toolsetProfile: defaultProfile,
  };
}

function hasOidcConfig(config: HttpAuthConfig): boolean {
  return Boolean(config.oidcJwksUrl && config.jwtIssuer && config.jwtAudience);
}

function buildOidcVerifier(config: HttpAuthConfig): OidcJwksVerifier {
  return new OidcJwksVerifier({
    jwksUrl: config.oidcJwksUrl!,
    issuer: config.jwtIssuer!,
    audience: config.jwtAudience!,
    expectedAlg: config.jwtAlg ?? 'RS256',
    offlineMode: config.oidcOfflineMode ?? false,
    ...(config.oidcUrlPolicy ? { urlPolicy: config.oidcUrlPolicy } : {}),
    ...(config.nowSeconds ? { nowMs: () => config.nowSeconds!() * 1000 } : {}),
  });
}

function resolveOidcVerifier(config: HttpAuthConfig): OidcJwksVerifier | null {
  if (config.oidcJwksVerifier !== undefined) {
    return config.oidcJwksVerifier;
  }
  return hasOidcConfig(config) ? buildOidcVerifier(config) : null;
}

async function tryAuthenticateOidcJwks(
  token: string,
  config: HttpAuthConfig,
  defaultProfile: ToolsetProfileName
): Promise<ScopedPrincipal | null> {
  const verifier = resolveOidcVerifier(config);
  if (verifier === null) {
    return null;
  }
  try {
    const claims = await verifier.verifyToken(token);
    return claims === null ? null : buildPrincipalFromJwt(claims, defaultProfile, 'jwt_oidc_jwks');
  } catch {
    return null;
  }
}

export function authenticateHttpRequest(
  authHeader: string | undefined,
  config: HttpAuthConfig
): ScopedPrincipal | null {
  const credential = extractBearerValue(authHeader);
  if (credential === null) {
    return null;
  }
  const defaultProfile = config.defaultToolsetProfile ?? 'full';
  return (
    tryAuthenticateScopedFile(credential, config, defaultProfile) ??
    tryAuthenticateJwt(credential, config, defaultProfile) ??
    tryAuthenticateStaticBearer(credential, config, defaultProfile)
  );
}

export async function authenticateHttpRequestAsync(
  authHeader: string | undefined,
  config: HttpAuthConfig
): Promise<ScopedPrincipal | null> {
  const syncPrincipal = authenticateHttpRequest(authHeader, config);
  if (syncPrincipal !== null) {
    return syncPrincipal;
  }
  const credential = extractBearerValue(authHeader);
  if (credential === null) {
    return null;
  }
  const defaultProfile = config.defaultToolsetProfile ?? 'full';
  return tryAuthenticateOidcJwks(credential, config, defaultProfile);
}
