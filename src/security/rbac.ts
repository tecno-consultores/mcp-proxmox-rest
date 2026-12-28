// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';
import { EXIT_CONFIG, EXIT_GUARDRAIL, ProxmoxSecurityError } from './errors.js';
import { readSecureFileUtf8Sync, type SecureFileReadOptions } from './fileGuard.js';
import {
  createPublicKeyObject,
  verifyJwtWithKey,
  type JwtSupportedAlg,
  type VerifiedJwtClaims,
} from './jwtVerifier.js';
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

export type AuthMethod =
  'bearer_token' | 'scoped_token_env' | 'jwt_pem' | 'jwt_oidc_jwks' | 'stdio_local';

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

export const ROLE_MAX_SCOPES: Readonly<Record<OperatorRole, ReadonlySet<McpScope>>> = Object.freeze(
  {
    viewer: new Set<McpScope>(['proxmox:read']),
    secops: new Set<McpScope>(['proxmox:read', 'proxmox:audit']),
    operator: new Set<McpScope>(['proxmox:read', 'proxmox:audit', 'proxmox:mutate']),
    admin: new Set<McpScope>([
      'proxmox:read',
      'proxmox:audit',
      'proxmox:mutate',
      'proxmox:semaphore',
    ]),
  }
);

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

export interface CompiledHttpAuth {
  readonly rawConfig: HttpAuthConfig;
  readonly defaultProfile: ToolsetProfileName;
  readonly scopedTokens?: readonly ScopedTokenEntry[];
  readonly jwtKey?: {
    readonly keyObject: crypto.KeyObject;
    readonly expectedAlg: JwtSupportedAlg;
    readonly issuer: string;
    readonly audience: string;
  };
  readonly oidcVerifier?: OidcJwksVerifier;
  readonly bearerToken?: string;
  readonly defaultRole: OperatorRole;
}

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

export function parseMcpScopesCsv(raw: string | undefined): Set<McpScope> {
  if (raw === undefined || raw.trim() === '') {
    return new Set<McpScope>(['proxmox:read', 'proxmox:audit']);
  }
  const tokens = raw
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  const scopes = new Set<McpScope>();
  for (const tok of tokens) {
    if (!SCOPE_SET.has(tok)) {
      throw new ProxmoxSecurityError(
        'INVALID_CONFIG',
        `Unknown MCP scope '${tok}'; expected subset of ${MCP_SCOPES.join(', ')}.`,
        EXIT_CONFIG
      );
    }
    scopes.add(tok as McpScope);
  }
  return scopes;
}

export function principalHasScope(principal: ScopedPrincipal, scope: McpScope): boolean {
  return principal.scopes.has(scope);
}

function intersectScopesWithRoleMax(
  role: OperatorRole,
  requested: Iterable<McpScope>
): Set<McpScope> {
  const allowed = ROLE_MAX_SCOPES[role];
  const effective = new Set<McpScope>();
  for (const scope of requested) {
    if (allowed.has(scope)) {
      effective.add(scope);
    }
  }
  return effective;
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
  const role = claims.role as OperatorRole;
  const scopes = intersectScopesWithRoleMax(role, filterValidScopes(claims.scopes));
  if (scopes.size === 0) {
    return null;
  }
  return {
    principalId: claims.principalId,
    authMethod,
    role,
    scopes,
    toolsetProfile: resolveJwtProfile(claims.toolsetProfile, defaultProfile),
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

function parseScopedTokensEntries(config: HttpAuthConfig): readonly ScopedTokenEntry[] | undefined {
  const raw = resolveScopedTokensRaw(config);
  if (raw === null) {
    return undefined;
  }
  const parsed = ScopedTokensFileSchema.safeParse(parseYaml(raw));
  if (!parsed.success) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      'Invalid scoped RBAC tokens file.',
      EXIT_CONFIG
    );
  }
  return parsed.data.tokens;
}

function resolveOptionalJwtPem(config: HttpAuthConfig): string | undefined {
  if (config.preloadedJwtPublicKeyPem !== undefined) {
    return config.preloadedJwtPublicKeyPem;
  }
  return config.jwtPubkeyFile
    ? readSecureFileUtf8Sync(config.jwtPubkeyFile, config.fileOptions)
    : undefined;
}

function compileJwtKeyConfig(config: HttpAuthConfig): CompiledHttpAuth['jwtKey'] {
  const pem = resolveOptionalJwtPem(config);
  if (pem === undefined) {
    return undefined;
  }
  if (!config.jwtIssuer || !config.jwtAudience) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      'JWT PEM authentication requires both PROXMOX_JWT_ISSUER and PROXMOX_JWT_AUDIENCE.',
      EXIT_CONFIG
    );
  }
  const expectedAlg = config.jwtAlg ?? 'RS256';
  const keyObject = createPublicKeyObject(pem, expectedAlg);
  return { keyObject, expectedAlg, issuer: config.jwtIssuer, audience: config.jwtAudience };
}

function buildOidcVerifierOptions(config: HttpAuthConfig) {
  return {
    jwksUrl: config.oidcJwksUrl!,
    issuer: config.jwtIssuer!,
    audience: config.jwtAudience!,
    expectedAlg: config.jwtAlg ?? 'RS256',
    offlineMode: config.oidcOfflineMode ?? false,
    ...(config.oidcUrlPolicy ? { urlPolicy: config.oidcUrlPolicy } : {}),
    ...(config.nowSeconds ? { nowMs: () => config.nowSeconds!() * 1000 } : {}),
  };
}

export function hasCompleteOidcConfig(auth: HttpAuthConfig): boolean {
  return (
    auth.oidcJwksVerifier !== undefined ||
    (Boolean(auth.oidcJwksUrl) && Boolean(auth.jwtIssuer) && Boolean(auth.jwtAudience))
  );
}

export function createOidcVerifierFromConfig(config: HttpAuthConfig): OidcJwksVerifier | undefined {
  if (config.oidcJwksVerifier !== undefined) {
    return config.oidcJwksVerifier;
  }
  if (!config.oidcJwksUrl) {
    return undefined;
  }
  if (!config.jwtIssuer || !config.jwtAudience) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      'OIDC JWKS authentication requires both PROXMOX_JWT_ISSUER and PROXMOX_JWT_AUDIENCE.',
      EXIT_CONFIG
    );
  }
  return new OidcJwksVerifier(buildOidcVerifierOptions(config));
}

function validateBearerTokenConfig(bearerToken: string | undefined): string | undefined {
  if (bearerToken === undefined) {
    return undefined;
  }
  if (bearerToken.length < MIN_BEARER_LENGTH) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `Static bearer token must be at least ${MIN_BEARER_LENGTH} characters.`,
      EXIT_GUARDRAIL
    );
  }
  return bearerToken;
}

interface CompiledAuthParts {
  readonly scopedTokens?: readonly ScopedTokenEntry[] | undefined;
  readonly jwtKey?: CompiledHttpAuth['jwtKey'] | undefined;
  readonly oidcVerifier?: OidcJwksVerifier | undefined;
  readonly bearerToken?: string | undefined;
}

function pickOptionalAuthMethods(parts: CompiledAuthParts) {
  return {
    ...(parts.scopedTokens ? { scopedTokens: parts.scopedTokens } : {}),
    ...(parts.jwtKey ? { jwtKey: parts.jwtKey } : {}),
    ...(parts.oidcVerifier ? { oidcVerifier: parts.oidcVerifier } : {}),
    ...(parts.bearerToken ? { bearerToken: parts.bearerToken } : {}),
  };
}

function assembleCompiledAuth(config: HttpAuthConfig, parts: CompiledAuthParts): CompiledHttpAuth {
  return {
    rawConfig: config,
    defaultProfile: config.defaultToolsetProfile ?? 'full',
    defaultRole: config.defaultRole ?? 'viewer',
    ...pickOptionalAuthMethods(parts),
  };
}

function hasAnyCompiledAuth(parts: CompiledAuthParts): boolean {
  return Boolean(parts.scopedTokens || parts.jwtKey || parts.oidcVerifier || parts.bearerToken);
}

export function validateAndCompileHttpAuth(config: HttpAuthConfig): CompiledHttpAuth {
  const parts = {
    scopedTokens: parseScopedTokensEntries(config),
    jwtKey: compileJwtKeyConfig(config),
    oidcVerifier: createOidcVerifierFromConfig(config),
    bearerToken: validateBearerTokenConfig(config.bearerToken),
  };
  if (!hasAnyCompiledAuth(parts)) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      'HTTP transport requires at least one valid auth method (PROXMOX_HTTP_TOKEN, PROXMOX_RBAC_TOKENS_FILE, PROXMOX_JWT_PUBLIC_KEY_FILE, or PROXMOX_OIDC_JWKS_URL).',
      EXIT_CONFIG
    );
  }
  return assembleCompiledAuth(config, parts);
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
): ScopedPrincipal | null {
  const requested = entry.scopes ?? ROLE_DEFAULT_SCOPES[entry.role];
  const scopes = intersectScopesWithRoleMax(entry.role, requested);
  if (scopes.size === 0) {
    return null;
  }
  return {
    principalId: entry.principal_id,
    authMethod: 'scoped_token_env',
    role: entry.role,
    scopes,
    toolsetProfile: entry.toolset_profile ?? defaultProfile,
  };
}

function authenticateWithCompiledScoped(
  token: string,
  compiled: CompiledHttpAuth
): ScopedPrincipal | null {
  if (!compiled.scopedTokens) {
    return null;
  }
  const env = compiled.rawConfig.env ?? process.env;
  const matched = compiled.scopedTokens.find((entry) => isMatchingScopedEntry(token, entry, env));
  return matched ? toScopedPrincipal(matched, compiled.defaultProfile) : null;
}

function authenticateWithCompiledJwt(
  token: string,
  compiled: CompiledHttpAuth
): ScopedPrincipal | null {
  if (!compiled.jwtKey) {
    return null;
  }
  const claims = verifyJwtWithKey(token, compiled.jwtKey.keyObject, {
    expectedAlg: compiled.jwtKey.expectedAlg,
    issuer: compiled.jwtKey.issuer,
    audience: compiled.jwtKey.audience,
    ...(compiled.rawConfig.nowSeconds ? { nowSeconds: compiled.rawConfig.nowSeconds } : {}),
  });
  return claims === null ? null : buildPrincipalFromJwt(claims, compiled.defaultProfile);
}

function authenticateWithCompiledBearer(
  token: string,
  compiled: CompiledHttpAuth
): ScopedPrincipal | null {
  if (compiled.bearerToken === undefined || !constantTimeEquals(token, compiled.bearerToken)) {
    return null;
  }
  return {
    principalId: 'static-bearer',
    authMethod: 'bearer_token',
    role: compiled.defaultRole,
    scopes: new Set<McpScope>(ROLE_DEFAULT_SCOPES[compiled.defaultRole]),
    toolsetProfile: compiled.defaultProfile,
  };
}

function authenticateCompiledHttpRequest(
  authHeader: string | undefined,
  compiled: CompiledHttpAuth
): ScopedPrincipal | null {
  const credential = extractBearerValue(authHeader);
  if (credential === null) {
    return null;
  }
  return (
    authenticateWithCompiledScoped(credential, compiled) ??
    authenticateWithCompiledJwt(credential, compiled) ??
    authenticateWithCompiledBearer(credential, compiled)
  );
}

async function verifyOidcBearer(
  credential: string,
  compiled: CompiledHttpAuth
): Promise<ScopedPrincipal | null> {
  if (!compiled.oidcVerifier) {
    return null;
  }
  try {
    const claims = await compiled.oidcVerifier.verifyToken(credential);
    return claims === null
      ? null
      : buildPrincipalFromJwt(claims, compiled.defaultProfile, 'jwt_oidc_jwks');
  } catch {
    return null;
  }
}

export async function authenticateCompiledHttpRequestAsync(
  authHeader: string | undefined,
  compiled: CompiledHttpAuth
): Promise<ScopedPrincipal | null> {
  const syncPrincipal = authenticateCompiledHttpRequest(authHeader, compiled);
  if (syncPrincipal !== null) {
    return syncPrincipal;
  }
  const credential = extractBearerValue(authHeader);
  return credential === null ? null : verifyOidcBearer(credential, compiled);
}

function hasCompletePemConfig(config: HttpAuthConfig): boolean {
  return Boolean(
    (config.preloadedJwtPublicKeyPem || config.jwtPubkeyFile) &&
    config.jwtIssuer &&
    config.jwtAudience
  );
}

function tryCompileLenient(config: HttpAuthConfig): CompiledHttpAuth {
  return assembleCompiledAuth(config, {
    scopedTokens: parseScopedTokensEntries(config),
    jwtKey: hasCompletePemConfig(config) ? compileJwtKeyConfig(config) : undefined,
    oidcVerifier: hasCompleteOidcConfig(config) ? createOidcVerifierFromConfig(config) : undefined,
    bearerToken: validateBearerTokenConfig(config.bearerToken),
  });
}

export function authenticateHttpRequest(
  authHeader: string | undefined,
  config: HttpAuthConfig
): ScopedPrincipal | null {
  if (extractBearerValue(authHeader) === null) {
    return null;
  }
  return authenticateCompiledHttpRequest(authHeader, tryCompileLenient(config));
}

export async function authenticateHttpRequestAsync(
  authHeader: string | undefined,
  config: HttpAuthConfig
): Promise<ScopedPrincipal | null> {
  if (extractBearerValue(authHeader) === null) {
    return null;
  }
  return authenticateCompiledHttpRequestAsync(authHeader, tryCompileLenient(config));
}
