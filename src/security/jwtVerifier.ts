// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import { EXIT_GUARDRAIL, ProxmoxSecurityError } from './errors.js';
import { hasControlCharacters } from './redactor.js';

export type JwtSupportedAlg = 'ES256' | 'RS256';

export interface JwtClaimValidationConfig {
  readonly expectedAlg: JwtSupportedAlg;
  readonly issuer: string;
  readonly audience: string;
  readonly nowSeconds?: () => number;
}

export interface JwtVerifierConfig extends JwtClaimValidationConfig {
  readonly publicKeyPem: string;
}

export interface VerifiedJwtClaims {
  readonly principalId: string;
  readonly displayName?: string;
  readonly role: string;
  readonly scopes: readonly string[];
  readonly toolsetProfile?: string;
}

interface ParsedJwt {
  readonly signingInput: string;
  readonly sigSeg: string;
  readonly header: Record<string, unknown>;
  readonly payload: Record<string, unknown>;
}

const JWT_SKEW_SECONDS = 30;
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const PRINCIPAL_CLAIMS = ['sub', 'preferred_username', 'username', 'email'] as const;
const DISPLAY_CLAIMS = ['preferred_username', 'username', 'email'] as const;
const ALLOWED_JWT_TYPES: ReadonlySet<string> = new Set([
  'jwt',
  'at+jwt',
  'application/jwt',
  'application/at+jwt',
]);

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function decodeBase64UrlJson(segment: string): Record<string, unknown> | null {
  if (!BASE64URL_RE.test(segment)) {
    return null;
  }
  try {
    const parsed: unknown = JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));
    return isPlainRecord(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function parseJwtSections(token: string): ParsedJwt | null {
  const parts = token.split('.');
  if (parts.length !== 3 || !parts.every((part) => part.length > 0 && BASE64URL_RE.test(part))) {
    return null;
  }
  const [headerSeg, payloadSeg, sigSeg] = parts as [string, string, string];
  const header = decodeBase64UrlJson(headerSeg);
  const payload = decodeBase64UrlJson(payloadSeg);
  if (header === null || payload === null) {
    return null;
  }
  return { signingInput: `${headerSeg}.${payloadSeg}`, sigSeg, header, payload };
}

function verifySignature(
  signingInput: string,
  sigSegment: string,
  key: crypto.KeyObject,
  alg: JwtSupportedAlg
): boolean {
  const sigBuf = Buffer.from(sigSegment, 'base64url');
  const data = Buffer.from(signingInput, 'utf8');
  if (alg === 'ES256') {
    return crypto.verify('sha256', data, { key, dsaEncoding: 'ieee-p1363' }, sigBuf);
  }
  return crypto.verify('sha256', data, key, sigBuf);
}

function isAudienceValid(audClaim: unknown, expectedAud: string): boolean {
  if (typeof audClaim === 'string') {
    return audClaim === expectedAud;
  }
  return Array.isArray(audClaim) && audClaim.includes(expectedAud);
}

const MIN_RSA_MODULUS_BITS = 2048;

function isStrongEcKey(key: crypto.KeyObject): boolean {
  return key.asymmetricKeyType === 'ec' && key.asymmetricKeyDetails?.namedCurve === 'prime256v1';
}

function isStrongRsaKey(key: crypto.KeyObject): boolean {
  const bits = key.asymmetricKeyDetails?.modulusLength ?? 0;
  return key.asymmetricKeyType === 'rsa' && bits >= MIN_RSA_MODULUS_BITS;
}

export function isStrongJwtPublicKey(key: crypto.KeyObject, expectedAlg: JwtSupportedAlg): boolean {
  return expectedAlg === 'ES256' ? isStrongEcKey(key) : isStrongRsaKey(key);
}

function isNotBeforeValid(nbf: unknown, nowSec: number): boolean {
  if (nbf === undefined) {
    return true;
  }
  if (typeof nbf !== 'number' || !Number.isFinite(nbf)) {
    return false;
  }
  return nowSec + JWT_SKEW_SECONDS >= nbf;
}

function isIssuedAtValid(iat: unknown, nowSec: number): boolean {
  if (iat === undefined) {
    return true;
  }
  if (typeof iat !== 'number' || !Number.isFinite(iat)) {
    return false;
  }
  return iat <= nowSec + JWT_SKEW_SECONDS;
}

function isTimeWindowValid(payload: Record<string, unknown>, nowSec: number): boolean {
  const exp = payload.exp;
  if (typeof exp !== 'number' || !Number.isFinite(exp)) {
    return false;
  }
  return (
    nowSec <= exp + JWT_SKEW_SECONDS &&
    isNotBeforeValid(payload.nbf, nowSec) &&
    isIssuedAtValid(payload.iat, nowSec)
  );
}

function extractScopes(payload: Record<string, unknown>): readonly string[] {
  if (typeof payload.scope === 'string') {
    const parsed = payload.scope.split(/\s+/).filter((s) => s.length > 0);
    if (parsed.length > 0) {
      return parsed;
    }
  }
  if (Array.isArray(payload.scopes)) {
    return payload.scopes.filter((s): s is string => typeof s === 'string' && s.length > 0);
  }
  return [];
}

function extractFirstCleanClaim(
  payload: Record<string, unknown>,
  keys: readonly string[]
): string | null {
  for (const key of keys) {
    const val = payload[key];
    if (typeof val === 'string' && val.trim().length > 0 && !hasControlCharacters(val)) {
      return val.trim();
    }
  }
  return null;
}

function extractPrincipalId(payload: Record<string, unknown>): string | null {
  return extractFirstCleanClaim(payload, PRINCIPAL_CLAIMS);
}

function extractDisplayName(
  payload: Record<string, unknown>,
  principalId: string
): string | undefined {
  const display = extractFirstCleanClaim(payload, DISPLAY_CLAIMS);
  return display !== null && display !== principalId ? display : undefined;
}

function isIssuerAndWindowValid(
  payload: Record<string, unknown>,
  config: JwtClaimValidationConfig
): boolean {
  const nowSec = config.nowSeconds ? config.nowSeconds() : Math.floor(Date.now() / 1000);
  return (
    payload.iss === config.issuer &&
    isAudienceValid(payload.aud, config.audience) &&
    isTimeWindowValid(payload, nowSec)
  );
}

function extractOptionalProfile(payload: Record<string, unknown>): string | undefined {
  const raw = payload.mcp_profile;
  return typeof raw === 'string' && raw.length > 0 ? raw : undefined;
}

function buildValidatedClaims(
  principalId: string,
  role: string,
  scopes: readonly string[],
  payload: Record<string, unknown>
): VerifiedJwtClaims {
  const toolsetProfile = extractOptionalProfile(payload);
  const displayName = extractDisplayName(payload, principalId);
  return {
    principalId,
    ...(displayName !== undefined ? { displayName } : {}),
    role,
    scopes,
    ...(toolsetProfile !== undefined ? { toolsetProfile } : {}),
  };
}

function extractRole(payload: Record<string, unknown>): string {
  return typeof payload.mcp_role === 'string' ? payload.mcp_role : '';
}

function validateClaims(
  payload: Record<string, unknown>,
  config: JwtClaimValidationConfig
): VerifiedJwtClaims | null {
  if (!isIssuerAndWindowValid(payload, config)) {
    return null;
  }
  const principalId = extractPrincipalId(payload);
  const role = extractRole(payload);
  const scopes = extractScopes(payload);
  if (principalId === null || role === '' || scopes.length === 0) {
    return null;
  }
  return buildValidatedClaims(principalId, role, scopes, payload);
}

export function createPublicKeyObject(pem: string, expectedAlg: JwtSupportedAlg): crypto.KeyObject {
  const key = crypto.createPublicKey(pem);
  if (!isStrongJwtPublicKey(key, expectedAlg)) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `JWT public key does not meet cryptographic requirements for ${expectedAlg} (RSA >= 2048 or EC P-256).`,
      EXIT_GUARDRAIL
    );
  }
  return key;
}

function isJwtTypeAllowed(typ: unknown): boolean {
  if (typ === undefined) {
    return true;
  }
  return typeof typ === 'string' && ALLOWED_JWT_TYPES.has(typ.trim().toLowerCase());
}

function isAcceptableHeader(
  header: Record<string, unknown>,
  expectedAlg: JwtSupportedAlg
): boolean {
  return header.alg === expectedAlg && header.crit === undefined && isJwtTypeAllowed(header.typ);
}

export function parseJwtHeaderForLookup(
  token: string,
  expectedAlg: JwtSupportedAlg
): { readonly valid: true; readonly kid?: string } | { readonly valid: false } {
  const parsed = parseJwtSections(token);
  if (parsed === null || !isAcceptableHeader(parsed.header, expectedAlg)) {
    return { valid: false };
  }
  const kid = parsed.header.kid;
  return typeof kid === 'string' && kid.length > 0 ? { valid: true, kid } : { valid: true };
}

export function extractJwtHeaderKid(token: string): string | undefined {
  const parsed = parseJwtSections(token);
  const kid = parsed?.header.kid;
  return typeof kid === 'string' && kid.trim().length > 0 ? kid.trim() : undefined;
}

export function verifyJwtWithKey(
  token: string,
  key: crypto.KeyObject,
  config: JwtClaimValidationConfig
): VerifiedJwtClaims | null {
  const parsed = parseJwtSections(token);
  if (parsed === null || !isAcceptableHeader(parsed.header, config.expectedAlg)) {
    return null;
  }
  if (!isStrongJwtPublicKey(key, config.expectedAlg)) {
    return null;
  }
  if (!verifySignature(parsed.signingInput, parsed.sigSeg, key, config.expectedAlg)) {
    return null;
  }
  return validateClaims(parsed.payload, config);
}

export function verifyPemJwt(token: string, config: JwtVerifierConfig): VerifiedJwtClaims | null {
  const parsed = parseJwtSections(token);
  if (parsed === null || parsed.header.alg !== config.expectedAlg) {
    return null;
  }
  const key = createPublicKeyObject(config.publicKeyPem, config.expectedAlg);
  return verifyJwtWithKey(token, key, config);
}
