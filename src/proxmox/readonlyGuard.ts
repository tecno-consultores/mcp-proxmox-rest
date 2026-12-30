// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { EXIT_GUARDRAIL, ProxmoxSecurityError } from '../security/errors.js';
import { MAX_PAGINATION_LIMIT, normalizePagination, paginateList } from '../security/pagination.js';
import { hasControlCharacters } from '../security/redactor.js';

export { MAX_PAGINATION_LIMIT, normalizePagination, paginateList };

export interface ReadonlyQueryPlan {
  readonly method: 'GET';
  readonly apiPath: string;
  readonly limit: number;
  readonly offset: number;
}

const DENYLIST_PATH_TOKENS: readonly string[] = Object.freeze([
  '/access/ticket',
  '/access/password',
  '/access/tfa',
  '/access/token',
  '/access/openid',
  'vncproxy',
  'spiceproxy',
  'termproxy',
  'vncwebsocket',
  'agent/exec',
  'agent/file-read',
  'agent/file-write',
  'agent/set-user-password',
  '/shell',
  '/upload',
  '/download',
  '/restore',
  '/migrate',
  '/move_disk',
  '/clone',
  '/rollback',
  '/reboot',
  '/shutdown',
  '/stop',
  '/start',
  '/reset',
  '/suspend',
  '/resume',
  '/destroy',
  '/wipe_disk',
  '/disks/wipedisk',
  '/vzdump',
  '/prune',
  '/garbage-collection',
  '/create',
  '/delete',
  '/exec',
]);

function assertGetVerb(method: string): void {
  if (method.trim().toUpperCase() !== 'GET') {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `proxmox_query_readonly permits strictly GET; received '${method}'.`,
      EXIT_GUARDRAIL
    );
  }
}

function decodePathOnce(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      'Read-only API path contains malformed percent-encoding.',
      EXIT_GUARDRAIL
    );
  }
}

export function decodePathUpToThree(raw: string): string {
  let current = raw;
  for (let i = 0; i < 3; i += 1) {
    const next = decodePathOnce(current);
    if (next === current) {
      return current;
    }
    current = next;
  }
  return current;
}

const FORBIDDEN_PATH_TOKENS: readonly string[] = Object.freeze(['..', '\\', '//', '?', '#']);

function hasForbiddenPathChars(value: string): boolean {
  return FORBIDDEN_PATH_TOKENS.some((tok) => value.includes(tok));
}

function assertNoResidualPercentEncoding(decoded: string): void {
  if (decoded.includes('%')) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      'Read-only API path contains residual percent-encoding characters.',
      EXIT_GUARDRAIL
    );
  }
}

function assertNoControlOrTraversal(trimmed: string, decoded: string): void {
  if (hasControlCharacters(trimmed) || hasControlCharacters(decoded)) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      'Read-only API path contains forbidden control characters.',
      EXIT_GUARDRAIL
    );
  }
  if (hasForbiddenPathChars(trimmed) || hasForbiddenPathChars(decoded)) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      'Read-only API path contains forbidden traversal or delimiter characters.',
      EXIT_GUARDRAIL
    );
  }
  assertNoResidualPercentEncoding(decoded);
}

function assertSafeApiPathStructure(apiPath: string): string {
  if (hasControlCharacters(apiPath)) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      'Read-only API path contains forbidden control characters.',
      EXIT_GUARDRAIL
    );
  }
  const trimmed = apiPath.trim();
  const decoded = decodePathUpToThree(trimmed).normalize('NFKC');
  assertNoControlOrTraversal(trimmed, decoded);
  if (!decoded.startsWith('/api2/json/')) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `Read-only API path must start with '/api2/json/'; received '${trimmed}'.`,
      EXIT_GUARDRAIL
    );
  }
  return decoded;
}

const ACCESS_USER_TOKEN_RE = /\/access\/users\/[^/]+\/token(?:\/|$)/i;

function assertNotDenylisted(apiPath: string): void {
  const lowered = apiPath.toLowerCase();
  const hit = DENYLIST_PATH_TOKENS.find((token) => lowered.includes(token));
  if (hit !== undefined) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `Read-only API path blocked by 5-barrier denylist ('${hit}').`,
      EXIT_GUARDRAIL
    );
  }
  if (ACCESS_USER_TOKEN_RE.test(lowered)) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      "Read-only API path blocked by 5-barrier denylist ('/access/users/*/token').",
      EXIT_GUARDRAIL
    );
  }
}

export function assertReadonlyApiQuery(
  method: string,
  apiPath: string,
  limit?: number,
  offset?: number
): ReadonlyQueryPlan {
  assertGetVerb(method);
  const cleanPath = assertSafeApiPathStructure(apiPath);
  assertNotDenylisted(cleanPath);
  const page = normalizePagination(limit, offset);
  return { method: 'GET', apiPath: cleanPath, limit: page.limit, offset: page.offset };
}
