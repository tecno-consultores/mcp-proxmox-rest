// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { EXIT_GUARDRAIL, ProxmoxSecurityError } from '../security/errors.js';
import { hasControlCharacters } from '../security/redactor.js';

export const MAX_PAGINATION_LIMIT = 100;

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

function assertSafeApiPathStructure(apiPath: string): string {
  if (hasControlCharacters(apiPath)) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      'Read-only API path contains forbidden control characters.',
      EXIT_GUARDRAIL
    );
  }
  const trimmed = apiPath.trim();
  if (trimmed.includes('..') || trimmed.includes('\\')) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      'Read-only API path contains forbidden path traversal.',
      EXIT_GUARDRAIL
    );
  }
  if (!trimmed.startsWith('/api2/json/')) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `Read-only API path must start with '/api2/json/'; received '${trimmed}'.`,
      EXIT_GUARDRAIL
    );
  }
  return trimmed;
}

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
}

export function normalizePagination(
  limit: number | undefined,
  offset: number | undefined
): { readonly limit: number; readonly offset: number } {
  const safeLimit =
    limit === undefined ? 50 : Math.min(Math.max(1, Math.trunc(limit)), MAX_PAGINATION_LIMIT);
  const safeOffset = offset === undefined ? 0 : Math.max(0, Math.trunc(offset));
  return { limit: safeLimit, offset: safeOffset };
}

export function paginateList<T>(
  items: readonly T[],
  limit?: number,
  offset?: number
): {
  readonly items: readonly T[];
  readonly total: number;
  readonly limit: number;
  readonly offset: number;
  readonly hasMore: boolean;
} {
  const page = normalizePagination(limit, offset);
  const slice = items.slice(page.offset, page.offset + page.limit);
  return {
    items: slice,
    total: items.length,
    limit: page.limit,
    offset: page.offset,
    hasMore: page.offset + slice.length < items.length,
  };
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
