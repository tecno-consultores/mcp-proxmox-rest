// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { EXIT_GUARDRAIL, ProxmoxSecurityError } from './errors.js';

export const PROTECTED_TAGS: ReadonlySet<string> = new Set([
  'prod',
  'protected',
  'quorum',
  'pinned',
]);

export const IAC_TAG_PATTERNS: readonly string[] = Object.freeze([
  'managed-by:opentofu',
  'opentofu',
  'terraform',
  'iac',
]);

export function isProtectedTag(tag: string): boolean {
  return PROTECTED_TAGS.has(tag.trim().toLowerCase());
}

export function hasProtectedTags(tags: readonly string[]): boolean {
  return tags.some(isProtectedTag);
}

export function assertNotProtectedTags(tags: readonly string[], override: boolean): void {
  if (hasProtectedTags(tags) && !override) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      'Target workload carries a protected tag; explicit override_protected_tags=true required.',
      EXIT_GUARDRAIL
    );
  }
}

export function isIacManagedTags(tags: readonly string[]): boolean {
  return tags.some((tag) => IAC_TAG_PATTERNS.includes(tag.trim().toLowerCase()));
}

export function parseProxmoxTagsString(raw: unknown): readonly string[] {
  if (typeof raw !== 'string') {
    return [];
  }
  return raw
    .split(/[;,\s]+/)
    .map((tag) => tag.trim())
    .filter((tag) => tag.length > 0);
}
