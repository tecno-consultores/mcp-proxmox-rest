// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import { EXIT_GUARDRAIL, ProxmoxSecurityError } from '../security/errors.js';
import { readSecureFileUtf8Sync, type SecureFileReadOptions } from '../security/fileGuard.js';
import { writeFileAtomic0600NoFollow } from './complianceExport.js';

export interface ConfigDriftEntry {
  readonly path: string;
  readonly kind: 'added' | 'removed' | 'changed';
  readonly baseline?: unknown;
  readonly live?: unknown;
}

export interface ConfigDiffResult {
  readonly drifted: boolean;
  readonly baselineSha256: string;
  readonly liveSha256: string;
  readonly signatureVerified: boolean;
  readonly changes: readonly ConfigDriftEntry[];
}

export interface ConfigDiffOptions {
  readonly expectedSha256?: string;
  readonly signatureFilePath?: string;
  readonly ed25519PublicKeyPath?: string;
  readonly fileOptions?: SecureFileReadOptions;
}

const VOLATILE_KEYS: ReadonlySet<string> = new Set([
  'uptime',
  'mem',
  'netin',
  'netout',
  'diskread',
  'diskwrite',
  'timestamp',
  'pid',
  'loadavg',
]);

function compareCodepoint(a: string, b: string): number {
  if (a < b) {
    return -1;
  }
  return a > b ? 1 : 0;
}

function normalizeObject(record: Record<string, unknown>): Record<string, unknown> {
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(record).sort(compareCodepoint)) {
    if (!VOLATILE_KEYS.has(key.toLowerCase())) {
      sorted[key] = normalizeNode(record[key]);
    }
  }
  return sorted;
}

function normalizeNode(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => normalizeNode(item));
  }
  if (value !== null && typeof value === 'object') {
    return normalizeObject(value as Record<string, unknown>);
  }
  return value;
}

export function canonicalizeConfig(raw: Record<string, unknown>): string {
  return `${JSON.stringify(normalizeNode(raw), null, 2)}\n`;
}

export function computeSha256Hex(content: string): string {
  return crypto.createHash('sha256').update(content, 'utf8').digest('hex');
}

export function saveGoldenSnapshot0600(
  filePath: string,
  rawConfig: Record<string, unknown>
): { readonly filePath: string; readonly sha256Path: string; readonly sha256: string } {
  const normalized = canonicalizeConfig(rawConfig);
  const sha256 = computeSha256Hex(normalized);
  writeFileAtomic0600NoFollow(filePath, normalized);
  const sha256Path = `${filePath}.sha256`;
  writeFileAtomic0600NoFollow(sha256Path, `${sha256}\n`);
  return { filePath, sha256Path, sha256 };
}

function resolveExpectedSha256(baselinePath: string, options: ConfigDiffOptions): string {
  if (options.expectedSha256 !== undefined) {
    return options.expectedSha256;
  }
  const sidecarPath = `${baselinePath}.sha256`;
  if (!fs.existsSync(sidecarPath)) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `Baseline SHA-256 sidecar '${sidecarPath}' is missing; aborting config diff fail-closed.`,
      EXIT_GUARDRAIL
    );
  }
  return readSecureFileUtf8Sync(sidecarPath, options.fileOptions).trim();
}

function assertSha256Integrity(
  baselineContent: string,
  baselinePath: string,
  options: ConfigDiffOptions
): string {
  const actual = computeSha256Hex(baselineContent);
  const expected = resolveExpectedSha256(baselinePath, options);
  if (expected.toLowerCase() !== actual) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      'Baseline SHA-256 integrity mismatch; aborting config diff fail-closed.',
      EXIT_GUARDRAIL
    );
  }
  return actual;
}

function loadEd25519PublicKey(pem: string): crypto.KeyObject {
  const key = crypto.createPublicKey(pem);
  if (key.asymmetricKeyType !== 'ed25519') {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `Expected Ed25519 public key, got '${String(key.asymmetricKeyType)}'.`,
      EXIT_GUARDRAIL
    );
  }
  return key;
}

function resolveEd25519Paths(
  options: ConfigDiffOptions
): { readonly pubPath: string; readonly sigPath: string } | null {
  const pubPath = options.ed25519PublicKeyPath;
  const sigPath = options.signatureFilePath;
  if (!pubPath && !sigPath) {
    return null;
  }
  if (!pubPath || !sigPath) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      'Both ed25519_public_key_path and signature_file_path are required for detached Ed25519 verification.',
      EXIT_GUARDRAIL
    );
  }
  return { pubPath, sigPath };
}

function verifyOptionalEd25519(baselineContent: string, options: ConfigDiffOptions): boolean {
  const paths = resolveEd25519Paths(options);
  if (paths === null) {
    return false;
  }
  const pubPem = readSecureFileUtf8Sync(paths.pubPath, options.fileOptions);
  const sigB64 = readSecureFileUtf8Sync(paths.sigPath, options.fileOptions).trim();
  const key = loadEd25519PublicKey(pubPem);
  const ok = crypto.verify(
    null,
    Buffer.from(baselineContent, 'utf8'),
    key,
    Buffer.from(sigB64, 'base64')
  );
  if (!ok) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      'Baseline detached Ed25519 signature verification failed.',
      EXIT_GUARDRAIL
    );
  }
  return true;
}

function diffSingleKey(
  key: string,
  baseObj: Record<string, unknown>,
  liveObj: Record<string, unknown>
): ConfigDriftEntry | null {
  const inBase = Object.prototype.hasOwnProperty.call(baseObj, key);
  const inLive = Object.prototype.hasOwnProperty.call(liveObj, key);
  if (!inBase) {
    return { path: key, kind: 'added', live: liveObj[key] };
  }
  if (!inLive) {
    return { path: key, kind: 'removed', baseline: baseObj[key] };
  }
  if (JSON.stringify(baseObj[key]) !== JSON.stringify(liveObj[key])) {
    return { path: key, kind: 'changed', baseline: baseObj[key], live: liveObj[key] };
  }
  return null;
}

function collectKeyDiffs(
  baseObj: Record<string, unknown>,
  liveObj: Record<string, unknown>
): readonly ConfigDriftEntry[] {
  const keys = [...new Set([...Object.keys(baseObj), ...Object.keys(liveObj)])].sort(
    compareCodepoint
  );
  return keys
    .map((key) => diffSingleKey(key, baseObj, liveObj))
    .filter((entry): entry is ConfigDriftEntry => entry !== null);
}

export function diffConfigAgainstBaseline(
  liveConfig: Record<string, unknown>,
  baselinePath: string,
  options: ConfigDiffOptions = {}
): ConfigDiffResult {
  const baselineContent = readSecureFileUtf8Sync(baselinePath, options.fileOptions);
  const baselineSha256 = assertSha256Integrity(baselineContent, baselinePath, options);
  const signatureVerified = verifyOptionalEd25519(baselineContent, options);
  const normalizedBase = canonicalizeConfig(JSON.parse(baselineContent) as Record<string, unknown>);
  const normalizedLive = canonicalizeConfig(liveConfig);
  const liveSha256 = computeSha256Hex(normalizedLive);
  const baseObj = JSON.parse(normalizedBase) as Record<string, unknown>;
  const liveObj = JSON.parse(normalizedLive) as Record<string, unknown>;
  const changes = collectKeyDiffs(baseObj, liveObj);
  return {
    drifted: changes.length > 0,
    baselineSha256,
    liveSha256,
    signatureVerified,
    changes,
  };
}
