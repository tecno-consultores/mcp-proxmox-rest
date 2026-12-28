// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as path from 'node:path';
import { EXIT_GUARDRAIL, ProxmoxSecurityError } from './errors.js';

export interface SecureFileReadOptions {
  readonly platform?: NodeJS.Platform;
  readonly allowedBaseDir?: string;
  readonly maxBytes?: number;
  readonly expectedUid?: number;
  readonly statSyncFn?: (p: string) => Pick<fs.Stats, 'dev' | 'ino'>;
}

const POSIX_PERMISSION_MASK = 0o777;
const FORBIDDEN_GROUP_OTHER_MASK = 0o177;
export const MAX_SECURE_FILE_BYTES = 10 * 1024 * 1024;

export function isPathEscapingBase(relative: string): boolean {
  return (
    relative === '..' ||
    relative.startsWith(`..${path.sep}`) ||
    relative.startsWith('../') ||
    path.isAbsolute(relative)
  );
}

function assertWithinBaseDir(canonicalPath: string, allowedBaseDir?: string): void {
  if (!allowedBaseDir) {
    return;
  }
  const canonicalBase = fs.realpathSync(allowedBaseDir);
  const relative = path.relative(canonicalBase, canonicalPath);
  if (isPathEscapingBase(relative)) {
    throw new ProxmoxSecurityError(
      'SYMLINK_FORBIDDEN',
      `Path escapes allowed base directory: ${canonicalPath}`,
      EXIT_GUARDRAIL
    );
  }
}

function assertPosixMode0600(filePath: string, mode: number, platform: NodeJS.Platform): void {
  if (platform === 'win32') {
    return;
  }
  const perms = mode & POSIX_PERMISSION_MASK;
  if ((perms & FORBIDDEN_GROUP_OTHER_MASK) !== 0) {
    const octal = perms.toString(8).padStart(4, '0');
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `File ${filePath} has unsafe permissions ${octal}; chmod 0600 required.`,
      EXIT_GUARDRAIL
    );
  }
}

function resolveExpectedUid(explicitUid?: number): number | undefined {
  if (explicitUid !== undefined) {
    return explicitUid;
  }
  return typeof process.getuid === 'function' ? process.getuid() : undefined;
}

function assertPosixOwner(
  filePath: string,
  uid: number,
  platform: NodeJS.Platform,
  expectedUid?: number
): void {
  if (platform === 'win32') {
    return;
  }
  const owner = resolveExpectedUid(expectedUid);
  if (owner !== undefined && uid !== owner) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `File ${filePath} is not owned by the current process UID (${owner}).`,
      EXIT_GUARDRAIL
    );
  }
}

function assertSameInode(
  fdStats: fs.Stats,
  canonicalPath: string,
  statSyncFn: (p: string) => Pick<fs.Stats, 'dev' | 'ino'> = fs.statSync
): void {
  const pathStats = statSyncFn(canonicalPath);
  if (fdStats.dev !== pathStats.dev || fdStats.ino !== pathStats.ino) {
    throw new ProxmoxSecurityError(
      'SYMLINK_FORBIDDEN',
      `File identity changed during open (TOCTOU detected): ${canonicalPath}`,
      EXIT_GUARDRAIL
    );
  }
}

function assertSizeWithinCap(filePath: string, size: number, maxBytes: number): void {
  if (size > maxBytes) {
    throw new ProxmoxSecurityError(
      'RESPONSE_TOO_LARGE',
      `File ${filePath} exceeds maximum allowed size (${maxBytes} bytes).`,
      EXIT_GUARDRAIL
    );
  }
}

function openRegularNoFollow(filePath: string): number {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
  try {
    return fs.openSync(filePath, flags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ELOOP') {
      throw new ProxmoxSecurityError(
        'SYMLINK_FORBIDDEN',
        `Refusing symlink secret/config path: ${filePath}`,
        EXIT_GUARDRAIL
      );
    }
    throw err;
  }
}

function assertFdRegularFile(fd: number, filePath: string): fs.Stats {
  const stats = fs.fstatSync(fd);
  if (!stats.isFile()) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `Expected regular file for secret/config path: ${filePath}`,
      EXIT_GUARDRAIL
    );
  }
  return stats;
}

export function readSecureFileUtf8Sync(
  filePath: string,
  options: SecureFileReadOptions = {}
): string {
  const resolved = path.resolve(filePath);
  const platform = options.platform ?? process.platform;
  const maxBytes = options.maxBytes ?? MAX_SECURE_FILE_BYTES;
  const fd = openRegularNoFollow(resolved);
  try {
    const stats = assertFdRegularFile(fd, resolved);
    assertSizeWithinCap(resolved, stats.size, maxBytes);
    const canonical = fs.realpathSync(resolved);
    if (canonical !== resolved) {
      throw new ProxmoxSecurityError(
        'SYMLINK_FORBIDDEN',
        `Path traverses a symlink ancestor: ${filePath}`,
        EXIT_GUARDRAIL
      );
    }
    assertSameInode(stats, canonical, options.statSyncFn);
    assertWithinBaseDir(canonical, options.allowedBaseDir);
    assertPosixMode0600(canonical, stats.mode, platform);
    assertPosixOwner(canonical, stats.uid, platform, options.expectedUid);
    return fs.readFileSync(fd, 'utf8');
  } finally {
    fs.closeSync(fd);
  }
}
