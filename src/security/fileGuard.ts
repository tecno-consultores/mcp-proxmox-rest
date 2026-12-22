// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as path from 'node:path';
import { EXIT_GUARDRAIL, ProxmoxSecurityError } from './errors.js';

export interface SecureFileReadOptions {
  readonly platform?: NodeJS.Platform;
  readonly allowedBaseDir?: string;
}

const POSIX_PERMISSION_MASK = 0o777;
const FORBIDDEN_GROUP_OTHER_MASK = 0o177;

function assertWithinBaseDir(canonicalPath: string, allowedBaseDir?: string): void {
  if (!allowedBaseDir) {
    return;
  }
  const canonicalBase = fs.realpathSync(allowedBaseDir);
  const relative = path.relative(canonicalBase, canonicalPath);
  const escapesBase = relative.startsWith('..') || path.isAbsolute(relative);
  if (escapesBase) {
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
  const fd = openRegularNoFollow(resolved);
  try {
    const stats = assertFdRegularFile(fd, resolved);
    const canonical = fs.realpathSync(resolved);
    if (canonical !== resolved) {
      throw new ProxmoxSecurityError(
        'SYMLINK_FORBIDDEN',
        `Path traverses a symlink ancestor: ${filePath}`,
        EXIT_GUARDRAIL
      );
    }
    assertWithinBaseDir(canonical, options.allowedBaseDir);
    assertPosixMode0600(canonical, stats.mode, options.platform ?? process.platform);
    return fs.readFileSync(fd, 'utf8');
  } finally {
    fs.closeSync(fd);
  }
}
