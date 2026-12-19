// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { EXIT_GUARDRAIL, ProxmoxSecurityError } from '../src/security/errors.js';
import { readSecureFileUtf8Sync } from '../src/security/fileGuard.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-proxmox-fileguard-'));
  tempDirs.push(dir);
  return dir;
}

function expectSecurityError(fn: () => unknown, code: string, messagePattern: RegExp): void {
  try {
    fn();
    expect.fail(`Expected ${code}`);
  } catch (error) {
    expect(error).toBeInstanceOf(ProxmoxSecurityError);
    const secErr = error as ProxmoxSecurityError;
    expect(secErr.code).toBe(code);
    expect(secErr.exitCode).toBe(EXIT_GUARDRAIL);
    expect(secErr.message).toMatch(messagePattern);
  }
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('REQ-003: 0600 file permission & symlink escape guard', () => {
  it('REQ-003: reads a regular 0600 file inside allowedBaseDir cleanly', () => {
    const dir = makeTempDir();
    const file = path.join(dir, 'fleet.yaml');
    fs.writeFileSync(file, 'targets: []\n', { mode: 0o600 });
    fs.chmodSync(file, 0o600);

    expect(readSecureFileUtf8Sync(file, { allowedBaseDir: dir })).toBe('targets: []\n');
  });

  it('REQ-003: fails closed with exit code 6 when permissions are broader than 0600', () => {
    const dir = makeTempDir();
    const file = path.join(dir, 'broad.yaml');
    fs.writeFileSync(file, 'targets: []\n');
    fs.chmodSync(file, 0o644);

    expectSecurityError(
      () => readSecureFileUtf8Sync(file),
      'PERMISSION_DENIED',
      /unsafe permissions 0644; chmod 0600 required/
    );
  });

  it('REQ-003: fails closed with exit code 6 on direct symlink and symlink ancestor', () => {
    const dir = makeTempDir();
    const realFile = path.join(dir, 'real.yaml');
    fs.writeFileSync(realFile, 'targets: []\n');
    fs.chmodSync(realFile, 0o600);

    const directLink = path.join(dir, 'link.yaml');
    fs.symlinkSync(realFile, directLink);

    expectSecurityError(
      () => readSecureFileUtf8Sync(directLink),
      'SYMLINK_FORBIDDEN',
      /Refusing symlink secret\/config path/
    );

    const realSub = path.join(dir, 'real-sub');
    fs.mkdirSync(realSub);
    const subFile = path.join(realSub, 'inv.yaml');
    fs.writeFileSync(subFile, 'targets: []\n');
    fs.chmodSync(subFile, 0o600);

    const linkSub = path.join(dir, 'link-sub');
    fs.symlinkSync(realSub, linkSub);
    const viaAncestor = path.join(linkSub, 'inv.yaml');

    expectSecurityError(
      () => readSecureFileUtf8Sync(viaAncestor),
      'SYMLINK_FORBIDDEN',
      /Path traverses a symlink ancestor/
    );
  });

  it('REQ-003: fails closed when path is a directory or escapes allowedBaseDir', () => {
    const dir = makeTempDir();
    const otherDir = makeTempDir();
    const outsideFile = path.join(otherDir, 'outside.yaml');
    fs.writeFileSync(outsideFile, 'targets: []\n');
    fs.chmodSync(outsideFile, 0o600);

    expectSecurityError(
      () => readSecureFileUtf8Sync(dir),
      'PERMISSION_DENIED',
      /Expected regular file/
    );
    expectSecurityError(
      () => readSecureFileUtf8Sync(outsideFile, { allowedBaseDir: dir }),
      'SYMLINK_FORBIDDEN',
      /Path escapes allowed base directory/
    );
  });

  it('REQ-003: skips POSIX mode check when platform is win32', () => {
    const dir = makeTempDir();
    const file = path.join(dir, 'win.yaml');
    fs.writeFileSync(file, 'ok\n');
    fs.chmodSync(file, 0o644);

    expect(readSecureFileUtf8Sync(file, { platform: 'win32' })).toBe('ok\n');
  });
});
