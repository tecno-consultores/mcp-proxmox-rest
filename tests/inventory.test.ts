// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  loadFleetInventoryFile,
  parseFleetInventoryContent,
  resolveTargetSecret,
} from '../src/config/inventory.js';
import { EXIT_CONFIG, EXIT_GUARDRAIL, ProxmoxSecurityError } from '../src/security/errors.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-proxmox-inv-'));
  tempDirs.push(dir);
  return dir;
}

function expectInvError(fn: () => unknown, code: string, exitCode: number, msg: RegExp): void {
  try {
    fn();
    expect.fail(`Expected ${code}`);
  } catch (error) {
    expect(error).toBeInstanceOf(ProxmoxSecurityError);
    const secErr = error as ProxmoxSecurityError;
    expect(secErr.code).toBe(code);
    expect(secErr.exitCode).toBe(exitCode);
    expect(secErr.message).toMatch(msg);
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

describe('REQ-002 & REQ-003: split-credential 0600 fleet inventory', () => {
  it('REQ-002: parses multi-cluster PVE and PBS targets with env-only secrets, tags, and defaults', () => {
    const yaml = `
targets:
  - id: pve-prod-01
    kind: pve
    host: https://10.10.0.10:8006
    token_id: auditor@pve!mcp-ro
    token_secret_env: PVE_PROD_01_SECRET
    tls_fingerprint_sha256: "${Array.from({ length: 32 }, () => 'ab').join(':')}"
    tags:
      - prod
  - id: pbs-main
    name: Main Backup Server
    kind: pbs
    host: https://pbs.internal
    token_id: auditor@pbs!ro
    token_secret_env: PBS_MAIN_SECRET
    allow_writes: true
`;
    const inv = parseFleetInventoryContent(yaml);
    expect(inv.targets).toHaveLength(2);
    expect(inv.targets[0]?.name).toBe('pve-prod-01');
    expect(inv.targets[0]?.port).toBe(8006);
    expect(inv.targets[0]?.allowWrites).toBe(false);
    expect(inv.targets[0]?.tags).toEqual(['prod']);
    expect(inv.targets[0]?.tlsFingerprintSha256).toBe('ab'.repeat(32));
    expect(inv.targets[1]?.port).toBe(8007);
    expect(inv.targets[1]?.name).toBe('Main Backup Server');
    expect(inv.targets[1]?.allowWrites).toBe(true);
    expect(inv.targets[1]?.tags).toEqual([]);

    const secret = resolveTargetSecret(inv.targets[0]!, {
      PVE_PROD_01_SECRET: 'fake-token-secret-value',
    });
    expect(secret).toBe('fake-token-secret-value');
  });

  it('REQ-002: rejects cleartext secrets in inventory, invalid YAML, invalid schema, and missing env vars', () => {
    const withCleartext = `
targets:
  - id: pve-bad
    kind: pve
    host: https://10.10.0.10:8006
    token_id: auditor@pve!ro
    token_secret: should-never-be-allowed
`;
    expectInvError(
      () => parseFleetInventoryContent(withCleartext),
      'CLEARTEXT_SECRET_FORBIDDEN',
      EXIT_GUARDRAIL,
      /Cleartext secret field 'token_secret' is forbidden at root\.targets\[0\]/
    );

    expectInvError(
      () => parseFleetInventoryContent('targets: [unclosed'),
      'INVALID_CONFIG',
      EXIT_CONFIG,
      /Failed to parse inventory YAML\/JSON/
    );
    expectInvError(
      () => parseFleetInventoryContent('targets: []'),
      'INVALID_CONFIG',
      EXIT_CONFIG,
      /Invalid fleet inventory schema/
    );

    const validInv = parseFleetInventoryContent(`
targets:
  - id: pve-01
    kind: pve
    host: https://10.10.0.10
    port: 8443
    token_id: auditor@pve!ro
    token_secret_env: MISSING_ENV_VAR
  - id: pve-default-port
    kind: pve
    host: https://10.10.0.11
    token_id: auditor@pve!ro
    token_secret_env: WHITESPACE_ENV_VAR
`);
    expect(validInv.targets[0]?.port).toBe(8443);
    expect(validInv.targets[1]?.port).toBe(8006);

    expectInvError(
      () => resolveTargetSecret(validInv.targets[0]!, {}),
      'INVALID_CONFIG',
      EXIT_CONFIG,
      /Missing secret in environment variable 'MISSING_ENV_VAR' for target 'pve-01'/
    );
    expectInvError(
      () => resolveTargetSecret(validInv.targets[1]!, { WHITESPACE_ENV_VAR: '   ' }),
      'INVALID_CONFIG',
      EXIT_CONFIG,
      /WHITESPACE_ENV_VAR/
    );
  });

  it('REQ-003: loads 0600 inventory file via fileGuard and blocks 0644 file', () => {
    const dir = makeTempDir();
    const file = path.join(dir, 'proxmox.yaml');
    fs.writeFileSync(
      file,
      'targets:\n  - id: pve-1\n    kind: pve\n    host: https://10.0.0.2:8006\n    token_id: a@pve!t\n    token_secret_env: PVE_T\n'
    );
    fs.chmodSync(file, 0o600);

    const loaded = loadFleetInventoryFile(file, { allowedBaseDir: dir });
    expect(loaded.targets[0]?.id).toBe('pve-1');

    fs.chmodSync(file, 0o644);
    expectInvError(() => loadFleetInventoryFile(file), 'PERMISSION_DENIED', EXIT_GUARDRAIL, /0644/);
  });
});
