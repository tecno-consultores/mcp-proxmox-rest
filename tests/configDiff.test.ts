// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { createLiveRoHandlers } from '../src/mcp/liveRoHandlers.js';
import { TargetClientPool } from '../src/proxmox/liveCollector.js';
import { EXIT_GUARDRAIL, ProxmoxSecurityError } from '../src/security/errors.js';
import {
  canonicalizeConfig,
  diffConfigAgainstBaseline,
  saveGoldenSnapshot0600,
} from '../src/services/configDiff.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-proxmox-diff-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('REQ-015: normalized config drift with SHA-256 & detached Ed25519 signature verification', () => {
  it('REQ-015: strips volatile counters, saves 0600 golden snapshot + .sha256, and verifies Ed25519 signature', async () => {
    const dir = makeTempDir();
    const baselineFile = path.join(dir, 'cluster.golden.json');
    const saved = saveGoldenSnapshot0600(baselineFile, {
      firewall: { enable: 1 },
      nodes: [{ name: 'pve-01', uptime: 12345 }],
      timestamp: 99999,
      removedKey: 'old',
    });

    const normalized = canonicalizeConfig({
      nodes: [{ uptime: 55555, name: 'pve-01' }],
      firewall: { enable: 1 },
      removedKey: 'old',
    });
    expect(normalized).not.toContain('uptime');
    expect(normalized).not.toContain('timestamp');

    // Detached Ed25519 signature
    const pair = crypto.generateKeyPairSync('ed25519');
    const pubPath = path.join(dir, 'baseline.pub');
    const sigPath = path.join(dir, 'cluster.golden.json.sig');
    const rawBaseline = fs.readFileSync(saved.filePath, 'utf8');
    const sig = crypto.sign(null, Buffer.from(rawBaseline, 'utf8'), pair.privateKey);
    fs.writeFileSync(pubPath, pair.publicKey.export({ type: 'spki', format: 'pem' }).toString());
    fs.chmodSync(pubPath, 0o600);
    fs.writeFileSync(sigPath, `${sig.toString('base64')}\n`);
    fs.chmodSync(sigPath, 0o600);

    // No drift when only volatile counters differ
    const cleanDiff = diffConfigAgainstBaseline(
      { firewall: { enable: 1 }, nodes: [{ name: 'pve-01', uptime: 99999 }], removedKey: 'old' },
      saved.filePath,
      { ed25519PublicKeyPath: pubPath, signatureFilePath: sigPath }
    );
    expect(cleanDiff.drifted).toBe(false);
    expect(cleanDiff.signatureVerified).toBe(true);
    expect(cleanDiff.changes).toEqual([]);

    // Drift detected (added, removed, changed)
    const drifted = diffConfigAgainstBaseline(
      { firewall: { enable: 0 }, nodes: [{ name: 'pve-01' }], addedKey: 'new' },
      saved.filePath,
      { ed25519PublicKeyPath: pubPath, signatureFilePath: sigPath }
    );
    expect(drifted.drifted).toBe(true);
    expect(drifted.changes.map((c) => `${c.kind}:${c.path}`)).toEqual([
      'added:addedKey',
      'changed:firewall',
      'removed:removedKey',
    ]);

    // Handler invocation via unified live RO handlers (with confined PROXMOX_BASELINE_DIR)
    const handlers = createLiveRoHandlers({
      clientPool: new TargetClientPool(),
      diffOptions: {
        ed25519PublicKeyPath: pubPath,
        signatureFilePath: sigPath,
        fileOptions: { allowedBaseDir: dir },
      },
    });
    const handlerOut = await handlers.proxmox_diff_config!(
      {
        params: {
          baseline_path: saved.filePath,
          live_config: { firewall: { enable: 0 }, nodes: [{ name: 'pve-01' }] },
        },
      },
      { inventory: { targets: [] }, toolsetProfile: 'full', allowWrites: false }
    );
    expect((handlerOut as { ok: boolean }).ok).toBe(true);

    const cleanHandlerOut = await handlers.proxmox_diff_config!(
      {
        params: {
          baseline_path: saved.filePath,
          live_config: { firewall: { enable: 1 }, nodes: [{ name: 'pve-01' }], removedKey: 'old' },
        },
      },
      { inventory: { targets: [] }, toolsetProfile: 'full', allowWrites: false }
    );
    expect((cleanHandlerOut as { summary: string }).summary).toBe('No config drift.');
  });

  it('REQ-015: fails closed on tampered SHA-256 sidecar, missing signature path, or forged Ed25519 signature', () => {
    const dir = makeTempDir();
    const baselineFile = path.join(dir, 'golden.json');
    saveGoldenSnapshot0600(baselineFile, { firewall: { enable: 1 } });

    // Tampered expectedSha256
    try {
      diffConfigAgainstBaseline({ firewall: { enable: 1 } }, baselineFile, {
        expectedSha256: '00'.repeat(32),
      });
      expect.fail('Expected SHA-256 mismatch');
    } catch (err) {
      expect((err as ProxmoxSecurityError).exitCode).toBe(EXIT_GUARDRAIL);
    }

    // Missing signature path when pubkey is set
    const pair = crypto.generateKeyPairSync('ed25519');
    const pubPath = path.join(dir, 'pub.pem');
    fs.writeFileSync(pubPath, pair.publicKey.export({ type: 'spki', format: 'pem' }).toString());
    fs.chmodSync(pubPath, 0o600);

    expect(() =>
      diffConfigAgainstBaseline({ firewall: { enable: 1 } }, baselineFile, {
        ed25519PublicKeyPath: pubPath,
      })
    ).toThrowError(/Both ed25519_public_key_path and signature_file_path are required/);

    // Missing pubkey path when signatureFilePath is set (REQ-109 symmetric fail-closed)
    const orphanSig = path.join(dir, 'orphan.sig');
    fs.writeFileSync(orphanSig, Buffer.alloc(64, 2).toString('base64'));
    fs.chmodSync(orphanSig, 0o600);
    expect(() =>
      diffConfigAgainstBaseline({ firewall: { enable: 1 } }, baselineFile, {
        signatureFilePath: orphanSig,
      })
    ).toThrowError(/Both ed25519_public_key_path and signature_file_path are required/);

    // Forged signature
    const badSig = path.join(dir, 'bad.sig');
    fs.writeFileSync(badSig, Buffer.alloc(64, 1).toString('base64'));
    fs.chmodSync(badSig, 0o600);
    expect(() =>
      diffConfigAgainstBaseline({ firewall: { enable: 1 } }, baselineFile, {
        ed25519PublicKeyPath: pubPath,
        signatureFilePath: badSig,
      })
    ).toThrowError(/Ed25519 signature verification failed/);

    // Fails closed when sidecar .sha256 is missing (REQ-063)
    fs.rmSync(`${baselineFile}.sha256`);
    expect(() => diffConfigAgainstBaseline({ firewall: { enable: 1 } }, baselineFile)).toThrow(
      /sidecar/i
    );
  });
});
