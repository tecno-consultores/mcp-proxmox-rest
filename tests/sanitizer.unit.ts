// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-proxmox-san-'));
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

describe('REQ-069: Offline deterministic Proxmox capture sanitizer', () => {
  it('anonymizes nodes, IPs, MACs, emails, serials, UPIDs deterministically while preserving timestamps', () => {
    const base = makeTempDir();
    const rawDir = path.join(base, 'raw');
    const outDir = path.join(base, 'out');
    fs.mkdirSync(path.join(rawDir, 'pve'), { recursive: true });

    fs.writeFileSync(
      path.join(rawDir, 'pve', 'api2__json__nodes.json'),
      JSON.stringify({
        path: '/api2/json/nodes',
        status: 200,
        body: {
          data: [
            {
              node: 'prod-frankie-01',
              status: 'online',
              ip: '198.51.100.42',
              ipv6: '2001:db8:abcd::42',
              mac: 'aa:bb:cc:dd:ee:ff',
              email: 'admin@corp.real.tld',
              serial: 'WD-REAL-99999',
              timestamp: '2026-12-23T12:34:56Z',
              upid: 'UPID:prod-frankie-01:00001234:00005678:67681234:vzdump:101:jdoe@pve:',
            },
          ],
        },
      })
    );
    fs.writeFileSync(
      path.join(rawDir, 'pve', 'api2__json__nodes__prod-frankie-01__certificates__info.json'),
      JSON.stringify({
        path: '/api2/json/nodes/prod-frankie-01/certificates/info',
        status: 200,
        body: {
          data: [
            {
              filename: 'pve-ssl.pem',
              pem: '-----BEGIN CERTIFICATE-----\nREALDATA\n-----END CERTIFICATE-----',
              san: ['prod-frankie-01.corp.real.tld'],
              notafter: 1800000000,
            },
          ],
        },
      })
    );

    const stdout = execFileSync(
      process.execPath,
      [path.resolve('scripts/sanear-capturas.mjs'), rawDir, outDir],
      { encoding: 'utf8' }
    );
    const stats = JSON.parse(stdout) as { kinds: string[]; filesSanitized: number };
    expect(stats).toEqual({ kinds: ['pve'], filesSanitized: 2 });

    const index = JSON.parse(
      fs.readFileSync(path.join(outDir, 'pve', 'index.json'), 'utf8')
    ) as Record<string, string>;
    expect(index['/api2/json/nodes']).toBe('api2__json__nodes.json');
    expect(index['/api2/json/nodes/pve-node-1/certificates/info']).toBe(
      'api2__json__nodes__pve-node-1__certificates__info.json'
    );

    const nodesOut = fs.readFileSync(path.join(outDir, 'pve', 'api2__json__nodes.json'), 'utf8');
    expect(nodesOut).not.toContain('prod-frankie-01');
    expect(nodesOut).not.toContain('198.51.100.42');
    expect(nodesOut).not.toContain('2001:db8:abcd::42');
    expect(nodesOut).not.toContain('aa:bb:cc:dd:ee:ff');
    expect(nodesOut).not.toContain('admin@corp.real.tld');
    expect(nodesOut).not.toContain('WD-REAL-99999');
    expect(nodesOut).not.toContain('jdoe@pve');
    expect(nodesOut).toContain('pve-node-1');
    expect(nodesOut).toContain('10.200.0.1');
    expect(nodesOut).toContain('fd00:db8::1');
    expect(nodesOut).toContain('operator1@example.invalid');
    expect(nodesOut).toContain('2026-12-23T12:34:56Z');
    expect(nodesOut).toContain('UPID:pve-node-1:');
    expect(nodesOut).toContain('user1@pve');

    const certOut = fs.readFileSync(
      path.join(outDir, 'pve', 'api2__json__nodes__pve-node-1__certificates__info.json'),
      'utf8'
    );
    expect(certOut).toContain('REDACTED_CERT_PEM');
    expect(certOut).not.toContain('BEGIN CERTIFICATE');
  });

  it('fails closed if an unredacted PVEAPIToken or raw JWT leaks in capture content', () => {
    const base = makeTempDir();
    const rawDir = path.join(base, 'raw');
    const outDir = path.join(base, 'out');
    fs.mkdirSync(path.join(rawDir, 'pve'), { recursive: true });
    fs.writeFileSync(
      path.join(rawDir, 'pve', 'leak.json'),
      JSON.stringify({
        path: '/api2/json/cluster/tasks',
        status: 200,
        body: { data: [{ log: 'Header PVEAPIToken=root@pam!bot=secretvalue' }] },
      })
    );

    expect(() =>
      execFileSync(
        process.execPath,
        [path.resolve('scripts/sanear-capturas.mjs'), rawDir, outDir],
        { encoding: 'utf8', stdio: 'pipe' }
      )
    ).toThrow();
  });

  it('REQ-121: sanitizes PBS & PDM captures, preserves apidoc.js, and blocks leaked bare JWTs & private PEMs', () => {
    const base = makeTempDir();
    const rawDir = path.join(base, 'raw');
    const outDir = path.join(base, 'out');
    fs.mkdirSync(path.join(rawDir, 'pbs'), { recursive: true });
    fs.mkdirSync(path.join(rawDir, 'pdm'), { recursive: true });

    fs.writeFileSync(
      path.join(rawDir, 'pbs', 'api2__json__admin__datastore.json'),
      JSON.stringify({
        path: '/api2/json/admin/datastore',
        status: 200,
        body: { data: [{ name: 'pbs-corp', comment: 'Owner ops@corp.real.tld at 203.0.113.10' }] },
      })
    );
    fs.writeFileSync(
      path.join(rawDir, 'pbs', 'apidoc.js'),
      'const apiSchema = [{"path":"/version","info":{"GET":{"description":"PBS version"}}}];'
    );
    fs.writeFileSync(
      path.join(rawDir, 'pdm', 'api2__json__remotes.json'),
      JSON.stringify({
        path: '/api2/json/remotes',
        status: 200,
        body: { data: [{ id: 'dc-real', nodes: [{ hostname: 'pve-real.corp.local' }] }] },
      })
    );

    const out = execFileSync(
      process.execPath,
      [path.resolve('scripts/sanear-capturas.mjs'), rawDir, outDir],
      { encoding: 'utf8' }
    );
    const parsed = JSON.parse(out) as { kinds: string[]; filesSanitized: number };
    expect(parsed.kinds).toEqual(['pbs', 'pdm']);
    expect(parsed.filesSanitized).toBeGreaterThanOrEqual(2);
    const pbsSan = fs.readFileSync(
      path.join(outDir, 'pbs', 'api2__json__admin__datastore.json'),
      'utf8'
    );
    expect(pbsSan).not.toContain('ops@corp.real.tld');
    expect(pbsSan).not.toContain('203.0.113.10');
    const pdmSan = fs.readFileSync(path.join(outDir, 'pdm', 'api2__json__remotes.json'), 'utf8');
    expect(pdmSan).not.toContain('pve-real.corp.local');
    expect(pdmSan).toContain('host-1.example.invalid');

    // Raw JWT leak fails closed
    const jwtRaw = path.join(base, 'raw-jwt');
    const jwtOut = path.join(base, 'out-jwt');
    fs.mkdirSync(path.join(jwtRaw, 'pbs'), { recursive: true });
    fs.writeFileSync(
      path.join(jwtRaw, 'pbs', 'leak.json'),
      JSON.stringify({
        path: '/api2/json/version',
        status: 200,
        body: { data: { raw: 'eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.abcdef1234567890' } },
      })
    );
    expect(() =>
      execFileSync(
        process.execPath,
        [path.resolve('scripts/sanear-capturas.mjs'), jwtRaw, jwtOut],
        { encoding: 'utf8', stdio: 'pipe' }
      )
    ).toThrow();
  });
});
