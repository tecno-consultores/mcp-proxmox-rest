// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  isNewerSemver,
  parseSemverTuple,
  runDoctorAsync,
  type DoctorUpdateCheck,
  type SubcommandIo,
} from '../src/cli/commands.js';
import {
  EXIT_GUARDRAIL,
  EXIT_SUCCESS,
  EXIT_TRANSPORT,
  ProxmoxSecurityError,
} from '../src/security/errors.js';
import {
  MAX_NPM_REGISTRY_BYTES,
  NPM_PACKAGE_LATEST_PATH,
  NPM_PACKAGE_LATEST_URL,
  NPM_REGISTRY_ORIGIN,
  assertAllowedNpmRegistryUrl,
} from '../src/security/externalFetch.js';
import { PACKAGE_VERSION } from '../src/version.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-proxmox-doctor-upd-'));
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

function writeInventoryFile(dir: string): string {
  const invPath = path.join(dir, 'inv.yaml');
  fs.writeFileSync(
    invPath,
    [
      'targets:',
      '  - id: pve-01',
      '    name: PVE 01',
      '    kind: pve',
      '    host: https://10.10.0.10:8006',
      '    token_id: auditor@pve!ro',
      '    token_secret_env: PVE_01_SECRET',
      '    allow_writes: false',
    ].join('\n'),
    { mode: 0o600 }
  );
  fs.chmodSync(invPath, 0o600);
  return invPath;
}

function makeIo(): { io: SubcommandIo; out: () => string; err: () => string } {
  const stdoutChunks: string[] = [];
  const stderrChunks: string[] = [];
  return {
    io: {
      stdout: (s) => stdoutChunks.push(s),
      stderr: (s) => stderrChunks.push(s),
    },
    out: () => stdoutChunks.join(''),
    err: () => stderrChunks.join(''),
  };
}

function makeStreamResponse(
  body: string,
  status = 200,
  headers: Record<string, string> = {}
): Response {
  const bytes = new TextEncoder().encode(body);
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(bytes);
      controller.close();
    },
  });
  return new Response(stream, { status, headers });
}

const PUBLIC_NPM_DNS = async (): Promise<readonly { readonly address: string }[]> => [
  { address: '104.16.25.34' },
];

const PUBLIC_DOCS_DNS = async (): Promise<readonly { readonly address: string }[]> => [
  { address: '212.224.123.70' },
];

const OK_PROXMOX_CLIENT = {
  fetchFn: async () => ({
    status: 200,
    ok: true,
    text: async () => '{"data":{"version":"8.3"}}',
  }),
};

const OK_DOCS_FETCH: typeof fetch = async () => makeStreamResponse('const apiSchema = [];', 200);

describe('REQ-081 & REQ-082: assertAllowedNpmRegistryUrl SSRF allowlist & SemVer helpers', () => {
  it('REQ-081: accepts the exact npm registry package latest URL (default, trimmed, uppercase host)', () => {
    expect(NPM_REGISTRY_ORIGIN).toBe('https://registry.npmjs.org');
    expect(NPM_PACKAGE_LATEST_PATH).toBe('/@sinfallas/mcp-proxmox-rest/latest');
    expect(NPM_PACKAGE_LATEST_URL).toBe(
      'https://registry.npmjs.org/@sinfallas/mcp-proxmox-rest/latest'
    );
    expect(MAX_NPM_REGISTRY_BYTES).toBe(64 * 1024);

    expect(assertAllowedNpmRegistryUrl().toString()).toBe(NPM_PACKAGE_LATEST_URL);
    expect(
      assertAllowedNpmRegistryUrl(
        '  https://REGISTRY.NPMJS.ORG/@sinfallas/mcp-proxmox-rest/latest  '
      ).toString()
    ).toBe(NPM_PACKAGE_LATEST_URL);
  });

  it('REQ-082: rejects HTTP, non-443 ports, userinfo, traversal, wrong host/path, query, fragment & control chars', () => {
    const httpErr = (() => {
      try {
        assertAllowedNpmRegistryUrl('http://registry.npmjs.org/@sinfallas/mcp-proxmox-rest/latest');
        return null;
      } catch (e) {
        return e;
      }
    })();
    expect(httpErr).toBeInstanceOf(ProxmoxSecurityError);
    expect((httpErr as ProxmoxSecurityError).code).toBe('HTTPS_REQUIRED');
    expect((httpErr as ProxmoxSecurityError).exitCode).toBe(EXIT_GUARDRAIL);
    expect((httpErr as Error).message).toMatch(/HTTPS protocol/i);

    const userinfoErr = (() => {
      try {
        assertAllowedNpmRegistryUrl(
          'https://user:pass@registry.npmjs.org/@sinfallas/mcp-proxmox-rest/latest'
        );
        return null;
      } catch (e) {
        return e;
      }
    })();
    expect(userinfoErr).toBeInstanceOf(ProxmoxSecurityError);
    expect((userinfoErr as ProxmoxSecurityError).code).toBe('CLEARTEXT_SECRET_FORBIDDEN');
    expect((userinfoErr as ProxmoxSecurityError).exitCode).toBe(EXIT_GUARDRAIL);

    const blockedUrls = [
      '',
      'not-a-url',
      'https://registry.npmjs.org/@sinfallas/mcp-proxmox-rest/latest\r\nX-Injected: 1',
      'https://registry.npmjs.org\\@sinfallas/mcp-proxmox-rest/latest',
      'https://registry.npmjs.org/%2e%2e/@sinfallas/mcp-proxmox-rest/latest',
      'https://registry.npmjs.org:8443/@sinfallas/mcp-proxmox-rest/latest',
      'https://evil.example.com/@sinfallas/mcp-proxmox-rest/latest',
      'https://registry.npmjs.org/@other/pkg/latest',
      'https://registry.npmjs.org/@sinfallas/mcp-proxmox-rest/latest?foo=1',
      'https://registry.npmjs.org/@sinfallas/mcp-proxmox-rest/latest#section',
    ];
    for (const candidate of blockedUrls) {
      let caught: unknown = null;
      try {
        assertAllowedNpmRegistryUrl(candidate);
      } catch (err) {
        caught = err;
      }
      expect(caught, `Expected SSRF_BLOCKED for ${candidate}`).toBeInstanceOf(ProxmoxSecurityError);
      expect((caught as ProxmoxSecurityError).code).toBe('SSRF_BLOCKED');
      expect((caught as ProxmoxSecurityError).exitCode).toBe(EXIT_GUARDRAIL);
    }

    expect(() =>
      assertAllowedNpmRegistryUrl('https://evil.example.com/@sinfallas/mcp-proxmox-rest/latest')
    ).toThrow(/npm registry allowlist/i);
  });

  it('REQ-081: compares strict SemVer tuples numerically and rejects non-SemVer strings', () => {
    expect(parseSemverTuple('2.10.3')).toEqual([2, 10, 3]);
    expect(parseSemverTuple(' 0.0.1 ')).toEqual([0, 0, 1]);
    expect(parseSemverTuple('latest')).toBeNull();
    expect(parseSemverTuple('2.0')).toBeNull();
    expect(parseSemverTuple('01.2.3')).toBeNull();
    expect(parseSemverTuple('2.0.0-alpha.1')).toBeNull();
    expect(parseSemverTuple('')).toBeNull();

    expect(isNewerSemver('3.0.0', '2.9.9')).toBe(true);
    expect(isNewerSemver('2.10.0', '2.2.0')).toBe(true);
    expect(isNewerSemver('2.0.1', '2.0.0')).toBe(true);
    expect(isNewerSemver('2.0.0', '2.0.0')).toBe(false);
    expect(isNewerSemver('1.9.9', '2.0.0')).toBe(false);
    expect(isNewerSemver('2.0.0', '2.0.1')).toBe(false);
    expect(isNewerSemver('invalid', '2.0.0')).toBe(false);
    expect(isNewerSemver('2.1.0', 'invalid')).toBe(false);
  });
});

describe('REQ-081 & REQ-082: CLI doctor --live update_check behavior', () => {
  it('REQ-081: reports update_available, up_to_date, and works without an inventory configured', async () => {
    const dir = makeTempDir();
    const invPath = writeInventoryFile(dir);
    const env = { PROXMOX_INVENTORY_FILE: invPath, PVE_01_SECRET: 'sec-123' };

    // 1. Newer release available on npmjs
    const ioNewer = makeIo();
    const codeNewer = await runDoctorAsync(['--live'], ioNewer.io, env, {
      clientOptions: OK_PROXMOX_CLIENT,
      docsDnsLookupFn: PUBLIC_DOCS_DNS,
      docsFetchFn: OK_DOCS_FETCH,
      npmDnsLookupFn: PUBLIC_NPM_DNS,
      npmFetchFn: async () =>
        makeStreamResponse(
          JSON.stringify({ name: '@sinfallas/mcp-proxmox-rest', version: '2.1.0' }),
          200
        ),
      currentVersion: '2.0.0',
    });
    expect(codeNewer).toBe(EXIT_SUCCESS);
    const reportNewer = JSON.parse(ioNewer.out()) as {
      status: string;
      version: string;
      docs_reachable: unknown;
      update_check: DoctorUpdateCheck;
    };
    expect(reportNewer.status).toBe('OK');
    expect(reportNewer.version).toBe(PACKAGE_VERSION);
    expect(reportNewer.docs_reachable).toBe(true);
    expect(reportNewer.update_check).toEqual({
      status: 'update_available',
      current_version: '2.0.0',
      latest_version: '2.1.0',
      update_available: true,
      upgrade_command: 'npx -y @sinfallas/mcp-proxmox-rest@latest --version',
    });

    // 2. Up to date (uses default PACKAGE_VERSION when currentVersion omitted)
    const ioCurrent = makeIo();
    const codeCurrent = await runDoctorAsync(['--live'], ioCurrent.io, env, {
      clientOptions: OK_PROXMOX_CLIENT,
      docsDnsLookupFn: PUBLIC_DOCS_DNS,
      docsFetchFn: OK_DOCS_FETCH,
      npmDnsLookupFn: PUBLIC_NPM_DNS,
      npmFetchFn: async () => makeStreamResponse(JSON.stringify({ version: PACKAGE_VERSION }), 200),
    });
    expect(codeCurrent).toBe(EXIT_SUCCESS);
    const reportCurrent = JSON.parse(ioCurrent.out()) as { update_check: DoctorUpdateCheck };
    expect(reportCurrent.update_check).toEqual({
      status: 'up_to_date',
      current_version: PACKAGE_VERSION,
      latest_version: PACKAGE_VERSION,
      update_available: false,
    });

    // 3. Works cleanly without PROXMOX_INVENTORY_FILE (NOT_CONFIGURED)
    const ioNoInv = makeIo();
    const codeNoInv = await runDoctorAsync(
      ['--live'],
      ioNoInv.io,
      {},
      {
        docsDnsLookupFn: PUBLIC_DOCS_DNS,
        docsFetchFn: OK_DOCS_FETCH,
        npmDnsLookupFn: PUBLIC_NPM_DNS,
        npmFetchFn: async () => makeStreamResponse(JSON.stringify({ version: '3.0.0' }), 200),
        currentVersion: '2.0.0',
      }
    );
    expect(codeNoInv).toBe(EXIT_SUCCESS);
    const reportNoInv = JSON.parse(ioNoInv.out()) as {
      status: string;
      inventory_status: string;
      live_probes: unknown[];
      update_check: DoctorUpdateCheck;
    };
    expect(reportNoInv.status).toBe('OK');
    expect(reportNoInv.inventory_status).toBe('NOT_CONFIGURED');
    expect(reportNoInv.live_probes).toEqual([]);
    expect(reportNoInv.update_check.status).toBe('update_available');
    expect(reportNoInv.update_check.latest_version).toBe('3.0.0');

    // 4. Plain `doctor` (without --live) performs zero network calls and still includes `version`
    let nonLiveCalls = 0;
    const ioPlain = makeIo();
    const codePlain = await runDoctorAsync(
      [],
      ioPlain.io,
      {},
      {
        npmDnsLookupFn: async () => {
          nonLiveCalls += 1;
          return [{ address: '104.16.25.34' }];
        },
        npmFetchFn: async () => {
          nonLiveCalls += 1;
          return makeStreamResponse('{"version":"9.9.9"}', 200);
        },
      }
    );
    expect(codePlain).toBe(EXIT_SUCCESS);
    expect(nonLiveCalls).toBe(0);
    const reportPlain = JSON.parse(ioPlain.out()) as Record<string, unknown>;
    expect(reportPlain.version).toBe(PACKAGE_VERSION);
    expect(reportPlain.update_check).toBeUndefined();
  });

  it('REQ-082: skips npm registry lookup with zero egress under --offline or PROXMOX_OFFLINE=true', async () => {
    const dir = makeTempDir();
    const invPath = writeInventoryFile(dir);
    let fetchCalls = 0;
    let dnsCalls = 0;

    const spyOptions = {
      clientOptions: OK_PROXMOX_CLIENT,
      docsDnsLookupFn: async () => {
        dnsCalls += 1;
        return [{ address: '212.224.123.70' }];
      },
      docsFetchFn: async () => {
        fetchCalls += 1;
        return makeStreamResponse('ok', 200);
      },
      npmDnsLookupFn: async () => {
        dnsCalls += 1;
        return [{ address: '104.16.25.34' }];
      },
      npmFetchFn: async () => {
        fetchCalls += 1;
        return makeStreamResponse('{"version":"9.9.9"}', 200);
      },
      currentVersion: '2.0.0',
    };

    const ioFlag = makeIo();
    const codeFlag = await runDoctorAsync(
      ['--live', '--offline'],
      ioFlag.io,
      { PROXMOX_INVENTORY_FILE: invPath, PVE_01_SECRET: 'sec-123' },
      spyOptions
    );
    expect(codeFlag).toBe(EXIT_SUCCESS);
    expect(JSON.parse(ioFlag.out()).update_check).toEqual({
      status: 'skipped_offline',
      current_version: '2.0.0',
      update_available: false,
    });

    const ioEnv = makeIo();
    const codeEnv = await runDoctorAsync(
      ['--live'],
      ioEnv.io,
      { PROXMOX_INVENTORY_FILE: invPath, PVE_01_SECRET: 'sec-123', PROXMOX_OFFLINE: 'true' },
      spyOptions
    );
    expect(codeEnv).toBe(EXIT_SUCCESS);
    expect(JSON.parse(ioEnv.out()).update_check).toEqual({
      status: 'skipped_offline',
      current_version: '2.0.0',
      update_available: false,
    });
    expect(fetchCalls).toBe(0);
    expect(dnsCalls).toBe(0);
  });

  it('REQ-082: degrades gracefully on HTTP errors, malformed metadata, oversized body, SSRF DNS/redirects, and secret-bearing exceptions', async () => {
    const dir = makeTempDir();
    const invPath = writeInventoryFile(dir);
    const env = { PROXMOX_INVENTORY_FILE: invPath, PVE_01_SECRET: 'sec-123' };

    // 1. HTTP 503 -> error, exit code still EXIT_SUCCESS because Proxmox target is OK
    const io503 = makeIo();
    const code503 = await runDoctorAsync(['--live'], io503.io, env, {
      clientOptions: OK_PROXMOX_CLIENT,
      docsDnsLookupFn: PUBLIC_DOCS_DNS,
      docsFetchFn: OK_DOCS_FETCH,
      npmDnsLookupFn: PUBLIC_NPM_DNS,
      npmFetchFn: async () => makeStreamResponse('service unavailable', 503),
    });
    expect(code503).toBe(EXIT_SUCCESS);
    const upd503 = JSON.parse(io503.out()).update_check as DoctorUpdateCheck;
    expect(upd503.status).toBe('error');
    expect(upd503.update_available).toBe(false);
    expect(upd503.error).toContain('HTTP 503');

    // 2. Malformed JSON, non-object JSON, missing version, and non-SemVer version
    for (const badBody of [
      '{broken',
      'null',
      '"2.1.0"',
      '{}',
      '{"version":42}',
      '{"version":"latest"}',
    ]) {
      const ioBad = makeIo();
      const codeBad = await runDoctorAsync(['--live'], ioBad.io, env, {
        clientOptions: OK_PROXMOX_CLIENT,
        docsDnsLookupFn: PUBLIC_DOCS_DNS,
        docsFetchFn: OK_DOCS_FETCH,
        npmDnsLookupFn: PUBLIC_NPM_DNS,
        npmFetchFn: async () => makeStreamResponse(badBody, 200),
      });
      expect(codeBad).toBe(EXIT_SUCCESS);
      const updBad = JSON.parse(ioBad.out()).update_check as DoctorUpdateCheck;
      expect(updBad.status).toBe('error');
      expect(updBad.error).toContain('Invalid npm registry version metadata');
    }

    // 3. Oversized payload (> 64 KiB) aborted by streaming byte cap
    const ioOversized = makeIo();
    const oversizedBody = JSON.stringify({
      version: '2.1.0',
      padding: 'x'.repeat(MAX_NPM_REGISTRY_BYTES + 256),
    });
    const codeOversized = await runDoctorAsync(['--live'], ioOversized.io, env, {
      clientOptions: OK_PROXMOX_CLIENT,
      docsDnsLookupFn: PUBLIC_DOCS_DNS,
      docsFetchFn: OK_DOCS_FETCH,
      npmDnsLookupFn: PUBLIC_NPM_DNS,
      npmFetchFn: async () => makeStreamResponse(oversizedBody, 200),
    });
    expect(codeOversized).toBe(EXIT_SUCCESS);
    expect(JSON.parse(ioOversized.out()).update_check.status).toBe('error');

    // 4. DNS rebinding to private IP blocked before fetchFn executes
    let fetchCalledOnPrivateDns = 0;
    const ioPrivateDns = makeIo();
    const codePrivateDns = await runDoctorAsync(['--live'], ioPrivateDns.io, env, {
      clientOptions: OK_PROXMOX_CLIENT,
      docsDnsLookupFn: PUBLIC_DOCS_DNS,
      docsFetchFn: OK_DOCS_FETCH,
      npmDnsLookupFn: async () => [{ address: '127.0.0.1' }],
      npmFetchFn: async () => {
        fetchCalledOnPrivateDns += 1;
        return makeStreamResponse('{"version":"9.9.9"}', 200);
      },
    });
    expect(codePrivateDns).toBe(EXIT_SUCCESS);
    expect(fetchCalledOnPrivateDns).toBe(0);
    const updPrivateDns = JSON.parse(ioPrivateDns.out()).update_check as DoctorUpdateCheck;
    expect(updPrivateDns.status).toBe('error');
    expect(updPrivateDns.error).toMatch(/blocked non-public IP/i);

    // 5. Cross-origin 302 redirect blocked by assertAllowedNpmRegistryUrl
    let redirectHops = 0;
    const ioBadRedirect = makeIo();
    const codeBadRedirect = await runDoctorAsync(['--live'], ioBadRedirect.io, env, {
      clientOptions: OK_PROXMOX_CLIENT,
      docsDnsLookupFn: PUBLIC_DOCS_DNS,
      docsFetchFn: OK_DOCS_FETCH,
      npmDnsLookupFn: PUBLIC_NPM_DNS,
      npmFetchFn: async () => {
        redirectHops += 1;
        return makeStreamResponse('', 302, { location: 'https://evil.example.com/latest' });
      },
    });
    expect(codeBadRedirect).toBe(EXIT_SUCCESS);
    expect(redirectHops).toBe(1);
    const updBadRedirect = JSON.parse(ioBadRedirect.out()).update_check as DoctorUpdateCheck;
    expect(updBadRedirect.status).toBe('error');
    expect(updBadRedirect.error).toMatch(/npm registry allowlist/i);

    // 6. Same-URL allowlisted 302 redirect succeeds within 1 hop
    let allowedHops = 0;
    const ioGoodRedirect = makeIo();
    const codeGoodRedirect = await runDoctorAsync(['--live'], ioGoodRedirect.io, env, {
      clientOptions: OK_PROXMOX_CLIENT,
      docsDnsLookupFn: PUBLIC_DOCS_DNS,
      docsFetchFn: OK_DOCS_FETCH,
      npmDnsLookupFn: PUBLIC_NPM_DNS,
      npmFetchFn: async () => {
        allowedHops += 1;
        if (allowedHops === 1) {
          return makeStreamResponse('', 302, { location: NPM_PACKAGE_LATEST_URL });
        }
        return makeStreamResponse('{"version":"2.2.0"}', 200);
      },
      currentVersion: '2.0.0',
    });
    expect(codeGoodRedirect).toBe(EXIT_SUCCESS);
    expect(allowedHops).toBe(2);
    expect(JSON.parse(ioGoodRedirect.out()).update_check.status).toBe('update_available');

    // 7. Thrown Error containing a secret is redacted and capped <= 200 chars, and non-Error rejections degrade cleanly
    const ioSecretErr = makeIo();
    const codeSecretErr = await runDoctorAsync(['--live'], ioSecretErr.io, env, {
      clientOptions: OK_PROXMOX_CLIENT,
      docsDnsLookupFn: PUBLIC_DOCS_DNS,
      docsFetchFn: OK_DOCS_FETCH,
      npmDnsLookupFn: PUBLIC_NPM_DNS,
      npmFetchFn: async () => {
        throw new Error(`registry boom Bearer super_secret_token_xyz_12345 ${'a'.repeat(300)}`);
      },
    });
    expect(codeSecretErr).toBe(EXIT_SUCCESS);
    const updSecretErr = JSON.parse(ioSecretErr.out()).update_check as DoctorUpdateCheck;
    expect(updSecretErr.status).toBe('error');
    expect(updSecretErr.error).not.toContain('super_secret_token_xyz_12345');
    expect(updSecretErr.error!.length).toBeLessThanOrEqual(200);

    const ioNonErr = makeIo();
    const codeNonErr = await runDoctorAsync(['--live'], ioNonErr.io, env, {
      clientOptions: OK_PROXMOX_CLIENT,
      docsDnsLookupFn: PUBLIC_DOCS_DNS,
      docsFetchFn: OK_DOCS_FETCH,
      npmDnsLookupFn: PUBLIC_NPM_DNS,
      npmFetchFn: () => Reflect.apply(Promise.reject, Promise, ['raw-string-npm-failure']),
    });
    expect(codeNonErr).toBe(EXIT_SUCCESS);
    const updNonErr = JSON.parse(ioNonErr.out()).update_check as DoctorUpdateCheck;
    expect(updNonErr.status).toBe('error');
    expect(updNonErr.error).toContain('raw-string-npm-failure');

    // 8. Proxmox target unreachable preserves EXIT_TRANSPORT even when npm check succeeds
    const ioDegraded = makeIo();
    const codeDegraded = await runDoctorAsync(['--live'], ioDegraded.io, env, {
      clientOptions: {
        fetchFn: async () => ({ status: 503, ok: false, text: async () => 'pve down' }),
      },
      docsDnsLookupFn: PUBLIC_DOCS_DNS,
      docsFetchFn: OK_DOCS_FETCH,
      npmDnsLookupFn: PUBLIC_NPM_DNS,
      npmFetchFn: async () => makeStreamResponse(JSON.stringify({ version: PACKAGE_VERSION }), 200),
    });
    expect(codeDegraded).toBe(EXIT_TRANSPORT);
    const repDegraded = JSON.parse(ioDegraded.out()) as {
      status: string;
      update_check: DoctorUpdateCheck;
    };
    expect(repDegraded.status).toBe('DEGRADED');
    expect(repDegraded.update_check.status).toBe('up_to_date');

    // 9. Broken inventory still fails closed with EXIT_GUARDRAIL and skips npm check
    let brokenInvCalls = 0;
    const ioBroken = makeIo();
    const codeBroken = await runDoctorAsync(
      ['--live'],
      ioBroken.io,
      { PROXMOX_INVENTORY_FILE: path.join(dir, 'missing.yaml') },
      {
        npmDnsLookupFn: async () => {
          brokenInvCalls += 1;
          return [{ address: '104.16.25.34' }];
        },
        npmFetchFn: async () => {
          brokenInvCalls += 1;
          return makeStreamResponse('{"version":"9.9.9"}', 200);
        },
      }
    );
    expect(codeBroken).toBe(EXIT_GUARDRAIL);
    expect(brokenInvCalls).toBe(0);
  });
});
