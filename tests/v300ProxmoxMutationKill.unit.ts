// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Targeted mutation-killing unit suite for Stryker proxmox shard (REQ-120):
// upidPoller.ts, safeMode.ts, firewallRuleRollback.ts, planStore.ts, restClient.ts, semaphore/client.ts.

import { execFileSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as https from 'node:https';
import type { AddressInfo } from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { FleetTarget } from '../src/config/inventory.js';
import { TargetCircuitBreaker } from '../src/proxmox/circuitBreaker.js';
import {
  executeFirewallRulePostRollback,
  extractValidRuleDigest,
  isFallbackEligibleAction,
  isFirewallRuleItemPut,
  isFirewallRulesPost,
} from '../src/proxmox/firewallRuleRollback.js';
import { generateIndependentApprovalCode, PlanStore } from '../src/proxmox/planStore.js';
import { ProxmoxRestClient } from '../src/proxmox/restClient.js';
import {
  assertSafeMutationEndpoint,
  createSignedRemediationPlan,
  executeSafeModePlan,
} from '../src/proxmox/safeMode.js';
import {
  extractNodeFromUpid,
  pollUpidTask,
  resolveTaskTimeoutMs,
} from '../src/proxmox/upidPoller.js';
import { ProxmoxSecurityError } from '../src/security/errors.js';
import { SemaphoreRestClient } from '../src/semaphore/client.js';

const TEMP_DIRS: string[] = [];
const SECRET_32 = 'FAKE_TEST_ONLY_SIGNING_SECRET_0123456789ABCDEF';

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  TEMP_DIRS.push(dir);
  return dir;
}

function captureSecErr(fn: () => unknown): ProxmoxSecurityError {
  try {
    fn();
  } catch (err) {
    if (err instanceof ProxmoxSecurityError) {
      return err;
    }
    throw err;
  }
  throw new Error('Expected ProxmoxSecurityError');
}

function createSelfSignedLocalTls(dir: string): {
  readonly caPath: string;
  readonly keyPem: string;
  readonly certPem: string;
  readonly fingerprintSha256: string;
} {
  const caKey = path.join(dir, 'ca.key');
  const caCert = path.join(dir, 'ca.pem');
  const srvKey = path.join(dir, 'srv.key');
  const srvCsr = path.join(dir, 'srv.csr');
  const srvCert = path.join(dir, 'srv.pem');
  const extFile = path.join(dir, 'ext.cnf');
  fs.writeFileSync(
    extFile,
    'subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\n'
  );
  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-days',
      '1',
      '-subj',
      '/CN=mcp-test-ca',
      '-keyout',
      caKey,
      '-out',
      caCert,
    ],
    { stdio: 'ignore' }
  );
  execFileSync(
    'openssl',
    [
      'req',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-subj',
      '/CN=localhost',
      '-keyout',
      srvKey,
      '-out',
      srvCsr,
    ],
    { stdio: 'ignore' }
  );
  execFileSync(
    'openssl',
    [
      'x509',
      '-req',
      '-in',
      srvCsr,
      '-CA',
      caCert,
      '-CAkey',
      caKey,
      '-CAcreateserial',
      '-out',
      srvCert,
      '-days',
      '1',
      '-extfile',
      extFile,
    ],
    { stdio: 'ignore' }
  );
  fs.chmodSync(caCert, 0o600);
  const certPem = fs.readFileSync(srvCert, 'utf8');
  const x509 = new crypto.X509Certificate(certPem);
  return {
    caPath: caCert,
    keyPem: fs.readFileSync(srvKey, 'utf8'),
    certPem,
    fingerprintSha256: x509.fingerprint256,
  };
}

afterEach(() => {
  while (TEMP_DIRS.length > 0) {
    const dir = TEMP_DIRS.pop();
    if (dir !== undefined) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('REQ-120 Proxmox Shard Mutation Kill Suite', () => {
  it('kills upidPoller.ts, safeMode.ts, firewallRuleRollback.ts & planStore.ts survived mutants', async () => {
    // 1. upidPoller.ts
    expect(extractNodeFromUpid('  UPID:pve-01:1:1:1:qmclone:100:root@pam:  ')).toBe('pve-01');
    expect(extractNodeFromUpid('UPID::1:1:1:qmclone:100:root@pam:')).toBeNull();
    expect(resolveTaskTimeoutMs('  240000  ')).toBe(240_000);
    expect(captureSecErr(() => resolveTaskTimeoutMs('0'))).toMatchObject({
      code: 'INVALID_CONFIG',
      message: expect.stringContaining('Invalid PROXMOX_TASK_TIMEOUT_MS'),
    });
    expect(captureSecErr(() => resolveTaskTimeoutMs('100ms')).code).toBe('INVALID_CONFIG');
    expect(captureSecErr(() => resolveTaskTimeoutMs('x100')).code).toBe('INVALID_CONFIG');

    const baseTarget: FleetTarget = {
      id: 'pve-mk',
      name: 'PVE MK',
      kind: 'pve',
      host: 'https://pve.corp.local',
      port: 8006,
      tokenId: 'a@pve!t',
      tokenSecretEnv: 'TOK',
      allowWrites: true,
      tags: [],
    };
    const upid = 'UPID:pve1:0001:0001:0001:qmclone:100:root@pam:';

    // Failing task with 5 logs -> tail joins last 3 with ' | '
    const failLogsClient = new ProxmoxRestClient(baseTarget, 'tok', {
      fetchFn: async (url) => {
        if (url.endsWith('/status')) {
          return {
            ok: true,
            status: 200,
            text: async () =>
              JSON.stringify({ data: { status: 'stopped', exitstatus: 'ERR_DISK' } }),
          };
        }
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              data: [{ t: 'L1' }, { t: 'L2' }, { t: 'L3' }, { t: 'L4' }, { t: 'L5' }],
            }),
        };
      },
    });
    const failErr = await pollUpidTask(failLogsClient, 'pve1', upid, {
      sleepFn: async () => undefined,
    }).catch((e: unknown) => e);
    expect(failErr).toBeInstanceOf(ProxmoxSecurityError);
    expect((failErr as Error).message).toContain('[logs: L3 | L4 | L5]');
    expect((failErr as Error).message).not.toContain('L1');

    // Failing task with non-array logs -> no '[logs:' suffix
    const emptyLogsClient = new ProxmoxRestClient(baseTarget, 'tok', {
      fetchFn: async (url) => ({
        ok: true,
        status: 200,
        text: async () =>
          JSON.stringify({
            data: url.endsWith('/status') ? { status: 'stopped', exitstatus: 'FAIL' } : null,
          }),
      }),
    });
    const emptyErr = await pollUpidTask(emptyLogsClient, 'pve1', upid, {
      sleepFn: async () => undefined,
    }).catch((e: unknown) => e);
    expect((emptyErr as Error).message).not.toContain('[logs:');

    // Warning exitstatus & long dynamic maxPolls (> 60 polls)
    const warnClient = new ProxmoxRestClient(baseTarget, 'tok', {
      fetchFn: async () => ({
        ok: true,
        status: 200,
        text: async () =>
          JSON.stringify({ data: { status: 'stopped', exitstatus: '  WARNINGS: 2  ' } }),
      }),
    });
    const warnRes = await pollUpidTask(warnClient, 'pve1', upid, {
      sleepFn: async () => undefined,
    });
    expect(warnRes.outcome).toBe('warnings');
    expect(warnRes.warnings[0]).toContain('WARNINGS: 2');

    let runningCalls = 0;
    const longPollClient = new ProxmoxRestClient(baseTarget, 'tok', {
      fetchFn: async () => {
        runningCalls += 1;
        const done = runningCalls >= 65;
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              data: done ? { status: 'stopped', exitstatus: 'OK' } : { status: 'running' },
            }),
        };
      },
    });
    let fakeNow = 0;
    const longRes = await pollUpidTask(longPollClient, 'pve1', upid, {
      timeoutMs: 600_000,
      nowMs: () => fakeNow,
      sleepFn: async () => {
        fakeNow += 100;
      },
    });
    expect(longRes.outcome).toBe('ok');
    expect(runningCalls).toBe(66);

    // Exact timeout boundary: elapsed === timeoutMs -> times out!
    let boundaryNow = 0;
    const stallClient = new ProxmoxRestClient(baseTarget, 'tok', {
      fetchFn: async () => {
        boundaryNow += 1000;
        return {
          ok: true,
          status: 200,
          text: async () => JSON.stringify({ data: { status: 'running' } }),
        };
      },
    });
    await expect(
      pollUpidTask(stallClient, 'pve1', upid, {
        timeoutMs: 1000,
        nowMs: () => boundaryNow,
        sleepFn: async () => undefined,
      })
    ).rejects.toMatchObject({ code: 'UPID_TIMEOUT' });

    // 2. safeMode.ts: short signing secret, canonical key ordering (compareCodepoint), code-only missing code
    expect(
      captureSecErr(() =>
        createSignedRemediationPlan(
          {
            targetId: 'pve1',
            action: 'act',
            resourceId: 'res',
            findingIds: [],
            tags: [],
          },
          'short-secret',
          1000
        )
      )
    ).toMatchObject({ code: 'INVALID_CONFIG', message: expect.stringContaining('at least 32') });

    const pOrderA = createSignedRemediationPlan(
      {
        targetId: 'pve1',
        action: 'act',
        resourceId: 'res',
        findingIds: [],
        tags: [],
        method: 'PUT',
        endpoint: '/api2/json/cluster/firewall/options',
        body: { z: 1, a: 2, m: 3 },
      },
      SECRET_32,
      1000
    );
    const pOrderB = createSignedRemediationPlan(
      {
        targetId: 'pve1',
        action: 'act',
        resourceId: 'res',
        findingIds: [],
        tags: [],
        method: 'PUT',
        endpoint: '/api2/json/cluster/firewall/options',
        body: { a: 2, m: 3, z: 1 },
      },
      SECRET_32,
      1000
    );
    expect(pOrderA.bodySha256).toBe(pOrderB.bodySha256);

    await expect(
      executeSafeModePlan(
        pOrderA,
        SECRET_32,
        { approvalMode: 'code-only', nowMs: 1000 },
        {
          takePreSnapshot: async () => 'snap-1',
          applyMutation: async () => ({}),
          verifyPostFix: async () => true,
          rollback: async () => undefined,
        }
      )
    ).rejects.toMatchObject({ code: 'PERMISSION_DENIED' });

    expect(captureSecErr(() => assertSafeMutationEndpoint('invalid/access/acl')).code).toBe(
      'INVALID_CONFIG'
    );
    expect(captureSecErr(() => assertSafeMutationEndpoint('/api2/json/access/acl')).code).toBe(
      'PERMISSION_DENIED'
    );

    // 3. firewallRuleRollback.ts: guards, case sensitivity, canonical key sorting, pos=1, digest & non-integer pos
    expect(isFirewallRulesPost('PUT', '/api2/json/cluster/firewall/rules')).toBe(false);
    expect(isFirewallRulesPost('POST', '/api2/json/cluster/firewall/rules')).toBe(true);
    expect(isFirewallRuleItemPut('POST', '/api2/json/cluster/firewall/rules/0')).toBe(false);
    expect(isFirewallRuleItemPut('PUT', '/api2/json/cluster/firewall/options')).toBe(false);
    expect(isFirewallRuleItemPut('PUT', '/api2/json/cluster/firewall/rules/0')).toBe(true);
    expect(
      isFallbackEligibleAction({
        method: 'POST',
        endpoint: '/api2/json/cluster/firewall/options',
        body: {},
      })
    ).toBe(false);
    expect(
      isFallbackEligibleAction({
        method: 'PUT',
        endpoint: '/api2/json/cluster/firewall/options',
        body: {},
      })
    ).toBe(true);

    const runPostRb = async (
      previousRules: readonly Record<string, unknown>[],
      afterRules: readonly Record<string, unknown>[],
      mutationBody: Record<string, unknown>
    ): Promise<boolean> => {
      let deleted = false;
      const client = new ProxmoxRestClient(baseTarget, 'tok', {
        fetchFn: async (_u, init) => {
          if (init.method === 'DELETE') {
            deleted = true;
            return { ok: true, status: 200, text: async () => JSON.stringify({ data: null }) };
          }
          return {
            ok: true,
            status: 200,
            text: async () => JSON.stringify({ data: deleted ? previousRules : afterRules }),
          };
        },
      });
      return executeFirewallRulePostRollback({
        client,
        endpoint: '/api2/json/cluster/firewall/rules',
        previousRules,
        mutationBody,
      });
    };

    const beforeRules = [
      {
        pos: 0,
        comment: 'KeepMe',
        proto: 'TCP',
        dport: ' 80 ',
        enable: true,
        digest: '1'.repeat(40),
      },
      { pos: 1, comment: 'Second', proto: 'UDP', dport: '53', enable: 1, digest: '2'.repeat(40) },
    ];
    // Insert at pos=1 (with body.pos=1) -> kills [0, body.pos] NoCoverage + key-order compareCodepoint!
    const afterAtPos1 = [
      {
        digest: '9'.repeat(40),
        pos: 0,
        enable: true,
        dport: '80',
        proto: 'tcp',
        comment: 'KeepMe',
      },
      {
        pos: 1,
        type: 'in',
        action: 'ACCEPT',
        proto: 'tcp',
        dport: '443',
        comment: 'NewRule',
        digest: '3'.repeat(40),
      },
      { pos: 2, proto: 'udp', dport: '53', comment: 'Second', enable: 1, digest: '4'.repeat(40) },
    ];
    expect(
      await runPostRb(beforeRules, afterAtPos1, {
        pos: 1,
        type: 'IN',
        action: 'accept',
        proto: 'TCP',
        dport: ' 443 ',
        comment: 'NewRule',
        extraUndef: undefined,
      })
    ).toBe(true);

    // Case-sensitive comment mismatch returns false
    expect(
      await runPostRb(beforeRules, afterAtPos1, {
        pos: 1,
        type: 'in',
        action: 'ACCEPT',
        proto: 'tcp',
        dport: '443',
        comment: 'newrule',
      })
    ).toBe(false);

    // Non-matching remaining rule (kills actual.some mutant!)
    const corruptedAfter = [
      { pos: 0, type: 'in', action: 'ACCEPT', proto: 'tcp', dport: '443', comment: 'NewRule' },
      { pos: 1, comment: 'KeepMe', proto: 'tcp', dport: '80', enable: true },
      { pos: 2, comment: 'MODIFIED_SECOND', proto: 'udp', dport: '53', enable: 1 },
    ];
    expect(
      await runPostRb(beforeRules, corruptedAfter, {
        type: 'in',
        action: 'ACCEPT',
        proto: 'tcp',
        dport: '443',
        comment: 'NewRule',
      })
    ).toBe(false);

    // Invalid body.pos (float / negative) returns false
    expect(await runPostRb(beforeRules, afterAtPos1, { pos: 1.5, dport: '443' })).toBe(false);
    expect(await runPostRb(beforeRules, afterAtPos1, { pos: -1, dport: '443' })).toBe(false);
    expect(extractValidRuleDigest({ digest: `  ${'a'.repeat(40)}  ` })).toBe('a'.repeat(40));
    expect(extractValidRuleDigest({ digest: 12345 })).toBeUndefined();

    // 4. planStore.ts: principalId/domain binding, 3-attempt lockout, exact capacity & Base32 format
    for (let i = 0; i < 20; i += 1) {
      const code = generateIndependentApprovalCode();
      expect(code).toMatch(
        /^[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{2}$/
      );
      expect(code).toHaveLength(32);
    }

    const store = new PlanStore(2);
    const r1 = store.put(pOrderA, SECRET_32, 1000, {
      domain: 'provision',
      principalId: 'alice',
    });
    const p2 = createSignedRemediationPlan(
      { targetId: 'pve2', action: 'a2', resourceId: 'r2', findingIds: [], tags: [] },
      SECRET_32,
      1000
    );
    const r2 = store.put(p2, SECRET_32, 1000);
    // Capacity 2 holds both r1 and r2 without evicting r1; peek enforces principal binding fail-closed!
    expect(store.peek(pOrderA.planId, 1000)).toBeNull();
    expect(
      store.peek(pOrderA.planId, 1000, { principalId: 'alice', domain: 'provision' })?.planId
    ).toBe(pOrderA.planId);
    expect(store.peek(r2.planId, 1000)?.planId).toBe(r2.planId);

    // Wrong principal, missing principal, and wrong domain ALL fail closed
    expect(
      captureSecErr(() =>
        store.consume({
          planId: pOrderA.planId,
          signingSecret: SECRET_32,
          nowMs: 1000,
          requireCode: true,
          approvalCode: r1.approvalCode,
          domain: 'provision',
          principalId: 'bob',
        })
      ).code
    ).toBe('PERMISSION_DENIED');
    expect(
      captureSecErr(() =>
        store.consume({
          planId: pOrderA.planId,
          signingSecret: SECRET_32,
          nowMs: 1000,
          requireCode: true,
          approvalCode: r1.approvalCode,
          domain: 'provision',
        })
      ).code
    ).toBe('PERMISSION_DENIED');
    expect(
      captureSecErr(() =>
        store.consume({
          planId: pOrderA.planId,
          signingSecret: SECRET_32,
          nowMs: 1000,
          requireCode: true,
          approvalCode: r1.approvalCode,
          domain: 'remediation',
          principalId: 'alice',
        })
      ).code
    ).toBe('PERMISSION_DENIED');

    // Default domain='remediation' consumes cleanly
    expect(
      store.consume({
        planId: r2.planId,
        signingSecret: SECRET_32,
        nowMs: 1000,
        requireCode: true,
        approvalCode: r2.approvalCode,
        domain: 'remediation',
      }).planId
    ).toBe(r2.planId);

    // 3 wrong approval attempts lock out and delete plan
    for (let attempt = 0; attempt < 3; attempt += 1) {
      expect(
        captureSecErr(() =>
          store.consume({
            planId: pOrderA.planId,
            signingSecret: SECRET_32,
            nowMs: 1000,
            requireCode: true,
            approvalCode: 'AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AA',
            domain: 'provision',
            principalId: 'alice',
          })
        ).code
      ).toBe('PERMISSION_DENIED');
    }
    expect(
      store.peek(pOrderA.planId, 1000, { principalId: 'alice', domain: 'provision' })
    ).toBeNull();

    // Extra planStore.ts kills: single-key PutPlanOptions, lowercase/space approval code, expired pruning vs live preservation
    const store2 = new PlanStore(2);
    const bodyOnlyPlan = createSignedRemediationPlan(
      {
        targetId: 'pve1',
        action: 'b1',
        resourceId: 'r1',
        findingIds: [],
        tags: [],
        ttlSeconds: 10,
      },
      SECRET_32,
      1000
    );
    const rb1 = store2.put(bodyOnlyPlan, SECRET_32, 1000, { plannedBody: { enable: 1 } });
    expect(store2.peekBody(bodyOnlyPlan.planId, 1000)).toEqual({ enable: 1 });
    const domOnlyPlan = createSignedRemediationPlan(
      {
        targetId: 'pve1',
        action: 'b2',
        resourceId: 'r2',
        findingIds: [],
        tags: [],
        ttlSeconds: 300,
      },
      SECRET_32,
      1000
    );
    store2.put(domOnlyPlan, SECRET_32, 1000, { domain: 'provision' });
    const prinOnlyPlan = createSignedRemediationPlan(
      {
        targetId: 'pve1',
        action: 'b3',
        resourceId: 'r3',
        findingIds: [],
        tags: [],
        ttlSeconds: 300,
      },
      SECRET_32,
      20_000
    );
    // At nowMs=20_000, bodyOnlyPlan (expiresAtMs=11_000) is pruned -> domOnlyPlan MUST survive!
    const rb3 = store2.put(prinOnlyPlan, SECRET_32, 20_000, { principalId: 'carol' });
    expect(store2.size()).toBe(2);
    expect(store2.peek(domOnlyPlan.planId, 20_000, { domain: 'provision' })?.planId).toBe(
      domOnlyPlan.planId
    );
    // Lowercase + spaces approval code normalizes to uppercase and consumes cleanly (kills toLowerCase mutant)
    expect(
      store2.consume({
        planId: prinOnlyPlan.planId,
        signingSecret: SECRET_32,
        nowMs: 20_000,
        requireCode: true,
        approvalCode: rb3.approvalCode.toLowerCase().replaceAll('-', ' '),
        principalId: 'carol',
      }).planId
    ).toBe(prinOnlyPlan.planId);
    expect(rb1.approvalCode).toHaveLength(32);
  });

  it('kills restClient.ts & semaphore/client.ts survived + NoCoverage mutants over real local TLS', async () => {
    const dir = makeTempDir('mcp-tls-mk-');
    const tls = createSelfSignedLocalTls(dir);

    const server = https.createServer({ key: tls.keyPem, cert: tls.certPem }, (req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      if (req.url === '/api2/json/version') {
        res.end(JSON.stringify({ data: { version: '8.3.0' } }));
        return;
      }
      if (req.url === '/sub/api/project/1/templates') {
        res.end(JSON.stringify([{ id: 10, name: 'hardening', playbook: 'h.yml' }]));
        return;
      }
      res.end(JSON.stringify({ data: [] }));
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address() as AddressInfo;

    try {
      // 1. restClient.ts: real TLS private CA + pinned IP + allowedHosts + TOFU fingerprint match & mismatch
      const caTarget: FleetTarget = {
        id: 'pve-ca',
        name: 'PVE CA',
        kind: 'pve',
        host: 'https://localhost',
        port,
        tokenId: 'a@pve!t',
        tokenSecretEnv: 'TOK',
        allowWrites: false,
        tags: [],
        tlsCaFile: tls.caPath,
      };
      const caClient = new ProxmoxRestClient(caTarget, 'tok', {
        urlPolicy: { allowedHosts: ['localhost'], allowedCidrs: ['127.0.0.1/32'] },
        dnsLookupFn: async () => [{ address: '127.0.0.1' }],
      });
      const ver = (await caClient.getJson('/api2/json/version')) as { data: { version: string } };
      expect(ver.data.version).toBe('8.3.0');
      await caClient.close();

      // TOFU fingerprint pinning (match passes, mismatch fails!)
      const pinTarget: FleetTarget = {
        id: 'pve-pin',
        name: 'PVE Pin',
        kind: 'pve',
        host: 'https://127.0.0.1',
        port,
        tokenId: 'a@pve!t',
        tokenSecretEnv: 'TOK',
        allowWrites: false,
        tags: [],
        tlsFingerprintSha256: tls.fingerprintSha256,
      };
      const pinClient = new ProxmoxRestClient(pinTarget, 'tok');
      expect(
        ((await pinClient.getJson('/api2/json/version')) as { data: { version: string } }).data
          .version
      ).toBe('8.3.0');
      await pinClient.close();

      const badPinClient = new ProxmoxRestClient(
        { ...pinTarget, tlsFingerprintSha256: 'AA:'.repeat(31) + 'AA' },
        'tok'
      );
      await expect(badPinClient.getJson('/api2/json/version')).rejects.toThrow();
      await badPinClient.close();

      // Whitespace tlsCaFile treated as unset -> rejects untrusted self-signed cert
      const noCaClient = new ProxmoxRestClient({ ...caTarget, tlsCaFile: '   ' }, 'tok');
      await expect(noCaClient.getJson('/api2/json/version')).rejects.toThrow();
      await noCaClient.close();

      // Empty allowedHosts array falls through without breaking; timeoutMs aborts with 'Request timed out'
      let sawTimeoutReason = '';
      const timeoutClient = new ProxmoxRestClient(caTarget, 'tok', {
        timeoutMs: 20,
        urlPolicy: { allowedHosts: [] },
        fetchFn: (_u, init) =>
          new Promise((_res, rej) => {
            init.signal.addEventListener('abort', () => {
              sawTimeoutReason = String((init.signal.reason as Error | undefined)?.message ?? '');
              rej(new Error('aborted'));
            });
          }),
      });
      await expect(timeoutClient.getJson('/api2/json/version')).rejects.toThrow();
      expect(sawTimeoutReason).toBe('Request timed out');

      // Extra restClient.ts kills: unresolvable hostname ONLY succeeds via buildPinnedLookup(127.0.0.1), getText headers/maxBytes/no-breaker-trip, CIDR/host allowlist guards & closed port error
      const unresolvableTarget: FleetTarget = {
        id: 'pve-pinned-dns',
        name: 'PVE Pinned DNS',
        kind: 'pve',
        host: 'https://unresolvable.proxmox.invalid',
        port,
        tokenId: 'a@pve!t',
        tokenSecretEnv: 'TOK',
        allowWrites: false,
        tags: [],
        tlsFingerprintSha256: tls.fingerprintSha256,
      };
      const pinnedDnsClient = new ProxmoxRestClient(unresolvableTarget, 'tok', {
        urlPolicy: {
          allowedHosts: ['unresolvable.proxmox.invalid'],
          allowedCidrs: ['127.0.0.1/32'],
        },
        dnsLookupFn: async () => [{ address: '127.0.0.1' }],
      });
      const pinnedVer = (await pinnedDnsClient.getJson('/api2/json/version')) as {
        data: { version: string };
      };
      expect(pinnedVer.data.version).toBe('8.3.0');
      await pinnedDnsClient.close();

      // Closed port with pinned TLS fails cleanly with TRANSPORT_ERROR (kills onConnect err branch)
      const closedPortClient = new ProxmoxRestClient({ ...pinTarget, port: 59_998 }, 'tok', {
        timeoutMs: 200,
      });
      await expect(closedPortClient.getJson('/api2/json/version')).rejects.toMatchObject({
        code: 'TRANSPORT_ERROR',
      });
      await closedPortClient.close();

      // getText headers contract, exact maxBytes pass vs maxBytes+1 RESPONSE_TOO_LARGE without tripping breaker
      let seenTextInit:
        { method?: string; redirect?: string; headers?: Record<string, string> } | undefined;
      let textPayload = '12345';
      const textClient = new ProxmoxRestClient(caTarget, 'tok', {
        circuitBreaker: new TargetCircuitBreaker('pve-ca', {
          failureThreshold: 1,
          cooldownMs: 60_000,
        }),
        fetchFn: async (_u, init) => {
          seenTextInit = init;
          return { ok: true, status: 200, text: async () => textPayload };
        },
      });
      expect(await textClient.getText('/pve-docs/api-viewer/apidoc.js', 5)).toBe('12345');
      expect(seenTextInit?.method).toBe('GET');
      expect(seenTextInit?.redirect).toBe('error');
      expect(seenTextInit?.headers?.Accept).toBe('text/javascript, text/plain, */*');
      expect(seenTextInit?.headers?.['Accept-Encoding']).toBe('gzip');

      textPayload = '123456';
      await expect(textClient.getText('/pve-docs/api-viewer/apidoc.js', 5)).rejects.toMatchObject({
        code: 'RESPONSE_TOO_LARGE',
      });
      // Breaker MUST still be closed after RESPONSE_TOO_LARGE!
      textPayload = '12345';
      expect(await textClient.getText('/pve-docs/api-viewer/apidoc.js', 5)).toBe('12345');

      // hasAllowedCidrs / hasAllowedHosts guards
      const cidrBlockRest = new ProxmoxRestClient(caTarget, 'tok', {
        urlPolicy: { allowedHosts: ['localhost'], allowedCidrs: ['10.0.0.0/8'] },
        dnsLookupFn: async () => [{ address: '192.168.1.9' }],
        fetchFn: async () => ({ ok: true, status: 200, text: async () => '{"data":{}}' }),
      });
      await expect(cidrBlockRest.getJson('/api2/json/version')).rejects.toMatchObject({
        code: 'SSRF_BLOCKED',
      });

      const emptyCidrRest = new ProxmoxRestClient(caTarget, 'tok', {
        urlPolicy: { allowedCidrs: [] },
        dnsLookupFn: async () => [{ address: '192.168.1.9' }],
        fetchFn: async () => ({ ok: true, status: 200, text: async () => '{"data":{"ok":1}}' }),
      });
      expect(await emptyCidrRest.getJson('/api2/json/version')).toEqual({ data: { ok: 1 } });

      const hostBlockedRest = new ProxmoxRestClient(caTarget, 'tok', {
        urlPolicy: { allowedHosts: ['other.corp.local'], allowedCidrs: ['127.0.0.1/32'] },
        fetchFn: async () => ({ ok: true, status: 200, text: async () => '{"data":{}}' }),
      });
      await expect(hostBlockedRest.getJson('/api2/json/version')).rejects.toMatchObject({
        code: 'SSRF_BLOCKED',
      });

      // 2. semaphore/client.ts: real TLS CA + trailing slashes + non-JSON + bad task IDs + exact 15m freshness + CIDR block + timeout
      const semCaClient = new SemaphoreRestClient({
        baseUrl: `https://localhost:${port}/sub///`,
        apiToken: 'FAKE_SEM_TOK',
        projectId: 1,
        allowedTemplateIds: [10],
        tlsCaFile: tls.caPath,
      });
      const tpls = await semCaClient.listAllowlistedTemplates();
      expect(tpls).toHaveLength(1);
      await semCaClient.close();

      const semNoCaClient = new SemaphoreRestClient({
        baseUrl: `https://localhost:${port}/sub`,
        apiToken: 'FAKE_SEM_TOK',
        projectId: 1,
        allowedTemplateIds: [10],
        tlsCaFile: '   ',
      });
      await expect(semNoCaClient.listAllowlistedTemplates()).rejects.toMatchObject({
        code: 'TRANSPORT_ERROR',
      });
      await semNoCaClient.close();

      // Non-JSON response body truncated to <= 200 chars + TRANSPORT_ERROR
      const nonJsonSem = new SemaphoreRestClient({
        baseUrl: 'https://sem.corp.local',
        apiToken: 'FAKE_SEM_TOK',
        projectId: 1,
        allowedTemplateIds: [10],
        fetchFn: async () => ({ ok: true, status: 200, text: async () => 'BAD'.repeat(120) }),
      });
      const nonJsonErr = await nonJsonSem.listAllowlistedTemplates().catch((e: unknown) => e);
      expect(nonJsonErr).toMatchObject({ code: 'TRANSPORT_ERROR' });
      expect((nonJsonErr as Error).message.length).toBeLessThan(260);

      // Invalid dry_run_task_id (0, -1, 1.5), missing timestamps, non-dry-run & exact 15m freshness boundary
      const baseNow = 1_700_000_000_000;
      let taskResp: Record<string, unknown> = {
        id: 50,
        template_id: 10,
        status: 'success',
        dry_run: true,
        end: `  ${new Date(baseNow - 15 * 60_000).toISOString()}  `,
      };
      const semRuleClient = new SemaphoreRestClient({
        baseUrl: 'https://sem.corp.local',
        apiToken: 'FAKE_SEM_TOK',
        projectId: 1,
        allowedTemplateIds: [10],
        nowMs: () => baseNow,
        fetchFn: async (_u, init) => ({
          ok: true,
          status: init.method === 'POST' ? 201 : 200,
          text: async () =>
            JSON.stringify(init.method === 'POST' ? { id: 99, status: 'waiting' } : taskResp),
        }),
      });
      for (const badId of [0, -5, 1.5]) {
        await expect(
          semRuleClient.dispatchTemplate({ templateId: 10, mode: 'apply', dryRunTaskId: badId })
        ).rejects.toMatchObject({
          code: 'INVALID_CONFIG',
          message: expect.stringContaining('Invalid Semaphore dry_run_task_id'),
        });
      }
      // Exact 15-minute age PASSES
      expect(
        (await semRuleClient.dispatchTemplate({ templateId: 10, mode: 'apply', dryRunTaskId: 50 }))
          .taskId
      ).toBe(99);
      // 15m + 1ms FAILS
      taskResp = { ...taskResp, id: 51, end: new Date(baseNow - 15 * 60_000 - 1).toISOString() };
      await expect(
        semRuleClient.dispatchTemplate({ templateId: 10, mode: 'apply', dryRunTaskId: 51 })
      ).rejects.toMatchObject({ code: 'PERMISSION_DENIED' });
      // Missing end & created FAILS
      taskResp = { id: 52, template_id: 10, status: 'success', dry_run: true };
      await expect(
        semRuleClient.dispatchTemplate({ templateId: 10, mode: 'apply', dryRunTaskId: 52 })
      ).rejects.toMatchObject({ code: 'PERMISSION_DENIED' });
      // Neither dry_run nor params.dry_run true -> FAILS
      taskResp = {
        id: 53,
        template_id: 10,
        status: 'success',
        dry_run: false,
        params: { dry_run: false },
        created: `  ${new Date(baseNow - 1000).toISOString()}  `,
      };
      await expect(
        semRuleClient.dispatchTemplate({ templateId: 10, mode: 'apply', dryRunTaskId: 53 })
      ).rejects.toMatchObject({ code: 'PERMISSION_DENIED' });

      // CIDR DNS denial & timeoutMs abort reason
      const semCidrBlock = new SemaphoreRestClient({
        baseUrl: 'https://sem.corp.local',
        apiToken: 'FAKE_SEM_TOK',
        projectId: 1,
        allowedTemplateIds: [10],
        urlPolicy: { allowedCidrs: ['10.0.0.0/8'] },
        dnsLookupFn: async () => [{ address: '192.168.1.9' }],
        fetchFn: async () => ({ ok: true, status: 200, text: async () => '[]' }),
      });
      await expect(semCidrBlock.listAllowlistedTemplates()).rejects.toMatchObject({
        code: 'SSRF_BLOCKED',
      });

      let semAbortReason = '';
      const semTimeout = new SemaphoreRestClient({
        baseUrl: 'https://sem.corp.local',
        apiToken: 'FAKE_SEM_TOK',
        projectId: 1,
        allowedTemplateIds: [10],
        timeoutMs: 20,
        fetchFn: (_u, init) =>
          new Promise((_res, rej) => {
            init.signal.addEventListener('abort', () => {
              semAbortReason = String((init.signal.reason as Error | undefined)?.message ?? '');
              rej(new Error('sem-aborted'));
            });
          }),
      });
      await expect(semTimeout.listAllowlistedTemplates()).rejects.toThrow();
      expect(semAbortReason).toBe('Semaphore request timed out');
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
