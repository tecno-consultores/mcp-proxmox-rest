// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { describe, expect, it } from 'vitest';
import type { FleetTarget } from '../src/config/inventory.js';
import { TargetClientPool } from '../src/proxmox/liveCollector.js';
import { createLiveSafeModeCallbacks } from '../src/proxmox/liveSafeMode.js';
import type { RestFetchFn } from '../src/proxmox/restClient.js';
import { createSignedRemediationPlan, executeSafeModePlan } from '../src/proxmox/safeMode.js';
import { ProxmoxSecurityError } from '../src/security/errors.js';

const PLAN_SECRET = 'dummy-v231-signing-secret-at-least-32-chars!!';
const NOW_MS = 1_766_800_000_000;
const POLL_OPTS = { maxPolls: 2, pollIntervalMs: 0, sleepFn: async () => undefined };
const DIGEST_PRE = '1111111111111111111111111111111111111111';
const DIGEST_POST = '2222222222222222222222222222222222222222';
const DIGEST_CLEAN = '3333333333333333333333333333333333333333';

const PVE_TARGET: FleetTarget = {
  id: 'pve-hv',
  name: 'PVE HV',
  kind: 'pve',
  host: 'https://10.250.3.2:8006',
  port: 8006,
  tokenId: 'mcp-ops@pve!full-ops',
  tokenSecretEnv: 'PVE_HV_TOKEN',
  allowWrites: true,
  tags: ['lab'],
};

interface RecordedCall {
  readonly method: string;
  readonly path: string;
  readonly body?: Record<string, unknown>;
}

type RouteHandler = (
  method: string,
  pathWithQuery: string,
  body?: Record<string, unknown>
) => Response;

function okJson(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function createRouteFetch(routes: Record<string, RouteHandler>): {
  readonly fetchFn: RestFetchFn;
  readonly calls: RecordedCall[];
} {
  const calls: RecordedCall[] = [];
  const fetchFn: RestFetchFn = async (url, init) => {
    const parsed = new URL(url);
    const pathWithQuery = `${parsed.pathname}${parsed.search}`;
    const method = (init?.method ?? 'GET').toUpperCase();
    const rawBody = typeof init?.body === 'string' ? init.body : undefined;
    const body = rawBody ? (JSON.parse(rawBody) as Record<string, unknown>) : undefined;
    calls.push({ method, path: pathWithQuery, ...(body !== undefined ? { body } : {}) });
    const handler = routes[`${method} ${pathWithQuery}`] ?? routes[`${method} ${parsed.pathname}`];
    if (handler !== undefined) {
      return handler(method, pathWithQuery, body);
    }
    return okJson({ data: null, message: `Not found: ${method} ${pathWithQuery}` }, 404);
  };
  return { fetchFn, calls };
}

function makePool(fetchFn: RestFetchFn): TargetClientPool {
  return new TargetClientPool({
    env: { PVE_HV_TOKEN: 'dummy-pve-hv-token-secret' },
    clientOptions: { fetchFn },
  });
}

function cloneRules(rules: readonly Record<string, unknown>[]): Record<string, unknown>[] {
  return rules.map((r, idx) => ({ ...r, pos: idx }));
}

describe('REQ-095, REQ-096 & REQ-097: Safe Mode v2 firewall/rules fallback, proactive /feature check & deterministic rollback', () => {
  it('REQ-095: reactively degrades POST /nodes/hv/lxc/105/firewall/rules on snapshot feature is not available and succeeds with warning', async () => {
    let rules: Record<string, unknown>[] = [
      {
        pos: 0,
        type: 'in',
        action: 'ACCEPT',
        proto: 'tcp',
        dport: '22',
        enable: 1,
        comment: 'ssh',
        digest: DIGEST_PRE,
        ipversion: 4,
      },
    ];
    const { fetchFn, calls } = createRouteFetch({
      'GET /api2/json/nodes/hv/lxc/105/config': () =>
        okJson({
          data: { rootfs: 'local:105/vm-105-disk-0.raw,size=20G', tags: 'app' },
        }),
      // /feature returns 404 to force reactive SNAPSHOT_UNSUPPORTED_RE path
      'POST /api2/json/nodes/hv/lxc/105/snapshot': () =>
        okJson({
          data: 'UPID:hv:003476F8:0A84BDCE:6B2EEB03:vzsnapshot:105:mcp-ops@pve!full-ops:',
        }),
      'GET /api2/json/nodes/hv/tasks/UPID%3Ahv%3A003476F8%3A0A84BDCE%3A6B2EEB03%3Avzsnapshot%3A105%3Amcp-ops%40pve!full-ops%3A/status':
        () =>
          okJson({
            data: { status: 'stopped', exitstatus: 'snapshot feature is not available' },
          }),
      'GET /api2/json/nodes/hv/lxc/105/firewall/rules': () => okJson({ data: cloneRules(rules) }),
      'POST /api2/json/nodes/hv/lxc/105/firewall/rules': (_m, _p, body) => {
        const dport =
          typeof body?.dport === 'string' || typeof body?.dport === 'number'
            ? String(body.dport)
            : '';
        rules = [{ ...body, dport, digest: DIGEST_POST }, ...rules];
        return okJson({ data: null });
      },
    });
    const plannedBody = {
      type: 'in',
      action: 'ACCEPT',
      proto: 'tcp',
      dport: '5000',
      enable: 1,
      comment: 'allow-postiz',
    };
    const plan = createSignedRemediationPlan(
      {
        targetId: PVE_TARGET.id,
        action: 'add-lxc-firewall-rule',
        resourceId: 'hv/lxc/105',
        findingIds: [],
        tags: [],
        guest: { node: 'hv', kind: 'lxc', vmid: 105 },
        method: 'POST',
        endpoint: '/api2/json/nodes/hv/lxc/105/firewall/rules',
        body: plannedBody,
      },
      PLAN_SECRET,
      NOW_MS
    );
    const callbacks = createLiveSafeModeCallbacks({
      target: PVE_TARGET,
      clientPool: makePool(fetchFn),
      plan,
      params: { verify_field: 'comment', verify_expected: 'allow-postiz' },
      plannedBody,
      pollOptions: POLL_OPTS,
    });
    const receipt = await executeSafeModePlan(
      plan,
      PLAN_SECRET,
      { approvalMode: 'auto', nowMs: NOW_MS },
      callbacks
    );
    expect(receipt.applied).toBe(true);
    expect(receipt.verified).toBe(true);
    expect(receipt.rolledBack).toBe(false);
    expect(receipt.snapshotId).toMatch(/^cfg_pre_/);
    expect(receipt.warnings).toContain('snapshot_mode: "config_only_firewall"');
    expect(calls.some((c) => c.method === 'POST' && c.path.endsWith('/snapshot'))).toBe(false);
    expect(
      calls.some(
        (c) => c.method === 'POST' && c.path === '/api2/json/nodes/hv/lxc/105/firewall/rules'
      )
    ).toBe(true);
  });

  it('REQ-095: proactively skips POST .../snapshot when GET .../feature?feature=snapshot returns hasFeature: 0 or false (zero failed vzsnapshot tasks)', async () => {
    for (const hasFeatureValue of [0, false]) {
      const { fetchFn, calls } = createRouteFetch({
        'GET /api2/json/nodes/hv/lxc/105/config': () =>
          okJson({
            data: { rootfs: 'local:105/vm-105-disk-0.raw,size=20G', memory: 2048, tags: 'web' },
          }),
        'GET /api2/json/nodes/hv/lxc/105/feature?feature=snapshot': () =>
          okJson({ data: { hasFeature: hasFeatureValue } }),
        'PUT /api2/json/nodes/hv/lxc/105/config': () => okJson({ data: null }),
      });
      const plannedBody = { memory: 4096 };
      const plan = createSignedRemediationPlan(
        {
          targetId: PVE_TARGET.id,
          action: 'update-lxc-memory',
          resourceId: 'hv/lxc/105',
          findingIds: [],
          tags: [],
          guest: { node: 'hv', kind: 'lxc', vmid: 105 },
          method: 'PUT',
          endpoint: '/api2/json/nodes/hv/lxc/105/config',
          body: plannedBody,
        },
        PLAN_SECRET,
        NOW_MS
      );
      const callbacks = createLiveSafeModeCallbacks({
        target: PVE_TARGET,
        clientPool: makePool(fetchFn),
        plan,
        params: {},
        plannedBody,
        pollOptions: POLL_OPTS,
      });
      const receipt = await executeSafeModePlan(
        plan,
        PLAN_SECRET,
        { approvalMode: 'auto', nowMs: NOW_MS },
        callbacks
      );
      expect(receipt.applied).toBe(true);
      expect(receipt.snapshotId).toMatch(/^cfg_pre_/);
      expect(receipt.warnings).toContain('snapshot_fallback: "config_only_storage_unsupported"');
      expect(calls.some((c) => c.method === 'POST' && c.path.endsWith('/snapshot'))).toBe(false);
    }
  });

  it('REQ-095: uses native snapshot when GET .../feature?feature=snapshot returns hasFeature: 1 on guest config PUT', async () => {
    const { fetchFn, calls } = createRouteFetch({
      'GET /api2/json/nodes/hv/lxc/105/config': () =>
        okJson({ data: { rootfs: 'local-zfs:subvol-105-disk-0,size=20G', memory: 2048 } }),
      'GET /api2/json/nodes/hv/lxc/105/feature?feature=snapshot': () =>
        okJson({ data: { hasFeature: 1 } }),
      'POST /api2/json/nodes/hv/lxc/105/snapshot': () =>
        okJson({ data: 'UPID:hv:1:2:3:vzsnapshot:105:tok:' }),
      'GET /api2/json/nodes/hv/tasks/UPID%3Ahv%3A1%3A2%3A3%3Avzsnapshot%3A105%3Atok%3A/status':
        () => okJson({ data: { status: 'stopped', exitstatus: 'OK' } }),
      'PUT /api2/json/nodes/hv/lxc/105/config': () => okJson({ data: null }),
    });
    const plannedBody = { memory: 4096 };
    const plan = createSignedRemediationPlan(
      {
        targetId: PVE_TARGET.id,
        action: 'update-lxc-memory',
        resourceId: 'hv/lxc/105',
        findingIds: [],
        tags: [],
        guest: { node: 'hv', kind: 'lxc', vmid: 105 },
        method: 'PUT',
        endpoint: '/api2/json/nodes/hv/lxc/105/config',
        body: plannedBody,
      },
      PLAN_SECRET,
      NOW_MS
    );
    const callbacks = createLiveSafeModeCallbacks({
      target: PVE_TARGET,
      clientPool: makePool(fetchFn),
      plan,
      params: {},
      plannedBody,
      pollOptions: POLL_OPTS,
    });
    const receipt = await executeSafeModePlan(
      plan,
      PLAN_SECRET,
      { approvalMode: 'auto', nowMs: NOW_MS },
      callbacks
    );
    expect(receipt.applied).toBe(true);
    expect(receipt.snapshotId).toMatch(/^pre_/);
    expect(receipt.warnings).toEqual([]);
    expect(calls.some((c) => c.method === 'POST' && c.path.endsWith('/snapshot'))).toBe(true);
  });

  it('REQ-096: rolls back POST .../firewall/rules via DELETE .../firewall/rules/0?digest=... when post-fix verify fails', async () => {
    const initialRule = {
      type: 'in',
      action: 'ACCEPT',
      proto: 'tcp',
      dport: '22',
      enable: 1,
      comment: 'existing-ssh',
      digest: DIGEST_PRE,
      ipversion: 4,
    };
    let rules: Record<string, unknown>[] = [{ ...initialRule }];
    const { fetchFn, calls } = createRouteFetch({
      'GET /api2/json/nodes/hv/lxc/105/config': () =>
        okJson({ data: { rootfs: 'local:105/vm-105-disk-0.raw,size=20G' } }),
      'GET /api2/json/nodes/hv/lxc/105/feature?feature=snapshot': () =>
        okJson({ data: { hasFeature: 0 } }),
      'GET /api2/json/nodes/hv/lxc/105/firewall/rules': () => okJson({ data: cloneRules(rules) }),
      'POST /api2/json/nodes/hv/lxc/105/firewall/rules': (_m, _p, body) => {
        rules = [
          {
            type: body?.type,
            action: body?.action,
            proto: body?.proto,
            dport:
              typeof body?.dport === 'string' || typeof body?.dport === 'number'
                ? String(body.dport)
                : '',
            enable: body?.enable === true ? 1 : body?.enable,
            comment: body?.comment,
            digest: DIGEST_POST,
            ipversion: 4,
          },
          { ...initialRule, digest: DIGEST_POST },
        ];
        return okJson({ data: null });
      },
      [`DELETE /api2/json/nodes/hv/lxc/105/firewall/rules/0?digest=${DIGEST_POST}`]: () => {
        rules = [{ ...initialRule, digest: DIGEST_CLEAN }];
        return okJson({ data: null });
      },
    });
    const plannedBody = {
      type: 'in',
      action: 'ACCEPT',
      proto: 'tcp',
      dport: 8443,
      enable: true,
      comment: 'temp-rule',
    };
    const plan = createSignedRemediationPlan(
      {
        targetId: PVE_TARGET.id,
        action: 'add-temp-rule',
        resourceId: 'hv/lxc/105',
        findingIds: [],
        tags: [],
        guest: { node: 'hv', kind: 'lxc', vmid: 105 },
        method: 'POST',
        endpoint: '/api2/json/nodes/hv/lxc/105/firewall/rules',
        body: plannedBody,
      },
      PLAN_SECRET,
      NOW_MS
    );
    const callbacks = createLiveSafeModeCallbacks({
      target: PVE_TARGET,
      clientPool: makePool(fetchFn),
      plan,
      // Deliberate mismatch to trigger deterministic DELETE rollback
      params: { verify_field: 'comment', verify_expected: 'never-matches' },
      plannedBody,
      pollOptions: POLL_OPTS,
    });
    const receipt = await executeSafeModePlan(
      plan,
      PLAN_SECRET,
      { approvalMode: 'auto', nowMs: NOW_MS },
      callbacks
    );
    expect(receipt.applied).toBe(false);
    expect(receipt.verified).toBe(false);
    expect(receipt.rolledBack).toBe(true);
    expect(receipt.snapshotId).toMatch(/^cfg_pre_/);
    expect(receipt.warnings).toContain('snapshot_mode: "config_only_firewall"');
    expect(
      calls.some(
        (c) =>
          c.method === 'DELETE' &&
          c.path === `/api2/json/nodes/hv/lxc/105/firewall/rules/0?digest=${DIGEST_POST}`
      )
    ).toBe(true);
    expect(rules).toHaveLength(1);
    expect(rules[0]?.comment).toBe('existing-ssh');
  });

  it('REQ-096: rolls back POST .../firewall/rules at explicit pos without digest when digest is absent', async () => {
    const r0 = { type: 'in', action: 'ACCEPT', proto: 'tcp', dport: '22', enable: 1 };
    const r1 = { type: 'in', action: 'DROP', proto: 'tcp', dport: '23', enable: 1 };
    let rules: Record<string, unknown>[] = [{ ...r0 }, { ...r1 }];
    const { fetchFn, calls } = createRouteFetch({
      'GET /api2/json/nodes/hv/qemu/200/config': () => okJson({ data: {} }),
      'GET /api2/json/nodes/hv/qemu/200/feature?feature=snapshot': () =>
        okJson({ data: { hasFeature: false } }),
      'GET /api2/json/nodes/hv/qemu/200/firewall/rules': () => okJson({ data: cloneRules(rules) }),
      'POST /api2/json/nodes/hv/qemu/200/firewall/rules': (_m, _p, body) => {
        rules = [{ ...r0 }, { type: body?.type, action: body?.action, enable: 0 }, { ...r1 }];
        return okJson({ data: null });
      },
      'DELETE /api2/json/nodes/hv/qemu/200/firewall/rules/1': () => {
        rules = [{ ...r0 }, { ...r1 }];
        return okJson({ data: null });
      },
    });
    const plannedBody = { pos: 1, type: 'out', action: 'REJECT', enable: false };
    const plan = createSignedRemediationPlan(
      {
        targetId: PVE_TARGET.id,
        action: 'add-qemu-rule-at-pos-1',
        resourceId: 'hv/qemu/200',
        findingIds: [],
        tags: [],
        guest: { node: 'hv', kind: 'qemu', vmid: 200 },
        method: 'POST',
        endpoint: '/api2/json/nodes/hv/qemu/200/firewall/rules',
        body: plannedBody,
      },
      PLAN_SECRET,
      NOW_MS
    );
    const callbacks = createLiveSafeModeCallbacks({
      target: PVE_TARGET,
      clientPool: makePool(fetchFn),
      plan,
      params: { verify_field: 'action', verify_expected: 'MISMATCH' },
      plannedBody,
      pollOptions: POLL_OPTS,
    });
    const receipt = await executeSafeModePlan(
      plan,
      PLAN_SECRET,
      { approvalMode: 'auto', nowMs: NOW_MS },
      callbacks
    );
    expect(receipt.applied).toBe(false);
    expect(receipt.rolledBack).toBe(true);
    expect(
      calls.some(
        (c) => c.method === 'DELETE' && c.path === '/api2/json/nodes/hv/qemu/200/firewall/rules/1'
      )
    ).toBe(true);
  });

  it('REQ-096: never issues DELETE on POST rollback when POST failed before inserting or concurrent edits shifted rules', async () => {
    const existing = { type: 'in', action: 'ACCEPT', proto: 'tcp', dport: '22', enable: 1 };

    // Case A: POST fails with 400 (no rule inserted -> length unchanged)
    const caseA = createRouteFetch({
      'GET /api2/json/nodes/hv/lxc/105/config': () => okJson({ data: {} }),
      'GET /api2/json/nodes/hv/lxc/105/feature?feature=snapshot': () =>
        okJson({ data: { hasFeature: 0 } }),
      'GET /api2/json/nodes/hv/lxc/105/firewall/rules': () =>
        okJson({ data: [{ pos: 0, ...existing }] }),
      'POST /api2/json/nodes/hv/lxc/105/firewall/rules': () =>
        okJson({ message: 'bad parameter' }, 400),
    });
    const bodyA = {
      type: 'in',
      action: 'ACCEPT',
      proto: 'tcp',
      dport: '9999',
      comment: 'expected-comment',
    };
    const planA = createSignedRemediationPlan(
      {
        targetId: PVE_TARGET.id,
        action: 'add-bad-rule',
        resourceId: 'hv/lxc/105',
        findingIds: [],
        tags: [],
        guest: { node: 'hv', kind: 'lxc', vmid: 105 },
        method: 'POST',
        endpoint: '/api2/json/nodes/hv/lxc/105/firewall/rules',
        body: bodyA,
      },
      PLAN_SECRET,
      NOW_MS
    );
    const receiptA = await executeSafeModePlan(
      planA,
      PLAN_SECRET,
      { approvalMode: 'auto', nowMs: NOW_MS },
      createLiveSafeModeCallbacks({
        target: PVE_TARGET,
        clientPool: makePool(caseA.fetchFn),
        plan: planA,
        params: {},
        plannedBody: bodyA,
        pollOptions: POLL_OPTS,
      })
    );
    expect(receiptA.applied).toBe(false);
    expect(receiptA.rolledBack).toBe(false);
    expect(caseA.calls.some((c) => c.method === 'DELETE')).toBe(false);

    // Case B: Concurrent rule mismatch at pos=0 (different dport -> never delete)
    let rulesCalls = 0;
    const caseB = createRouteFetch({
      'GET /api2/json/nodes/hv/lxc/105/config': () => okJson({ data: {} }),
      'GET /api2/json/nodes/hv/lxc/105/feature?feature=snapshot': () =>
        okJson({ data: { hasFeature: 0 } }),
      'GET /api2/json/nodes/hv/lxc/105/firewall/rules': () => {
        rulesCalls += 1;
        if (rulesCalls === 1) {
          return okJson({ data: [{ pos: 0, ...existing }] });
        }
        return okJson({
          data: [
            { pos: 0, type: 'in', action: 'ACCEPT', proto: 'tcp', dport: '443', enable: 1 },
            { pos: 1, ...existing },
          ],
        });
      },
      'POST /api2/json/nodes/hv/lxc/105/firewall/rules': () => okJson({ data: null }),
    });
    const receiptB = await executeSafeModePlan(
      planA,
      PLAN_SECRET,
      { approvalMode: 'auto', nowMs: NOW_MS },
      createLiveSafeModeCallbacks({
        target: PVE_TARGET,
        clientPool: makePool(caseB.fetchFn),
        plan: planA,
        params: { verify_field: 'dport', verify_expected: '9999' },
        plannedBody: bodyA,
        pollOptions: POLL_OPTS,
      })
    );
    expect(receiptB.applied).toBe(false);
    expect(receiptB.rolledBack).toBe(false);
    expect(caseB.calls.some((c) => c.method === 'DELETE')).toBe(false);

    // Case C: Concurrent edit altered existing rule at pos=1 -> never delete
    let rulesCallsC = 0;
    const caseC = createRouteFetch({
      'GET /api2/json/nodes/hv/lxc/105/config': () => okJson({ data: {} }),
      'GET /api2/json/nodes/hv/lxc/105/feature?feature=snapshot': () =>
        okJson({ data: { hasFeature: 0 } }),
      'GET /api2/json/nodes/hv/lxc/105/firewall/rules': () => {
        rulesCallsC += 1;
        if (rulesCallsC === 1) {
          return okJson({ data: [{ pos: 0, ...existing }] });
        }
        return okJson({
          data: [
            { pos: 0, ...bodyA },
            { pos: 1, ...existing, dport: '2222' },
          ],
        });
      },
      'POST /api2/json/nodes/hv/lxc/105/firewall/rules': () => okJson({ data: null }),
    });
    const receiptC = await executeSafeModePlan(
      planA,
      PLAN_SECRET,
      { approvalMode: 'auto', nowMs: NOW_MS },
      createLiveSafeModeCallbacks({
        target: PVE_TARGET,
        clientPool: makePool(caseC.fetchFn),
        plan: planA,
        params: { verify_field: 'comment', verify_expected: 'missing' },
        plannedBody: bodyA,
        pollOptions: POLL_OPTS,
      })
    );
    expect(receiptC.applied).toBe(false);
    expect(receiptC.rolledBack).toBe(false);
    expect(caseC.calls.some((c) => c.method === 'DELETE')).toBe(false);

    // Case D: DELETE rejects with HTTP 400 digest conflict -> honestly reports rolledBack: false
    let rulesCallsD = 0;
    const caseD = createRouteFetch({
      'GET /api2/json/nodes/hv/lxc/105/config': () => okJson({ data: {} }),
      'GET /api2/json/nodes/hv/lxc/105/feature?feature=snapshot': () =>
        okJson({ data: { hasFeature: 0 } }),
      'GET /api2/json/nodes/hv/lxc/105/firewall/rules': () => {
        rulesCallsD += 1;
        if (rulesCallsD === 1) {
          return okJson({ data: [{ pos: 0, ...existing }] });
        }
        return okJson({
          data: [
            { pos: 0, ...bodyA, digest: DIGEST_POST },
            { pos: 1, ...existing, digest: DIGEST_POST },
          ],
        });
      },
      'POST /api2/json/nodes/hv/lxc/105/firewall/rules': () => okJson({ data: null }),
      [`DELETE /api2/json/nodes/hv/lxc/105/firewall/rules/0?digest=${DIGEST_POST}`]: () =>
        okJson({ message: 'digest mismatch' }, 400),
    });
    const receiptD = await executeSafeModePlan(
      planA,
      PLAN_SECRET,
      { approvalMode: 'auto', nowMs: NOW_MS },
      createLiveSafeModeCallbacks({
        target: PVE_TARGET,
        clientPool: makePool(caseD.fetchFn),
        plan: planA,
        params: { verify_field: 'comment', verify_expected: 'missing' },
        plannedBody: bodyA,
        pollOptions: POLL_OPTS,
      })
    );
    expect(receiptD.applied).toBe(false);
    expect(receiptD.rolledBack).toBe(false);
    expect(caseD.calls.some((c) => c.method === 'DELETE')).toBe(true);

    // Case E: Rollback GET fails -> honestly reports rolledBack: false without DELETE
    let rulesCallsE = 0;
    const caseE = createRouteFetch({
      'GET /api2/json/nodes/hv/lxc/105/config': () => okJson({ data: {} }),
      'GET /api2/json/nodes/hv/lxc/105/feature?feature=snapshot': () =>
        okJson({ data: { hasFeature: 0 } }),
      'GET /api2/json/nodes/hv/lxc/105/firewall/rules': () => {
        rulesCallsE += 1;
        if (rulesCallsE === 1) {
          return okJson({ data: [{ pos: 0, ...existing }] });
        }
        return okJson({ message: 'internal error' }, 500);
      },
      'POST /api2/json/nodes/hv/lxc/105/firewall/rules': () => okJson({ data: null }),
    });
    const receiptE = await executeSafeModePlan(
      planA,
      PLAN_SECRET,
      { approvalMode: 'auto', nowMs: NOW_MS },
      createLiveSafeModeCallbacks({
        target: PVE_TARGET,
        clientPool: makePool(caseE.fetchFn),
        plan: planA,
        params: { verify_field: 'comment', verify_expected: 'missing' },
        plannedBody: bodyA,
        pollOptions: POLL_OPTS,
      })
    );
    expect(receiptE.applied).toBe(false);
    expect(receiptE.rolledBack).toBe(false);
    expect(caseE.calls.some((c) => c.method === 'DELETE')).toBe(false);

    // Case F: Invalid negative body.pos or mismatched live rule.pos -> aborts DELETE safely
    const badPosBody = { pos: -1, type: 'in', action: 'ACCEPT', proto: 'tcp', dport: '9999' };
    const badPosPlan = createSignedRemediationPlan(
      {
        targetId: PVE_TARGET.id,
        action: 'add-neg-pos-rule',
        resourceId: 'hv/lxc/105',
        findingIds: [],
        tags: [],
        guest: { node: 'hv', kind: 'lxc', vmid: 105 },
        method: 'POST',
        endpoint: '/api2/json/nodes/hv/lxc/105/firewall/rules',
        body: badPosBody,
      },
      PLAN_SECRET,
      NOW_MS
    );
    let rulesCallsF = 0;
    const caseF = createRouteFetch({
      'GET /api2/json/nodes/hv/lxc/105/config': () => okJson({ data: {} }),
      'GET /api2/json/nodes/hv/lxc/105/feature?feature=snapshot': () =>
        okJson({ data: { hasFeature: 0 } }),
      'GET /api2/json/nodes/hv/lxc/105/firewall/rules': () => {
        rulesCallsF += 1;
        if (rulesCallsF === 1) {
          return okJson({ data: [{ pos: 0, ...existing }] });
        }
        return okJson({
          data: [
            { pos: 0, type: 'in', action: 'ACCEPT', proto: 'tcp', dport: '9999' },
            { pos: 1, ...existing },
          ],
        });
      },
      'POST /api2/json/nodes/hv/lxc/105/firewall/rules': () => okJson({ data: null }),
    });
    const receiptF = await executeSafeModePlan(
      badPosPlan,
      PLAN_SECRET,
      { approvalMode: 'auto', nowMs: NOW_MS },
      createLiveSafeModeCallbacks({
        target: PVE_TARGET,
        clientPool: makePool(caseF.fetchFn),
        plan: badPosPlan,
        params: { verify_field: 'comment', verify_expected: 'missing' },
        plannedBody: badPosBody,
        pollOptions: POLL_OPTS,
      })
    );
    expect(receiptF.applied).toBe(false);
    expect(receiptF.rolledBack).toBe(false);
    expect(caseF.calls.some((c) => c.method === 'DELETE')).toBe(false);

    // Case G: Live rule reports mismatched pos (pos: 5 at index 0) -> aborts DELETE safely
    let rulesCallsG = 0;
    const caseG = createRouteFetch({
      'GET /api2/json/nodes/hv/lxc/105/config': () => okJson({ data: {} }),
      'GET /api2/json/nodes/hv/lxc/105/feature?feature=snapshot': () =>
        okJson({ data: { hasFeature: 0 } }),
      'GET /api2/json/nodes/hv/lxc/105/firewall/rules': () => {
        rulesCallsG += 1;
        if (rulesCallsG === 1) {
          return okJson({ data: [{ pos: 0, ...existing }] });
        }
        return okJson({
          data: [
            { pos: 5, ...bodyA },
            { pos: 1, ...existing },
          ],
        });
      },
      'POST /api2/json/nodes/hv/lxc/105/firewall/rules': () => okJson({ data: null }),
    });
    const receiptG = await executeSafeModePlan(
      planA,
      PLAN_SECRET,
      { approvalMode: 'auto', nowMs: NOW_MS },
      createLiveSafeModeCallbacks({
        target: PVE_TARGET,
        clientPool: makePool(caseG.fetchFn),
        plan: planA,
        params: { verify_field: 'comment', verify_expected: 'missing' },
        plannedBody: bodyA,
        pollOptions: POLL_OPTS,
      })
    );
    expect(receiptG.applied).toBe(false);
    expect(receiptG.rolledBack).toBe(false);
    expect(caseG.calls.some((c) => c.method === 'DELETE')).toBe(false);

    // Case H: Post-delete GET returns unexpected length -> honestly reports rolledBack: false
    let rulesCallsH = 0;
    const caseH = createRouteFetch({
      'GET /api2/json/nodes/hv/lxc/105/config': () => okJson({ data: {} }),
      'GET /api2/json/nodes/hv/lxc/105/feature?feature=snapshot': () =>
        okJson({ data: { hasFeature: 0 } }),
      'GET /api2/json/nodes/hv/lxc/105/firewall/rules': () => {
        rulesCallsH += 1;
        if (rulesCallsH === 1) {
          return okJson({ data: [{ pos: 0, ...existing }] });
        }
        if (rulesCallsH <= 3) {
          return okJson({
            data: [
              { pos: 0, ...bodyA },
              { pos: 1, ...existing },
            ],
          });
        }
        return okJson({ data: [] });
      },
      'POST /api2/json/nodes/hv/lxc/105/firewall/rules': () => okJson({ data: null }),
      'DELETE /api2/json/nodes/hv/lxc/105/firewall/rules/0': () => okJson({ data: null }),
    });
    const receiptH = await executeSafeModePlan(
      planA,
      PLAN_SECRET,
      { approvalMode: 'auto', nowMs: NOW_MS },
      createLiveSafeModeCallbacks({
        target: PVE_TARGET,
        clientPool: makePool(caseH.fetchFn),
        plan: planA,
        params: { verify_field: 'comment', verify_expected: 'missing' },
        plannedBody: bodyA,
        pollOptions: POLL_OPTS,
      })
    );
    expect(receiptH.applied).toBe(false);
    expect(receiptH.rolledBack).toBe(false);
  });

  it('REQ-096: captures and rolls back PUT .../firewall/rules/{pos} without replaying stale digest/pos/ipversion', async () => {
    const ruleState: Record<string, unknown> = {
      pos: 0,
      type: 'in',
      action: 'ACCEPT',
      proto: 'tcp',
      dport: '80',
      enable: 1,
      digest: DIGEST_PRE,
      ipversion: 4,
    };
    const putBodies: Array<Record<string, unknown>> = [];
    const { fetchFn } = createRouteFetch({
      'GET /api2/json/nodes/hv/lxc/105/config': () =>
        okJson({ data: { rootfs: 'local:105/vm-105-disk-0.raw,size=20G' } }),
      'GET /api2/json/nodes/hv/lxc/105/feature?feature=snapshot': () =>
        okJson({ data: { hasFeature: 0 } }),
      'GET /api2/json/nodes/hv/lxc/105/firewall/rules/0': () => okJson({ data: { ...ruleState } }),
      'PUT /api2/json/nodes/hv/lxc/105/firewall/rules/0': (_m, _p, body) => {
        if (body !== undefined) {
          putBodies.push(body);
          if (typeof body.delete === 'string') {
            for (const k of body.delete.split(',')) {
              delete ruleState[k];
            }
          }
          for (const [k, v] of Object.entries(body)) {
            if (k !== 'delete') {
              ruleState[k] = v;
            }
          }
          ruleState.digest = DIGEST_POST;
        }
        return okJson({ data: null });
      },
    });
    const plannedBody = { dport: '443', comment: 'https-only', digest: DIGEST_PRE };
    const plan = createSignedRemediationPlan(
      {
        targetId: PVE_TARGET.id,
        action: 'update-lxc-fw-rule-0',
        resourceId: 'hv/lxc/105',
        findingIds: [],
        tags: [],
        guest: { node: 'hv', kind: 'lxc', vmid: 105 },
        method: 'PUT',
        endpoint: '/api2/json/nodes/hv/lxc/105/firewall/rules/0',
        body: plannedBody,
      },
      PLAN_SECRET,
      NOW_MS
    );
    const callbacks = createLiveSafeModeCallbacks({
      target: PVE_TARGET,
      clientPool: makePool(fetchFn),
      plan,
      params: { verify_field: 'dport', verify_expected: '9999' },
      plannedBody,
      pollOptions: POLL_OPTS,
    });
    const receipt = await executeSafeModePlan(
      plan,
      PLAN_SECRET,
      { approvalMode: 'auto', nowMs: NOW_MS },
      callbacks
    );
    expect(receipt.applied).toBe(false);
    expect(receipt.rolledBack).toBe(true);
    expect(receipt.snapshotId).toMatch(/^cfg_pre_/);
    expect(receipt.warnings).toContain('snapshot_mode: "config_only_firewall"');
    const rollbackPut = putBodies[1];
    // REQ-118: rollback PUT attaches refreshed post-mutation digest (NEVER replaying stale pre-mutation digest)
    expect(rollbackPut).toEqual({ dport: '80', delete: 'comment', digest: DIGEST_POST });
    expect(rollbackPut?.digest).not.toBe(DIGEST_PRE);
    expect(rollbackPut).not.toHaveProperty('pos');
    expect(rollbackPut).not.toHaveProperty('ipversion');
  });

  it('REQ-095 & REQ-097: reactively degrades PUT .../firewall/rules/{pos} on SNAPSHOT_UNSUPPORTED_RE when /feature returns 404', async () => {
    const ruleState: Record<string, unknown> = {
      pos: 0,
      type: 'in',
      action: 'ACCEPT',
      proto: 'tcp',
      dport: '80',
      enable: 1,
      digest: DIGEST_PRE,
      ipversion: 4,
    };
    const { fetchFn, calls } = createRouteFetch({
      'GET /api2/json/nodes/hv/lxc/105/config': () => okJson({ data: { tags: 'app' } }),
      // /feature returns 404 -> falls through to POST /snapshot -> reactive fallback
      'POST /api2/json/nodes/hv/lxc/105/snapshot': () =>
        okJson({ data: 'UPID:hv:1:2:3:vzsnapshot:105:tok:' }),
      'GET /api2/json/nodes/hv/tasks/UPID%3Ahv%3A1%3A2%3A3%3Avzsnapshot%3A105%3Atok%3A/status':
        () =>
          okJson({
            data: { status: 'stopped', exitstatus: 'snapshot feature is not available' },
          }),
      'GET /api2/json/nodes/hv/lxc/105/firewall/rules/0': () => okJson({ data: { ...ruleState } }),
      'PUT /api2/json/nodes/hv/lxc/105/firewall/rules/0': (_m, _p, body) => {
        Object.assign(ruleState, body);
        return okJson({ data: null });
      },
    });
    const plannedBody = { dport: '8443', comment: 'reactive-put' };
    const plan = createSignedRemediationPlan(
      {
        targetId: PVE_TARGET.id,
        action: 'update-lxc-fw-rule-reactive',
        resourceId: 'hv/lxc/105',
        findingIds: [],
        tags: [],
        guest: { node: 'hv', kind: 'lxc', vmid: 105 },
        method: 'PUT',
        endpoint: '/api2/json/nodes/hv/lxc/105/firewall/rules/0',
        body: plannedBody,
      },
      PLAN_SECRET,
      NOW_MS
    );
    const callbacks = createLiveSafeModeCallbacks({
      target: PVE_TARGET,
      clientPool: makePool(fetchFn),
      plan,
      params: { verify_field: 'dport', verify_expected: '8443' },
      plannedBody,
      pollOptions: POLL_OPTS,
    });
    const receipt = await executeSafeModePlan(
      plan,
      PLAN_SECRET,
      { approvalMode: 'auto', nowMs: NOW_MS },
      callbacks
    );
    expect(receipt.applied).toBe(true);
    expect(receipt.verified).toBe(true);
    expect(receipt.snapshotId).toMatch(/^cfg_pre_/);
    expect(receipt.warnings).toContain('snapshot_mode: "config_only_firewall"');
    expect(calls.some((c) => c.method === 'POST' && c.path.endsWith('/snapshot'))).toBe(false);

    // Also verify reactive 404 /feature fall-through -> SNAPSHOT_UNSUPPORTED_RE fallback on guest config PUT
    let cfgMem = 2048;
    const cfgReactive = createRouteFetch({
      'GET /api2/json/nodes/hv/lxc/105/config': () => okJson({ data: { memory: cfgMem } }),
      'GET /api2/json/nodes/hv/lxc/105/feature?feature=snapshot': () =>
        okJson({ message: 'not found' }, 404),
      'POST /api2/json/nodes/hv/lxc/105/snapshot': () =>
        okJson({ data: 'UPID:hv:1:2:3:vzsnapshot:105:tok:' }),
      'GET /api2/json/nodes/hv/tasks/UPID%3Ahv%3A1%3A2%3A3%3Avzsnapshot%3A105%3Atok%3A/status':
        () =>
          okJson({
            data: { status: 'stopped', exitstatus: 'snapshot feature is not available' },
          }),
      'PUT /api2/json/nodes/hv/lxc/105/config': (_m, _p, b) => {
        cfgMem = Number(b?.memory);
        return okJson({ data: null });
      },
    });
    const cfgPlan = createSignedRemediationPlan(
      {
        targetId: PVE_TARGET.id,
        action: 'update-lxc-memory-reactive',
        resourceId: 'hv/lxc/105',
        findingIds: [],
        tags: [],
        guest: { node: 'hv', kind: 'lxc', vmid: 105 },
        method: 'PUT',
        endpoint: '/api2/json/nodes/hv/lxc/105/config',
        body: { memory: 4096 },
      },
      PLAN_SECRET,
      NOW_MS
    );
    const cfgReceipt = await executeSafeModePlan(
      cfgPlan,
      PLAN_SECRET,
      { approvalMode: 'auto', nowMs: NOW_MS },
      createLiveSafeModeCallbacks({
        target: PVE_TARGET,
        clientPool: makePool(cfgReactive.fetchFn),
        plan: cfgPlan,
        params: { verify_field: 'memory', verify_expected: 4096 },
        plannedBody: { memory: 4096 },
        pollOptions: POLL_OPTS,
      })
    );
    expect(cfgReceipt.applied).toBe(true);
    expect(cfgReceipt.warnings).toContain('snapshot_fallback: "config_only_storage_unsupported"');
    expect(cfgReactive.calls.some((c) => c.method === 'POST' && c.path.endsWith('/snapshot'))).toBe(
      true
    );
  });

  it('REQ-095 & REQ-097: preserves FAIL_CLOSED on protected tags, 401/403 (on /feature or /snapshot), UPID_TIMEOUT, moveto, and non-eligible endpoints', async () => {
    const fwRuleBody = { memory: 4096 };
    const fwRulePlan = createSignedRemediationPlan(
      {
        targetId: PVE_TARGET.id,
        action: 'update-lxc-memory',
        resourceId: 'hv/lxc/105',
        findingIds: [],
        tags: [],
        guest: { node: 'hv', kind: 'lxc', vmid: 105 },
        method: 'PUT',
        endpoint: '/api2/json/nodes/hv/lxc/105/config',
        body: fwRuleBody,
      },
      PLAN_SECRET,
      NOW_MS
    );

    // 1. Protected tag 'prod' blocks before /feature or snapshot
    const prodFetch = createRouteFetch({
      'GET /api2/json/nodes/hv/lxc/105/config': () => okJson({ data: { tags: 'prod;web' } }),
      'GET /api2/json/nodes/hv/lxc/105/feature?feature=snapshot': () =>
        okJson({ data: { hasFeature: 0 } }),
    });
    const prodCb = createLiveSafeModeCallbacks({
      target: PVE_TARGET,
      clientPool: makePool(prodFetch.fetchFn),
      plan: fwRulePlan,
      params: {},
      plannedBody: fwRuleBody,
      pollOptions: POLL_OPTS,
    });
    await expect(prodCb.takePreSnapshot()).rejects.toThrow(/protected/i);
    expect(prodFetch.calls.some((c) => c.path.includes('/feature'))).toBe(false);

    // 2. HTTP 401, HTTP 403, PERMISSION_DENIED, and transport/500 errors on /feature fail closed immediately
    for (const status of [401, 403, 500]) {
      const featureErrFetch = createRouteFetch({
        'GET /api2/json/nodes/hv/lxc/105/config': () => okJson({ data: { tags: 'lab' } }),
        'GET /api2/json/nodes/hv/lxc/105/feature?feature=snapshot': () =>
          okJson({ message: `Feature failure ${status}` }, status),
      });
      const featureErrCb = createLiveSafeModeCallbacks({
        target: PVE_TARGET,
        clientPool: makePool(featureErrFetch.fetchFn),
        plan: fwRulePlan,
        params: {},
        plannedBody: fwRuleBody,
        pollOptions: POLL_OPTS,
      });
      await expect(featureErrCb.takePreSnapshot()).rejects.toThrow(ProxmoxSecurityError);
      expect(featureErrFetch.calls.some((c) => c.path.endsWith('/snapshot'))).toBe(false);
    }

    const networkErrFetch: RestFetchFn = async (url) => {
      if (url.includes('/feature?feature=snapshot')) {
        throw new Error('connect ECONNREFUSED 10.250.3.2:8006');
      }
      return okJson({ data: { tags: 'lab' } });
    };
    const networkErrCb = createLiveSafeModeCallbacks({
      target: PVE_TARGET,
      clientPool: makePool(networkErrFetch),
      plan: fwRulePlan,
      params: {},
      plannedBody: fwRuleBody,
      pollOptions: POLL_OPTS,
    });
    await expect(networkErrCb.takePreSnapshot()).rejects.toThrow(ProxmoxSecurityError);

    const permDeniedFetch: RestFetchFn = async (url) => {
      if (url.includes('/feature?feature=snapshot')) {
        throw new ProxmoxSecurityError('PERMISSION_DENIED', 'Denied by policy', 3);
      }
      return okJson({ data: { tags: 'lab' } });
    };
    const permDeniedCb = createLiveSafeModeCallbacks({
      target: PVE_TARGET,
      clientPool: makePool(permDeniedFetch),
      plan: fwRulePlan,
      params: {},
      plannedBody: fwRuleBody,
      pollOptions: POLL_OPTS,
    });
    await expect(permDeniedCb.takePreSnapshot()).rejects.toThrow(/Denied by policy/i);

    // 3. HTTP 403 on /snapshot fails closed (never degrades)
    const snap403Fetch = createRouteFetch({
      'GET /api2/json/nodes/hv/lxc/105/config': () => okJson({ data: {} }),
      'POST /api2/json/nodes/hv/lxc/105/snapshot': () =>
        okJson({ message: 'snapshot feature is not available' }, 403),
    }).fetchFn;
    const snap403Cb = createLiveSafeModeCallbacks({
      target: PVE_TARGET,
      clientPool: makePool(snap403Fetch),
      plan: fwRulePlan,
      params: {},
      plannedBody: fwRuleBody,
      pollOptions: POLL_OPTS,
    });
    await expect(snap403Cb.takePreSnapshot()).rejects.toThrow(ProxmoxSecurityError);

    // 4. UPID_TIMEOUT on /snapshot fails closed
    const timeoutFetch = createRouteFetch({
      'GET /api2/json/nodes/hv/lxc/105/config': () => okJson({ data: {} }),
      'POST /api2/json/nodes/hv/lxc/105/snapshot': () =>
        okJson({ data: 'UPID:hv:1:2:3:vzsnapshot:105:tok:' }),
      'GET /api2/json/nodes/hv/tasks/UPID%3Ahv%3A1%3A2%3A3%3Avzsnapshot%3A105%3Atok%3A/status':
        () => okJson({ data: { status: 'running' } }),
    }).fetchFn;
    const timeoutCb = createLiveSafeModeCallbacks({
      target: PVE_TARGET,
      clientPool: makePool(timeoutFetch),
      plan: fwRulePlan,
      params: {},
      plannedBody: fwRuleBody,
      pollOptions: { maxPolls: 1, pollIntervalMs: 0, sleepFn: async () => undefined },
    });
    await expect(timeoutCb.takePreSnapshot()).rejects.toThrow(/timed out/i);

    // 5. PUT .../firewall/rules/0 with moveto is NOT eligible for fallback (fails closed)
    const movetoBody = { moveto: 2, comment: 'reorder' };
    const movetoPlan = createSignedRemediationPlan(
      {
        targetId: PVE_TARGET.id,
        action: 'move-fw-rule',
        resourceId: 'hv/lxc/105',
        findingIds: [],
        tags: [],
        guest: { node: 'hv', kind: 'lxc', vmid: 105 },
        method: 'PUT',
        endpoint: '/api2/json/nodes/hv/lxc/105/firewall/rules/0',
        body: movetoBody,
      },
      PLAN_SECRET,
      NOW_MS
    );
    const unsupportedSnapFetch = createRouteFetch({
      'GET /api2/json/nodes/hv/lxc/105/config': () => okJson({ data: {} }),
      'GET /api2/json/nodes/hv/lxc/105/feature?feature=snapshot': () =>
        okJson({ data: { hasFeature: 0 } }),
      'POST /api2/json/nodes/hv/lxc/105/snapshot': () =>
        okJson({ data: 'UPID:hv:1:2:3:vzsnapshot:105:tok:' }),
      'GET /api2/json/nodes/hv/tasks/UPID%3Ahv%3A1%3A2%3A3%3Avzsnapshot%3A105%3Atok%3A/status':
        () =>
          okJson({
            data: { status: 'stopped', exitstatus: 'snapshot feature is not available' },
          }),
    });
    const movetoCb = createLiveSafeModeCallbacks({
      target: PVE_TARGET,
      clientPool: makePool(unsupportedSnapFetch.fetchFn),
      plan: movetoPlan,
      params: {},
      plannedBody: movetoBody,
      pollOptions: POLL_OPTS,
    });
    await expect(movetoCb.takePreSnapshot()).rejects.toThrow(/moveto|not eligible/i);
    expect(unsupportedSnapFetch.calls.some((c) => c.path.includes('/feature'))).toBe(false);
    expect(unsupportedSnapFetch.calls.some((c) => c.path.endsWith('/snapshot'))).toBe(false);

    // 6. Non-eligible endpoints (PUT .../resize, POST .../firewall/aliases) remain FAIL_CLOSED
    const resizeBody = { disk: 'rootfs', size: '+5G' };
    const resizePlan = createSignedRemediationPlan(
      {
        targetId: PVE_TARGET.id,
        action: 'resize-disk',
        resourceId: 'hv/lxc/105',
        findingIds: [],
        tags: [],
        guest: { node: 'hv', kind: 'lxc', vmid: 105 },
        method: 'PUT',
        endpoint: '/api2/json/nodes/hv/lxc/105/resize',
        body: resizeBody,
      },
      PLAN_SECRET,
      NOW_MS
    );
    const resizeCb = createLiveSafeModeCallbacks({
      target: PVE_TARGET,
      clientPool: makePool(unsupportedSnapFetch.fetchFn),
      plan: resizePlan,
      params: {},
      plannedBody: resizeBody,
      pollOptions: POLL_OPTS,
    });
    await expect(resizeCb.takePreSnapshot()).rejects.toThrow(/snapshot feature is not available/i);

    const aliasBody = { name: 'lan', cidr: '10.0.0.0/24' };
    const aliasPlan = createSignedRemediationPlan(
      {
        targetId: PVE_TARGET.id,
        action: 'add-fw-alias',
        resourceId: 'hv/lxc/105',
        findingIds: [],
        tags: [],
        guest: { node: 'hv', kind: 'lxc', vmid: 105 },
        method: 'POST',
        endpoint: '/api2/json/nodes/hv/lxc/105/firewall/aliases',
        body: aliasBody,
      },
      PLAN_SECRET,
      NOW_MS
    );
    const aliasCb = createLiveSafeModeCallbacks({
      target: PVE_TARGET,
      clientPool: makePool(unsupportedSnapFetch.fetchFn),
      plan: aliasPlan,
      params: {},
      plannedBody: aliasBody,
      pollOptions: POLL_OPTS,
    });
    await expect(aliasCb.takePreSnapshot()).rejects.toThrow(/not eligible/i);

    // 7. Signed plan tampering remains strictly blocked
    expect(() =>
      createLiveSafeModeCallbacks({
        target: PVE_TARGET,
        clientPool: makePool(unsupportedSnapFetch.fetchFn),
        plan: fwRulePlan,
        params: { body: { ...fwRuleBody, dport: '22' } },
        plannedBody: fwRuleBody,
        pollOptions: POLL_OPTS,
      })
    ).toThrow(/do not match signed plan/i);
  });
});
