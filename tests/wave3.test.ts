// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterEach, describe, expect, it } from 'vitest';
import { CLI_VERSION } from '../src/cli.js';
import type { FleetInventory, FleetTarget } from '../src/config/inventory.js';
import { createWave3Handlers } from '../src/mcp/wave3Handlers.js';
import {
  assertTripleLockWriteGate,
  createSignedRemediationPlan,
  executeSafeModePlan,
} from '../src/proxmox/safeMode.js';
import { EXIT_GUARDRAIL, EXIT_TRANSPORT, ProxmoxSecurityError } from '../src/security/errors.js';
import { ROLE_DEFAULT_SCOPES, type ScopedPrincipal } from '../src/security/rbac.js';
import { SemaphoreRestClient, type SemaphoreFetchFn } from '../src/semaphore/client.js';
import { createProxmoxMcpServer } from '../src/server.js';
import { evaluateCisAudit } from '../src/services/cisAudit.js';
import {
  buildFederationBundleV1,
  buildSarif210Report,
  writeComplianceArtifacts0600,
} from '../src/services/complianceExport.js';
import { generateRemediationBundle } from '../src/services/remediationExport.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-proxmox-w3-'));
  tempDirs.push(dir);
  return dir;
}

function expectSecError(fn: () => unknown, code: string, msgPattern: RegExp): void {
  try {
    fn();
    expect.fail(`Expected ProxmoxSecurityError(${code})`);
  } catch (err) {
    const sec = err as ProxmoxSecurityError;
    expect(sec).toBeInstanceOf(ProxmoxSecurityError);
    expect(sec.code).toBe(code);
    expect(sec.exitCode).toBe(EXIT_GUARDRAIL);
    expect(sec.message).toMatch(msgPattern);
  }
}

async function expectSecReject(
  promise: Promise<unknown>,
  code: string,
  msgPattern: RegExp
): Promise<void> {
  try {
    await promise;
    expect.fail(`Expected rejection ProxmoxSecurityError(${code})`);
  } catch (err) {
    const sec = err as ProxmoxSecurityError;
    expect(sec).toBeInstanceOf(ProxmoxSecurityError);
    expect(sec.code).toBe(code);
    expect(sec.exitCode).toBe(EXIT_GUARDRAIL);
    expect(sec.message).toMatch(msgPattern);
  }
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
  fs.rmSync('/tmp/mcp-proxmox-compliance', { recursive: true, force: true });
});

const WRITABLE_TARGET: FleetTarget = {
  id: 'pve-01',
  name: 'PVE 01',
  kind: 'pve',
  host: 'https://10.10.0.10:8006',
  port: 8006,
  tokenId: 'ops@pve!mcp',
  tokenSecretEnv: 'PVE_01_SECRET',
  allowWrites: true,
  tags: ['lab'],
};

const READONLY_TARGET: FleetTarget = {
  ...WRITABLE_TARGET,
  id: 'pve-ro',
  allowWrites: false,
};

const INVENTORY: FleetInventory = { targets: [WRITABLE_TARGET, READONLY_TARGET] };
const SIGNING_SECRET = 'test-hmac-signing-secret-0123456789abcdef';

const VIEWER_PRINCIPAL: ScopedPrincipal = {
  principalId: 'viewer-1',
  authMethod: 'jwt_pem',
  role: 'viewer',
  scopes: new Set(ROLE_DEFAULT_SCOPES.viewer),
  toolsetProfile: 'full',
};

const ADMIN_PRINCIPAL: ScopedPrincipal = {
  principalId: 'admin-1',
  authMethod: 'jwt_pem',
  role: 'admin',
  scopes: new Set(ROLE_DEFAULT_SCOPES.admin),
  toolsetProfile: 'full',
};

describe('REQ-017..REQ-020: Safe Mode triple-lock, Semaphore REST, SARIF 2.1.0 & remediation bundles', () => {
  it('REQ-017: enforces triple-lock write gate (global flag, per-target allow_writes, RBAC scope)', () => {
    expectSecError(
      () =>
        assertTripleLockWriteGate({
          globalAllowWrites: false,
          target: WRITABLE_TARGET,
          principal: ADMIN_PRINCIPAL,
          requiredScope: 'proxmox:mutate',
        }),
      'PERMISSION_DENIED',
      /WRITES_DISABLED: PROXMOX_ALLOW_WRITES/
    );

    expectSecError(
      () =>
        assertTripleLockWriteGate({
          globalAllowWrites: true,
          target: READONLY_TARGET,
          principal: ADMIN_PRINCIPAL,
          requiredScope: 'proxmox:mutate',
        }),
      'PERMISSION_DENIED',
      /WRITES_DISABLED: Target 'pve-ro' has allow_writes=false/
    );

    expectSecError(
      () =>
        assertTripleLockWriteGate({
          globalAllowWrites: true,
          target: WRITABLE_TARGET,
          principal: VIEWER_PRINCIPAL,
          requiredScope: 'proxmox:mutate',
        }),
      'PERMISSION_DENIED',
      /WRITES_DISABLED: Principal 'viewer-1' lacks scope 'proxmox:mutate'/
    );

    expect(() =>
      assertTripleLockWriteGate({
        globalAllowWrites: true,
        target: WRITABLE_TARGET,
        principal: ADMIN_PRINCIPAL,
        requiredScope: 'proxmox:mutate',
      })
    ).not.toThrow();
  });

  it('REQ-018: verifies plan HMAC/TTL, approval modes, protected tags, IaC HCL, snapshot, post-fix verify & rollback', async () => {
    const now = 1_766_000_000_000;
    const plan = createSignedRemediationPlan(
      {
        targetId: 'pve-01',
        action: 'enable_firewall',
        resourceId: 'vm-101',
        findingIds: ['PVE-SEC-04'],
        tags: [' PROD ', 'managed-by:opentofu'],
        ttlSeconds: 120,
      },
      SIGNING_SECRET,
      now
    );
    expect(plan.planId).toMatch(/^plan_[a-f0-9]{16}$/);
    expect(plan.createdAtMs).toBe(now);
    expect(plan.expiresAtMs).toBe(now + 120_000);
    expect(plan.signatureHex).toMatch(/^[a-f0-9]{64}$/);
    expect(plan.protectedTagHit).toBe(true);
    expect(plan.iacManaged).toBe(true);
    expect(plan.iacHclSnippet).toBe(
      [
        '# Managed by OpenTofu (bpg/proxmox) — prefer declarative change over live API mutation',
        '# Target: pve-01 | Resource: vm-101 | Requested action: enable_firewall',
        'resource "proxmox_virtual_environment_vm" "res_vm_101" {',
        '  node_name = "pve-01"',
        "  # Apply desired hardening/backup/firewall attribute here and run 'tofu plan'",
        '}',
      ].join('\n')
    );

    // TTL clamping boundaries: >300s -> 300s, <=0 -> 1s, omitted -> 300s
    const clampedHigh = createSignedRemediationPlan(
      {
        targetId: 'pve-01',
        action: 'a',
        resourceId: 'r1',
        findingIds: [],
        tags: [],
        ttlSeconds: 999,
      },
      SIGNING_SECRET,
      now
    );
    expect(clampedHigh.expiresAtMs).toBe(now + 300_000);
    expect(clampedHigh.iacHclSnippet).toBeUndefined();
    const clampedLow = createSignedRemediationPlan(
      {
        targetId: 'pve-01',
        action: 'a',
        resourceId: 'r2',
        findingIds: [],
        tags: [],
        ttlSeconds: 0,
      },
      SIGNING_SECRET,
      now
    );
    expect(clampedLow.expiresAtMs).toBe(now + 1000);
    expect(clampedLow.planId).not.toBe(clampedHigh.planId);
    const defaultTtl = createSignedRemediationPlan(
      { targetId: 'pve-01', action: 'a', resourceId: 'r1', findingIds: [], tags: [] },
      SIGNING_SECRET,
      now
    );
    expect(defaultTtl.expiresAtMs).toBe(now + 300_000);

    const rolledBackSnaps: string[] = [];
    const okCallbacks = {
      takePreSnapshot: async () => 'snap-001',
      applyMutation: async () => ({ firewall: 1 }),
      verifyPostFix: async () => true,
      rollback: async (snap: string) => {
        rolledBackSnaps.push(snap);
      },
    };

    // Exact boundary nowMs === expiresAtMs succeeds on non-IaC plan with zero warnings
    const exactBoundary = await executeSafeModePlan(
      clampedLow,
      SIGNING_SECRET,
      { approvalMode: 'auto', nowMs: clampedLow.expiresAtMs },
      okCallbacks
    );
    expect(exactBoundary.applied).toBe(true);
    expect(exactBoundary.warnings).toEqual([]);

    // Expired plan (nowMs > expiresAtMs) and forged TTL > 300s both fail closed
    await expectSecReject(
      executeSafeModePlan(
        plan,
        SIGNING_SECRET,
        { approvalMode: 'auto', overrideProtectedTags: true, nowMs: now + 301_000 },
        okCallbacks
      ),
      'PERMISSION_DENIED',
      /expired \(TTL <= 300s\)/
    );
    await expectSecReject(
      executeSafeModePlan(
        { ...plan, expiresAtMs: now + 301_000 },
        SIGNING_SECRET,
        { approvalMode: 'auto', overrideProtectedTags: true, nowMs: now + 1000 },
        okCallbacks
      ),
      'PERMISSION_DENIED',
      /expired \(TTL <= 300s\)/
    );

    // Tampered HMAC signature, mismatched hex length, tampered findingIds/tags fail closed
    await expectSecReject(
      executeSafeModePlan(
        { ...plan, signatureHex: '00'.repeat(32) },
        SIGNING_SECRET,
        { approvalMode: 'auto', overrideProtectedTags: true, nowMs: now + 1000 },
        okCallbacks
      ),
      'PERMISSION_DENIED',
      /HMAC(?:-SHA256)? signature/
    );
    await expectSecReject(
      executeSafeModePlan(
        { ...plan, signatureHex: 'abcd' },
        SIGNING_SECRET,
        { approvalMode: 'auto', overrideProtectedTags: true, nowMs: now + 1000 },
        okCallbacks
      ),
      'PERMISSION_DENIED',
      /HMAC(?:-SHA256)? signature/
    );
    await expectSecReject(
      executeSafeModePlan(
        { ...plan, findingIds: ['TAMPERED'] },
        SIGNING_SECRET,
        { approvalMode: 'auto', overrideProtectedTags: true, nowMs: now + 1000 },
        okCallbacks
      ),
      'PERMISSION_DENIED',
      /HMAC(?:-SHA256)? signature/
    );
    await expectSecReject(
      executeSafeModePlan(
        { ...plan, tags: ['tampered'] },
        SIGNING_SECRET,
        { approvalMode: 'auto', overrideProtectedTags: true, nowMs: now + 1000 },
        okCallbacks
      ),
      'PERMISSION_DENIED',
      /HMAC(?:-SHA256)? signature/
    );

    // Approval modes & protected tags fail closed with exact codes
    await expectSecReject(
      executeSafeModePlan(
        plan,
        SIGNING_SECRET,
        {
          approvalMode: 'code-only',
          approvalCode: 'WRONG',
          expectedApprovalCode: 'K7Q2-M9XD',
          overrideProtectedTags: true,
          nowMs: now + 1000,
        },
        okCallbacks
      ),
      'PERMISSION_DENIED',
      /Approval code mismatch/
    );
    await expectSecReject(
      executeSafeModePlan(
        plan,
        SIGNING_SECRET,
        { approvalMode: 'elicitation-required', overrideProtectedTags: true, nowMs: now + 1000 },
        okCallbacks
      ),
      'APPROVAL_UNAVAILABLE',
      /does not support human elicitation/
    );
    await expectSecReject(
      executeSafeModePlan(
        plan,
        SIGNING_SECRET,
        {
          approvalMode: 'code-only',
          approvalCode: 'K7Q2-M9XD',
          expectedApprovalCode: 'K7Q2-M9XD',
          nowMs: now + 1000,
        },
        okCallbacks
      ),
      'PERMISSION_DENIED',
      /Protected workload tags/
    );

    // Happy path applies, verifies post-fix, and emits IaC drift warning
    const applied = await executeSafeModePlan(
      plan,
      SIGNING_SECRET,
      {
        approvalMode: 'code-only',
        approvalCode: 'K7Q2-M9XD',
        expectedApprovalCode: 'K7Q2-M9XD',
        overrideProtectedTags: true,
        nowMs: now + 1000,
      },
      okCallbacks
    );
    expect(applied.applied).toBe(true);
    expect(applied.rolledBack).toBe(false);
    expect(applied.verified).toBe(true);
    expect(applied.warnings).toEqual([
      'IaC-managed resource detected; apply emitted bpg/proxmox HCL snippet to prevent OpenTofu drift.',
    ]);

    // Failed post-fix verification triggers automatic rollback (using real elicitation callback)
    const failedVerify = await executeSafeModePlan(
      plan,
      SIGNING_SECRET,
      {
        approvalMode: 'elicitation-required',
        elicitApproval: async () => true,
        overrideProtectedTags: true,
        nowMs: now + 1000,
      },
      { ...okCallbacks, verifyPostFix: async () => false }
    );
    expect(failedVerify.applied).toBe(false);
    expect(failedVerify.rolledBack).toBe(true);
    expect(failedVerify.verified).toBe(false);
    expect(failedVerify.warnings[1]).toBe(
      'Post-fix verification failed; automatic rollback executed using snap-001.'
    );
    expect(rolledBackSnaps).toContain('snap-001');

    // Thrown mutation triggers automatic rollback
    const thrownMutation = await executeSafeModePlan(
      plan,
      SIGNING_SECRET,
      { approvalMode: 'auto', overrideProtectedTags: true, nowMs: now + 1000 },
      {
        ...okCallbacks,
        applyMutation: async () => {
          throw new Error('PVE 500 write failed');
        },
      }
    );
    expect(thrownMutation.applied).toBe(false);
    expect(thrownMutation.rolledBack).toBe(true);
    expect(thrownMutation.verified).toBe(false);
    expect(thrownMutation.warnings[1]).toBe(
      'Mutation failed (PVE 500 write failed); automatic rollback executed using snap-001.'
    );

    const thrownStringMutation = await executeSafeModePlan(
      createSignedRemediationPlan(
        {
          targetId: 'pve-01',
          action: 'noop',
          resourceId: 'vm-1',
          findingIds: [],
          tags: [],
        },
        SIGNING_SECRET
      ),
      SIGNING_SECRET,
      { approvalMode: 'auto' },
      {
        ...okCallbacks,
        applyMutation: async () => {
          throw 'raw-string-boom' as unknown as Error;
        },
      }
    );
    expect(thrownStringMutation.rolledBack).toBe(true);
    expect(thrownStringMutation.warnings[0]).toContain('raw-string-boom');

    // Exact remediation bundle verification (kills all static template mutants)
    const bundle = generateRemediationBundle([WRITABLE_TARGET], ['PVE-SEC-04', 'PVE-SEC-05']);
    expect(bundle.ansibleInventoryYaml).toBe(
      [
        'all:',
        '  children:',
        '    proxmox_fleet:',
        '      hosts:',
        '        pve-01:\n          ansible_host: 10.10.0.10\n          proxmox_kind: pve',
      ].join('\n')
    );
    expect(bundle.ansiblePlaybookYaml).toBe(
      [
        '---',
        '- name: Proxmox Fleet Curated Hardening (PVE-SEC-04, PVE-SEC-05)',
        '  hosts: proxmox_fleet',
        '  become: true',
        '  tasks:',
        '    - name: Ensure chrony time synchronization is active',
        '      ansible.builtin.service:',
        '        name: chrony',
        '        state: started',
        '        enabled: true',
        '    - name: Ensure QEMU guest-agent package is present on Linux guests',
        '      ansible.builtin.package:',
        '        name: qemu-guest-agent',
        '        state: present',
      ].join('\n')
    );
    expect(bundle.opentofuHcl).toBe(
      [
        '# Generated by @sinfallas/mcp-proxmox-rest for findings: PVE-SEC-04, PVE-SEC-05',
        'terraform {',
        '  required_providers {',
        '    proxmox = {',
        '      source  = "bpg/proxmox"',
        '      version = ">= 0.70.0"',
        '    }',
        '  }',
        '}',
      ].join('\n')
    );

    const emptyBundle = generateRemediationBundle([], []);
    expect(emptyBundle.ansibleInventoryYaml).toContain('        # Add targets from 0600 inventory');
    expect(emptyBundle.ansiblePlaybookYaml).toContain('(baseline-hardening)');
    expect(emptyBundle.opentofuHcl).toContain('for findings: baseline-hardening');
  });

  it('REQ-019: enforces Semaphore template allowlist and mandatory --check receipt before live apply', async () => {
    const calls: Array<{
      url: string;
      method: string;
      headers: Readonly<Record<string, string>>;
      body?: string;
    }> = [];
    const semFetch: SemaphoreFetchFn = async (url, init) => {
      calls.push({
        url,
        method: init.method,
        headers: init.headers,
        ...(init.body !== undefined ? { body: init.body } : {}),
      });
      if (url.endsWith('/templates')) {
        return {
          status: 200,
          ok: true,
          text: async () =>
            JSON.stringify([
              { id: 10, name: 'harden-pve', playbook: 'harden.yml' },
              { id: 99, name: 'dangerous-wipe', playbook: 'wipe.yml' },
            ]),
        };
      }
      if (url.endsWith('/tasks/501') && init.method === 'GET') {
        return {
          status: 200,
          ok: true,
          text: async () =>
            JSON.stringify({
              id: 501,
              template_id: 10,
              status: 'success',
              dry_run: true,
              end: new Date().toISOString(),
            }),
        };
      }
      if (url.includes('project/999')) {
        return {
          status: 502,
          ok: false,
          text: async () => `Bad Gateway Bearer leaked-sem-tok ${'X'.repeat(250)}`,
        };
      }
      return {
        status: 201,
        ok: true,
        text: async () => JSON.stringify({ id: 501, status: 'waiting' }),
      };
    };

    const client = new SemaphoreRestClient({
      baseUrl: 'https://semaphore.corp.local',
      apiToken: 'sem-secret-token',
      projectId: 1,
      allowedTemplateIds: [10],
      fetchFn: semFetch,
    });

    const allowed = await client.listAllowlistedTemplates();
    expect(allowed).toEqual([{ id: 10, name: 'harden-pve', playbook: 'harden.yml' }]);
    expect(calls[0]).toEqual({
      url: 'https://semaphore.corp.local/api/project/1/templates',
      method: 'GET',
      headers: {
        Authorization: 'Bearer sem-secret-token',
        Accept: 'application/json',
      },
    });

    // Disallowed template ID fails closed
    await expectSecReject(
      client.dispatchTemplate({ templateId: 99, mode: 'check' }),
      'PERMISSION_DENIED',
      /Semaphore template ID 99 is outside SEMAPHORE_ALLOWED_TEMPLATE_IDS/
    );

    // Apply without prior --check receipt fails closed
    await expectSecReject(
      client.dispatchTemplate({ templateId: 10, mode: 'apply' }),
      'PERMISSION_DENIED',
      /Semaphore live apply requires a prior --check dry_run_task_id receipt/
    );

    // Check succeeds with exact headers & default message, then apply with receipt succeeds
    const checkReceipt = await client.dispatchTemplate({ templateId: 10, mode: 'check' });
    expect(checkReceipt).toEqual({ taskId: 501, templateId: 10, mode: 'check', status: 'waiting' });
    expect(calls[1]).toEqual({
      url: 'https://semaphore.corp.local/api/project/1/tasks',
      method: 'POST',
      headers: {
        Authorization: 'Bearer sem-secret-token',
        Accept: 'application/json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        template_id: 10,
        dry_run: true,
        params: { dry_run: true },
        message: 'mcp-proxmox-rest (check)',
      }),
    });

    const applyReceipt = await client.dispatchTemplate({
      templateId: 10,
      mode: 'apply',
      dryRunTaskId: checkReceipt.taskId,
      message: 'Approved apply',
    });
    expect(applyReceipt.mode).toBe('apply');
    expect(calls[2]!.method).toBe('GET');
    expect(calls[2]!.url).toBe('https://semaphore.corp.local/api/project/1/tasks/501');
    expect(JSON.parse(calls[3]!.body!)).toEqual({
      template_id: 10,
      dry_run: false,
      params: { dry_run: false },
      message: 'Approved apply',
    });

    // HTTP error redacts secrets and truncates body <= 200 chars
    const failingSem = new SemaphoreRestClient({
      baseUrl: 'https://semaphore.corp.local',
      apiToken: 'sem-secret-token',
      projectId: 999,
      allowedTemplateIds: [10],
      fetchFn: semFetch,
    });
    try {
      await failingSem.dispatchTemplate({ templateId: 10, mode: 'check' });
      expect.fail('Expected transport error');
    } catch (err) {
      const sec = err as ProxmoxSecurityError;
      expect(sec.code).toBe('TRANSPORT_ERROR');
      expect(sec.exitCode).toBe(EXIT_TRANSPORT);
      expect(sec.message).toContain('Semaphore HTTP 502:');
      expect(sec.message).toContain('[REDACTED]');
      expect(sec.message.length).toBeLessThan(240);
    }

    // Non-array template response returns [], empty task response uses defaults, default fetch constructs
    const emptySem = new SemaphoreRestClient({
      baseUrl: 'https://semaphore.corp.local',
      apiToken: 'sem-secret-token',
      projectId: 2,
      allowedTemplateIds: [10],
      fetchFn: async () => ({ status: 200, ok: true, text: async () => '{}' }),
    });
    expect(await emptySem.listAllowlistedTemplates()).toEqual([]);
    const fallbackTask = await emptySem.dispatchTemplate({ templateId: 10, mode: 'check' });
    expect(fallbackTask).toEqual({ taskId: 0, templateId: 10, mode: 'check', status: 'waiting' });
    expect(
      new SemaphoreRestClient({
        baseUrl: 'https://semaphore.corp.local',
        apiToken: 'sem-tok',
        projectId: 1,
        allowedTemplateIds: [],
      })
    ).toBeDefined();
  });

  it('REQ-020: writes local 0600 SARIF 2.1.0 + Ops/HostGrid Federation Bundle v1 with .sha256', () => {
    const dir = makeTempDir();
    const cis = evaluateCisAudit({
      checks: {
        'PVE-SEC-01': false, // CRITICAL
        'PVE-SEC-02': true, // PASS (must be excluded from results)
        'PVE-SEC-06': false, // HIGH
        'PVE-SEC-09': false, // MEDIUM
        'PVE-STOR-05': false, // LOW
      },
      forbiddenEndpoints: ['access_tfa'],
    });
    expect(cis.passed).toBe(1);
    expect(cis.failed).toBeGreaterThan(0);
    expect(cis.failClosed).toBeGreaterThan(0);

    const sarif = buildSarif210Report('pve-prod-01', cis);
    expect(sarif.$schema).toBe('https://json.schemastore.org/sarif-2.1.0.json');
    expect(sarif.version).toBe('2.1.0');
    const runs = sarif.runs as Array<Record<string, unknown>>;
    const driver = (runs[0]!.tool as Record<string, Record<string, unknown>>).driver!;
    expect(driver.name).toBe('@sinfallas/mcp-proxmox-rest');
    expect(driver.version).toBe(CLI_VERSION);
    const rules = driver.rules as Array<Record<string, unknown>>;
    expect(rules).toHaveLength(30);
    expect(rules[0]).toEqual({
      id: 'PVE-SEC-01',
      name: 'Disable root@pam API token usage for automation',
      shortDescription: { text: 'Disable root@pam API token usage for automation' },
      properties: { severity: 'CRITICAL', domain: 'PVE-SEC' },
    });

    const results = runs[0]!.results as Array<Record<string, unknown>>;
    expect(results).toHaveLength(cis.failed + cis.failClosed);
    expect(results.some((r) => r.ruleId === 'PVE-SEC-02')).toBe(false);

    const byRule = new Map(results.map((r) => [r.ruleId as string, r]));
    const sec01 = byRule.get('PVE-SEC-01')!;
    expect(sec01.level).toBe('error');
    expect((sec01.message as Record<string, string>).text).toBe(
      'Disable root@pam API token usage for automation (FAIL: Hardening gap detected.)'
    );
    expect(sec01.locations).toEqual([
      { physicalLocation: { artifactLocation: { uri: 'proxmox://pve-prod-01/pve-sec' } } },
    ]);
    expect(sec01.properties).toEqual({
      severity: 'CRITICAL',
      status: 'FAIL',
      domain: 'PVE-SEC',
    });
    const expectedFp = crypto
      .createHash('sha256')
      .update('pve-prod-01:PVE-SEC-01', 'utf8')
      .digest('hex');
    expect((sec01.partialFingerprints as Record<string, string>).primaryLocationLineHash).toBe(
      expectedFp
    );
    expect(byRule.get('PVE-SEC-06')!.level).toBe('error');
    expect(byRule.get('PVE-SEC-09')!.level).toBe('warning');
    expect(byRule.get('PVE-STOR-05')!.level).toBe('note');

    const bundle = buildFederationBundleV1('pve-prod-01', cis, ['pve-01.corp.local']);
    expect(bundle.schema_version).toBe('1.0');
    expect(bundle.producer).toBe('@sinfallas/mcp-proxmox-rest');
    expect(bundle.producer_version).toBe(CLI_VERSION);
    expect(bundle.target_id).toBe('pve-prod-01');
    expect(bundle.hostgrid_correlation_hosts).toEqual(['pve-01.corp.local']);
    expect(bundle.cis_summary).toEqual({
      total: cis.totalDirectives,
      passed: cis.passed,
      failed: cis.failed,
      fail_closed: cis.failClosed,
      score_percent: cis.scorePercent,
    });

    const exported = writeComplianceArtifacts0600(dir, 'pve/prod.01', cis, ['pve-01.corp.local']);
    expect(exported.sarifPath).toBe(path.join(dir, 'pve_prod_01.sarif'));
    expect(exported.findingCount).toBe(cis.failed + cis.failClosed);
    expect(fs.statSync(exported.sarifPath).mode & 0o777).toBe(0o600);
    expect(fs.statSync(exported.sarifSha256Path).mode & 0o777).toBe(0o600);
    const actualSarifText = fs.readFileSync(exported.sarifPath, 'utf8');
    const actualSha = crypto.createHash('sha256').update(actualSarifText, 'utf8').digest('hex');
    expect(exported.sarifSha256).toBe(actualSha);
    expect(fs.readFileSync(exported.sarifSha256Path, 'utf8')).toBe(`${actualSha}\n`);
    expect(exported.federationPath).toBe(path.join(dir, 'pve_prod_01.federation.json'));
    expect(fs.statSync(exported.federationPath!).mode & 0o777).toBe(0o600);

    const sarifOnly = writeComplianceArtifacts0600(dir, 'pve-only', cis);
    expect(sarifOnly.federationPath).toBeUndefined();
    expect(sarifOnly.sarifPath).toBe(path.join(dir, 'pve-only.sarif'));
    expect(sarifOnly.findingCount).toBe(cis.failed + cis.failClosed);
  });

  it('REQ-017..REQ-020: wires Wave 3 handlers end-to-end through MCP SDK InMemoryTransport', async () => {
    const dir = makeTempDir();
    const semClient = new SemaphoreRestClient({
      baseUrl: 'https://semaphore.corp.local',
      apiToken: 'sem-tok',
      projectId: 1,
      allowedTemplateIds: [10],
      fetchFn: async (url) => ({
        status: 200,
        ok: true,
        text: async () =>
          url.endsWith('/templates')
            ? JSON.stringify([{ id: 10, name: 'harden', playbook: 'harden.yml' }])
            : JSON.stringify({ id: 77, status: 'waiting' }),
      }),
    });

    const emittedCodes = new Map<string, string>();
    const handlers = createWave3Handlers({
      planSigningSecret: SIGNING_SECRET,
      approvalMode: 'code-only',
      exportDir: dir,
      approvalCodeNotifier: (info) => {
        emittedCodes.set(info.planId, info.approvalCode);
      },
      semaphoreClient: semClient,
      safeModeCallbacks: {
        takePreSnapshot: async () => 'snap-sdk-1',
        applyMutation: async () => ({ changed: true }),
        verifyPostFix: async () => true,
        rollback: async () => undefined,
      },
      nowMs: () => 1_766_000_000_000,
    });

    const server = createProxmoxMcpServer({
      inventory: INVENTORY,
      allowWrites: true,
      principal: ADMIN_PRINCIPAL,
      handlers,
    });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'wave3-sdk-client', version: '1.0.0' });
    await server.connect(st);
    await client.connect(ct);
    try {
      const planRes = await client.callTool({
        name: 'proxmox_plan_remediation',
        arguments: {
          params: {
            targetId: 'pve-01',
            action: 'fix_backup',
            resourceId: 'vm-105',
            findingIds: ['PBS-BAK-01'],
            tags: ['lab'],
          },
        },
      });
      const planEnv = planRes.structuredContent as Record<string, unknown>;
      expect(planEnv.ok).toBe(true);
      expect(planEnv.warnings).toEqual([]);
      const plan = planEnv.data as Record<string, unknown>;
      const planId = String(plan.plan_id);
      expect(planId).toMatch(/^plan_[a-f0-9]{16}$/);
      expect(plan).not.toHaveProperty('approvalCode');
      expect(plan).not.toHaveProperty('signatureHex');

      const applyRes = await client.callTool({
        name: 'proxmox_apply_planned_change',
        arguments: {
          params: { plan_id: planId, approval_code: emittedCodes.get(planId)! },
        },
      });
      const applyEnv = applyRes.structuredContent as Record<string, unknown>;
      expect(applyEnv.ok).toBe(true);
      expect(applyEnv.status).toBe('OK');
      expect(applyEnv.warnings).toEqual([]);

      const bundleRes = await client.callTool({
        name: 'proxmox_export_remediation_bundle',
        arguments: { params: { finding_ids: ['PBS-BAK-01'] } },
      });
      const bundleEnv = bundleRes.structuredContent as Record<string, unknown>;
      expect(bundleEnv.ok).toBe(true);
      expect(bundleEnv.warnings).toEqual([]);

      const sarifRes = await client.callTool({
        name: 'proxmox_export_compliance_sarif',
        arguments: {
          target_id: 'pve-01',
          params: { output_dir: dir, host_fqdns: ['pve-01.local'] },
        },
      });
      const sarifEnv = sarifRes.structuredContent as Record<string, unknown>;
      expect(sarifEnv.ok).toBe(true);
      expect((sarifEnv.data as Record<string, unknown>).sarifPath).toBe(
        path.join(fs.realpathSync(dir), 'pve-01.sarif')
      );

      const semList = await client.callTool({
        name: 'proxmox_semaphore_list_templates',
        arguments: {},
      });
      const semListEnv = semList.structuredContent as Record<string, unknown>;
      expect(semListEnv.ok).toBe(true);
      expect(semListEnv.data).toEqual({
        templates: [{ id: 10, name: 'harden', playbook: 'harden.yml' }],
      });

      const semCheck = await client.callTool({
        name: 'proxmox_semaphore_run_template',
        arguments: { params: { template_id: 10, mode: 'check' } },
      });
      expect((semCheck.structuredContent as Record<string, unknown>).ok).toBe(true);

      // Unknown target and unconfigured optional deps fail cleanly with exact envelopes
      const unconfigured = createWave3Handlers({
        planSigningSecret: SIGNING_SECRET,
        approvalCodeNotifier: () => undefined,
      });
      const ctx = {
        inventory: INVENTORY,
        toolsetProfile: 'full' as const,
        allowWrites: true,
        principal: ADMIN_PRINCIPAL,
      };
      expect(await unconfigured.proxmox_semaphore_list_templates!({}, ctx)).toEqual({
        ok: false,
        tool: 'proxmox_semaphore_list_templates',
        status: 'NOT_CONFIGURED',
        summary: 'Semaphore REST connector is not configured.',
        data: {},
        warnings: [],
      });
      expect(await unconfigured.proxmox_semaphore_run_template!({}, ctx)).toEqual({
        ok: false,
        tool: 'proxmox_semaphore_run_template',
        status: 'NOT_CONFIGURED',
        summary: 'Semaphore REST connector is not configured.',
        data: {},
        warnings: [],
      });
      const missingTargetPlan = (
        await unconfigured.proxmox_plan_remediation!(
          {
            params: {
              targetId: 'missing',
              action: 'fix',
              resourceId: 'r',
              findingIds: [],
              tags: [],
            },
          },
          ctx
        )
      ).data;
      expect(
        await unconfigured.proxmox_apply_planned_change!(
          { params: { plan_id: String(missingTargetPlan.plan_id) } },
          ctx
        )
      ).toEqual({
        ok: false,
        tool: 'proxmox_apply_planned_change',
        status: 'ERROR',
        summary: "Unknown target 'missing'.",
        data: {},
        warnings: [],
      });
      const validPlanUnconf = (
        await unconfigured.proxmox_plan_remediation!(
          {
            params: {
              targetId: 'pve-01',
              action: 'fix',
              resourceId: 'r',
              findingIds: [],
              tags: [],
            },
          },
          ctx
        )
      ).data;
      expect(
        await unconfigured.proxmox_apply_planned_change!(
          { params: { plan_id: String(validPlanUnconf.plan_id) } },
          ctx
        )
      ).toEqual({
        ok: false,
        tool: 'proxmox_apply_planned_change',
        status: 'NOT_CONFIGURED',
        summary: 'Safe Mode callbacks not configured.',
        data: {},
        warnings: [],
      });

      // Principal scope enforcement + default approvalMode ('code-only') + elicitation + protected tags
      await expectSecReject(
        Promise.resolve(
          unconfigured.proxmox_apply_planned_change!(
            { params: { plan_id: String(validPlanUnconf.plan_id) } },
            { ...ctx, principal: VIEWER_PRINCIPAL }
          )
        ),
        'PERMISSION_DENIED',
        /lacks scope/
      );

      const rbCodes = new Map<string, string>();
      const rbHandlers = createWave3Handlers({
        planSigningSecret: SIGNING_SECRET,
        semaphoreClient: semClient,
        approvalCodeNotifier: (info) => {
          rbCodes.set(info.planId, info.approvalCode);
        },
        safeModeCallbacks: {
          takePreSnapshot: async () => 'snap-rb',
          applyMutation: async () => ({ ok: true }),
          verifyPostFix: async () => false,
          rollback: async () => undefined,
        },
      });
      const makeProdPlan = async (h: typeof rbHandlers) =>
        String(
          (
            await h.proxmox_plan_remediation!(
              {
                params: {
                  targetId: 'pve-01',
                  action: 'fix',
                  resourceId: 'vm-2',
                  findingIds: [],
                  tags: ['prod'],
                },
              },
              ctx
            )
          ).data.plan_id
        );

      const prodPlanId1 = await makeProdPlan(rbHandlers);
      // Default approvalMode ('code-only') rejects missing approval_code
      await expectSecReject(
        Promise.resolve(
          rbHandlers.proxmox_apply_planned_change!(
            { params: { plan_id: prodPlanId1, override_protected_tags: true } },
            ctx
          )
        ),
        'PERMISSION_DENIED',
        /Approval code mismatch/
      );

      // Protected tag without override_protected_tags=true rejects (after consuming plan)
      const prodPlanId2 = await makeProdPlan(rbHandlers);
      await expectSecReject(
        Promise.resolve(
          rbHandlers.proxmox_apply_planned_change!(
            { params: { plan_id: prodPlanId2, approval_code: rbCodes.get(prodPlanId2) } },
            ctx
          )
        ),
        'PERMISSION_DENIED',
        /Protected workload tags/
      );

      // Elicitation-required mode enforces real server-side elicitApproval callback
      const elicHandlers = createWave3Handlers({
        planSigningSecret: SIGNING_SECRET,
        approvalMode: 'elicitation-required',
        safeModeCallbacks: {
          takePreSnapshot: async () => 'snap-el',
          applyMutation: async () => ({ ok: true }),
          verifyPostFix: async () => true,
          rollback: async () => undefined,
        },
      });
      const elicPlanId1 = await makeProdPlan(elicHandlers);
      await expectSecReject(
        Promise.resolve(
          elicHandlers.proxmox_apply_planned_change!(
            { params: { plan_id: elicPlanId1, override_protected_tags: true } },
            ctx
          )
        ),
        'APPROVAL_UNAVAILABLE',
        /does not support human elicitation/
      );
      const elicPlanId2 = await makeProdPlan(elicHandlers);
      const elicOk = await elicHandlers.proxmox_apply_planned_change!(
        { params: { plan_id: elicPlanId2, override_protected_tags: true } },
        { ...ctx, elicitApproval: async () => true }
      );
      expect(elicOk.ok).toBe(true);

      // Rollback envelope propagates status ERROR and warnings
      const prodPlanId3 = await makeProdPlan(rbHandlers);
      const rbRes = await rbHandlers.proxmox_apply_planned_change!(
        {
          params: {
            plan_id: prodPlanId3,
            approval_code: rbCodes.get(prodPlanId3),
            override_protected_tags: true,
          },
        },
        { ...ctx, principal: ADMIN_PRINCIPAL }
      );
      expect(rbRes.ok).toBe(false);
      expect(rbRes.status).toBe('ERROR');
      expect(rbRes.summary).toContain('Rolled back');
      expect(rbRes.warnings).toEqual([
        'Post-fix verification failed; automatic rollback executed using snap-rb.',
      ]);

      // RO semaphore block on mode=apply enforces triple-lock write gate (mode=check is allowed)
      await expectSecReject(
        Promise.resolve(
          rbHandlers.proxmox_semaphore_run_template!(
            { params: { template_id: 10, mode: 'apply', dry_run_task_id: 99 } },
            { ...ctx, allowWrites: false }
          )
        ),
        'PERMISSION_DENIED',
        /WRITES_DISABLED/
      );

      // Default finding_ids -> baseline-hardening; default output_dir -> confined /tmp/mcp-proxmox-exports
      const defaultBundle = await rbHandlers.proxmox_export_remediation_bundle!({}, ctx);
      expect(defaultBundle.ok).toBe(true);
      expect(defaultBundle.data.ansiblePlaybookYaml).toContain('(baseline-hardening)');

      const defaultSarif = await rbHandlers.proxmox_export_compliance_sarif!({}, ctx);
      expect(defaultSarif.ok).toBe(true);
      expect(String(defaultSarif.data.sarifPath)).toContain('/tmp/mcp-proxmox-exports/');
    } finally {
      await client.close();
      await server.close();
    }
  });
});
