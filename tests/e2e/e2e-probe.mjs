#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Real Streamable HTTP + MCP SDK Client E2E probe exercising ALL 30/30 MCP tools across PVE, PBS, PDM & Semaphore + Safe Mode live mutations (REQ-073, REQ-121, REQ-132).

import * as http from 'node:http';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';

const HOST = process.env.E2E_TARGET_HOST ?? '127.0.0.1';
const PORT = Number.parseInt(process.env.E2E_TARGET_PORT ?? '18787', 10);
const ADMIN_TOKEN = process.env.E2E_ADMIN_TOKEN ?? '';
const VIEWER_TOKEN = process.env.E2E_VIEWER_TOKEN ?? '';
const MODE = process.env.E2E_MODE ?? 'ro';
const SSH_KEY =
  'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl e2e@lab';

function assert(cond, msg) {
  if (!cond) {
    throw new Error(`E2E ASSERTION FAILED: ${msg}`);
  }
}

function rawHttp(method, reqPath, headers = {}, body = undefined) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { hostname: HOST, port: PORT, method, path: reqPath, headers },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () =>
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          })
        );
      }
    );
    req.on('error', reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

async function connectMcp(bearerToken) {
  const client = new Client({ name: 'e2e-probe', version: '3.0.2' });
  const transport = new StreamableHTTPClientTransport(new URL(`http://${HOST}:${PORT}/mcp`), {
    requestInit: {
      headers: { Authorization: `Bearer ${bearerToken}` },
    },
  });
  await client.connect(transport);
  return {
    client,
    close: async () => {
      await client.close();
      await transport.close();
    },
  };
}

async function callAndExpectOk(client, name, args, calledSet) {
  const res = await client.callTool({ name, arguments: args });
  calledSet.add(name);
  const env = res.structuredContent;
  assert(env?.ok === true, `Expected ok=true for ${name}, got: ${JSON.stringify(env)}`);
  return env;
}

async function runReadOnly30ToolSweep() {
  // 1. /healthz, Host allowlist, Origin & auth checks
  const hz = await rawHttp('GET', '/healthz', { Host: `127.0.0.1:${PORT}` });
  assert(hz.status === 200 && JSON.parse(hz.body).status === 'ok', `Expected /healthz 200`);
  const lh = await rawHttp('GET', '/healthz', { Host: `localhost:${PORT}` });
  assert(lh.status === 200, `Expected Host localhost:${PORT} -> 200, got ${lh.status}`);
  const badHost = await rawHttp('GET', '/healthz', { Host: 'attacker.evil' });
  assert(badHost.status === 403, `Expected forged Host 403, got ${badHost.status}`);
  const badOrigin = await rawHttp('GET', '/healthz', {
    Host: `127.0.0.1:${PORT}`,
    Origin: 'https://evil.example',
  });
  assert(badOrigin.status === 403, `Expected disallowed Origin 403, got ${badOrigin.status}`);
  const unauth = await rawHttp('POST', '/mcp', { 'Content-Type': 'application/json' }, '{}');
  assert(unauth.status === 401, `Expected unauth /mcp 401, got ${unauth.status}`);

  // 2. Real MCP SDK Client (admin): verify 30/30 tools listed and invoke ALL 30/30 tools!
  const admin = await connectMcp(ADMIN_TOKEN);
  const exercised = new Set();
  try {
    const listed = await admin.client.listTools();
    assert(listed.tools.length === 30, `Expected 30 tools for admin, got ${listed.tools.length}`);

    await callAndExpectOk(admin.client, 'proxmox_list_targets', {}, exercised);
    const health = await callAndExpectOk(
      admin.client,
      'proxmox_get_cluster_health',
      { target_id: 'pve-e2e' },
      exercised
    );
    assert(
      health.data?.quorate === true && health.data?.nodeCount === 3,
      'PVE replay cluster health'
    );

    // Also verify PBS & PDM targets live over TLS 1.3!
    const pdmHealth = await callAndExpectOk(
      admin.client,
      'proxmox_get_cluster_health',
      { target_id: 'pdm-e2e' },
      exercised
    );
    assert(
      pdmHealth.data?.nodeCount === 2,
      `Expected PDM 2 remotes, got ${JSON.stringify(pdmHealth.data)}`
    );

    await callAndExpectOk(
      admin.client,
      'proxmox_inspect_storage_and_ceph',
      { target_id: 'pve-e2e' },
      exercised
    );
    await callAndExpectOk(
      admin.client,
      'proxmox_inspect_workloads',
      { target_id: 'pve-e2e' },
      exercised
    );
    await callAndExpectOk(
      admin.client,
      'proxmox_inspect_network_and_firewall',
      { target_id: 'pve-e2e' },
      exercised
    );
    await callAndExpectOk(
      admin.client,
      'proxmox_inspect_ha_and_replication',
      { target_id: 'pve-e2e' },
      exercised
    );
    await callAndExpectOk(
      admin.client,
      'proxmox_inspect_pbs_datastores',
      { target_id: 'pbs-e2e' },
      exercised
    );
    await callAndExpectOk(
      admin.client,
      'proxmox_audit_backup_coverage',
      { target_id: 'pve-e2e' },
      exercised
    );
    await callAndExpectOk(
      admin.client,
      'proxmox_inspect_snapshots_and_orphans',
      { target_id: 'pve-e2e' },
      exercised
    );
    await callAndExpectOk(
      admin.client,
      'proxmox_get_task_logs',
      { target_id: 'pve-e2e' },
      exercised
    );
    await callAndExpectOk(
      admin.client,
      'proxmox_run_360_diagnostics',
      { target_id: 'pve-e2e' },
      exercised
    );
    await callAndExpectOk(
      admin.client,
      'proxmox_query_readonly',
      { target_id: 'pve-e2e', params: { path: '/api2/json/version' } },
      exercised
    );
    await callAndExpectOk(
      admin.client,
      'proxmox_run_cis_audit',
      { target_id: 'pve-e2e' },
      exercised
    );
    const pdmCis = await callAndExpectOk(
      admin.client,
      'proxmox_run_cis_audit',
      { target_id: 'pdm-e2e' },
      exercised
    );
    assert(pdmCis.data?.notApplicable === 30, 'PDM CIS must be 30/30 NOT_APPLICABLE');

    await callAndExpectOk(
      admin.client,
      'proxmox_check_fleet_cves',
      { target_id: 'pve-e2e' },
      exercised
    );
    await callAndExpectOk(
      admin.client,
      'proxmox_diff_config',
      {
        target_id: 'pve-e2e',
        params: { baseline_path: '/config/baselines/golden.json', live_config: { quorate: true } },
      },
      exercised
    );
    await callAndExpectOk(
      admin.client,
      'proxmox_evaluate_change_blast_radius',
      {
        target_id: 'pve-e2e',
        params: { action: 'evacuate_node', target_node: 'pve-node-1', nodesRemovedByAction: 0 },
      },
      exercised
    );
    await callAndExpectOk(
      admin.client,
      'proxmox_audit_vmware_migration',
      {
        params: {
          phase: 'pre_migration',
          vmName: 'vm-101',
          diskSizeGb: 40,
          targetStorageFreeGb: 200,
          virtioDriversReady: true,
          scsiController: 'virtio-scsi-single',
          nicModel: 'virtio',
          efiDiskConfigured: true,
          vlanMapped: true,
        },
      },
      exercised
    );
    await callAndExpectOk(
      admin.client,
      'proxmox_search_docs',
      { params: { query: 'firewall' } },
      exercised
    );
    await callAndExpectOk(
      admin.client,
      'proxmox_get_doc_topic',
      { params: { doc_path_or_url: '/cluster/firewall/options', product: 'pve' } },
      exercised
    );
    await callAndExpectOk(
      admin.client,
      'proxmox_export_compliance_sarif',
      { target_id: 'pve-e2e', params: { output_dir: '/tmp/exports' } },
      exercised
    );
    await callAndExpectOk(
      admin.client,
      'proxmox_export_remediation_bundle',
      { target_id: 'pve-e2e' },
      exercised
    );
    await callAndExpectOk(admin.client, 'proxmox_semaphore_list_templates', {}, exercised);

    // Dry-run & planning tools (all 6 mutation tools exercised cleanly in RO mode!)
    const planEnv = await callAndExpectOk(
      admin.client,
      'proxmox_plan_remediation',
      { target_id: 'pve-e2e', params: { action: 'enable_datacenter_firewall' } },
      exercised
    );
    const planData = planEnv.data ?? {};
    assert(
      typeof planData.plan_id === 'string' && planData.plan_id.startsWith('plan_'),
      'Expected plan_id'
    );
    assert(
      !('approvalCode' in planData) && !('signatureHex' in planData),
      'No secret leakage in plan'
    );

    const blockedApply = await admin.client.callTool({
      name: 'proxmox_apply_planned_change',
      arguments: { target_id: 'pve-e2e', params: { plan_id: planData.plan_id } },
    });
    exercised.add('proxmox_apply_planned_change');
    assert(
      blockedApply.structuredContent?.status === 'WRITES_DISABLED',
      `Expected WRITES_DISABLED, got ${JSON.stringify(blockedApply.structuredContent)}`
    );

    // Protected VM 101 blocked; non-prod LXC 201 dry_run succeeds
    const prodBlocked = await admin.client.callTool({
      name: 'proxmox_manage_snapshot',
      arguments: {
        target_id: 'pve-e2e',
        dry_run: true,
        params: { action: 'create', node: 'pve-node-1', kind: 'qemu', vmid: 101, snapname: 'e2e1' },
      },
    });
    assert(
      prodBlocked.structuredContent?.ok === false &&
        /protected/i.test(String(prodBlocked.structuredContent?.summary ?? '')),
      'Expected prod VM 101 blocked'
    );
    await callAndExpectOk(
      admin.client,
      'proxmox_manage_snapshot',
      {
        target_id: 'pve-e2e',
        dry_run: true,
        params: { action: 'create', node: 'pve-node-1', kind: 'lxc', vmid: 201, snapname: 'e2e1' },
      },
      exercised
    );
    await callAndExpectOk(
      admin.client,
      'proxmox_trigger_backup_or_verify',
      {
        target_id: 'pve-e2e',
        dry_run: true,
        params: { mode: 'vzdump', node: 'pve-node-1', vmid: 201 },
      },
      exercised
    );
    await callAndExpectOk(
      admin.client,
      'proxmox_live_migrate_workload',
      {
        target_id: 'pve-e2e',
        dry_run: true,
        params: { node: 'pve-node-1', kind: 'lxc', vmid: 201, target_node: 'pve-node-2' },
      },
      exercised
    );
    await callAndExpectOk(
      admin.client,
      'proxmox_semaphore_run_template',
      { target_id: 'pve-e2e', dry_run: true, params: { template_id: 10, mode: 'check' } },
      exercised
    );
    await callAndExpectOk(
      admin.client,
      'proxmox_provision_guest',
      {
        target_id: 'pve-e2e',
        dry_run: true,
        params: {
          kind: 'lxc',
          node: 'pve-node-1',
          hostname: 'e2e-ct-dry',
          storage: 'local-lvm',
          ostemplate: 'local:vztmpl/ubuntu-26.04-standard_26.04-1_amd64.tar.zst',
          network: { bridge: 'vmbr0', ip: 'dhcp' },
          ssh_public_keys: SSH_KEY,
        },
      },
      exercised
    );

    const blueprintRes = await callAndExpectOk(
      admin.client,
      'proxmox_export_guest_blueprint',
      {
        target_id: 'pve-e2e',
        params: {
          node: 'pve-node-1',
          kind: 'lxc',
          vmid: 201,
          purpose: 'pre_delete',
          write_file: false,
        },
      },
      exercised
    );
    assert(
      blueprintRes.data?.manifest?.kind === 'proxmox_guest_manifest' &&
        blueprintRes.data?.manifest?.decommission_gate?.config_rehydratable === true,
      `Expected valid pre_delete guest manifest, got ${JSON.stringify(blueprintRes.data)}`
    );

    assert(
      exercised.size === 30,
      `Expected all 30/30 MCP tools exercised in E2E, exercised ${exercised.size}: ${[...exercised].sort().join(',')}`
    );
  } finally {
    await admin.close();
  }

  // 3. Viewer RBAC token: zero mutation tools listed + /metrics 403 + write_file blocked on blueprint export
  const viewerMetrics = await rawHttp('GET', '/metrics', {
    Authorization: `Bearer ${VIEWER_TOKEN}`,
  });
  assert(viewerMetrics.status === 403, `Expected viewer /metrics 403, got ${viewerMetrics.status}`);
  const viewer = await connectMcp(VIEWER_TOKEN);
  try {
    const names = (await viewer.client.listTools()).tools.map((t) => t.name);
    assert(!names.includes('proxmox_apply_planned_change'), 'Viewer must not see mutation tools');
    assert(
      !names.includes('proxmox_plan_remediation'),
      'Viewer must not see proxmox_plan_remediation (REQ-107)'
    );
    assert(names.includes('proxmox_get_cluster_health'), 'Viewer must see RO tools');
    assert(
      names.includes('proxmox_export_guest_blueprint'),
      'Viewer must see proxmox_export_guest_blueprint for read-only JSON capture'
    );
    const viewerWriteDenied = await viewer.client.callTool({
      name: 'proxmox_export_guest_blueprint',
      arguments: {
        target_id: 'pve-e2e',
        params: { node: 'pve-node-1', kind: 'lxc', vmid: 201, write_file: true },
      },
    });
    assert(
      viewerWriteDenied.isError === true,
      'Viewer write_file=true on proxmox_export_guest_blueprint must fail closed'
    );
  } finally {
    await viewer.close();
  }

  console.log(
    '✅ [E2E-RO] 30/30 MCP tools across PVE + PBS + PDM + Semaphore TLS 1.3 replay PASSED.'
  );
}

async function runLiveWritesProbe() {
  const step = process.env.E2E_WRITE_STEP ?? 'plan';
  const admin = await connectMcp(ADMIN_TOKEN);
  try {
    if (step === 'plan') {
      const fwPlan = await admin.client.callTool({
        name: 'proxmox_plan_remediation',
        arguments: { target_id: 'pve-e2e', params: { action: 'enable_datacenter_firewall' } },
      });
      const fwRbPlan = await admin.client.callTool({
        name: 'proxmox_plan_remediation',
        arguments: {
          target_id: 'pve-e2e',
          params: {
            action: 'add_lxc_fw_rule_rollback',
            resourceId: 'pve-node-1/lxc/201',
            guest: { node: 'pve-node-1', kind: 'lxc', vmid: 201 },
            method: 'POST',
            endpoint: '/api2/json/nodes/pve-node-1/lxc/201/firewall/rules',
            body: { type: 'in', action: 'ACCEPT', proto: 'tcp', dport: '8443', comment: 'e2e-rb' },
          },
        },
      });
      const provPlan = await admin.client.callTool({
        name: 'proxmox_provision_guest',
        arguments: {
          target_id: 'pve-e2e',
          dry_run: true,
          params: {
            kind: 'lxc',
            node: 'pve-node-1',
            hostname: 'e2e-ct-live',
            storage: 'local-lvm',
            ostemplate: 'local:vztmpl/ubuntu-26.04-standard_26.04-1_amd64.tar.zst',
            network: { bridge: 'vmbr0', ip: 'dhcp' },
            ssh_public_keys: SSH_KEY,
            start: true,
          },
        },
      });
      process.stdout.write(
        JSON.stringify({
          fwPlanId: fwPlan.structuredContent?.data?.plan_id,
          fwRbPlanId: fwRbPlan.structuredContent?.data?.plan_id,
          provPlanId: provPlan.structuredContent?.data?.plan_id,
        })
      );
      return;
    }

    // step === 'apply': execute real Safe Mode apply, live firewall POST rollback, live LXC provision & Semaphore apply!
    const fwApplied = await admin.client.callTool({
      name: 'proxmox_apply_planned_change',
      arguments: {
        target_id: 'pve-e2e',
        params: {
          plan_id: process.env.E2E_FW_PLAN_ID,
          approval_code: process.env.E2E_FW_CODE,
        },
      },
    });
    assert(
      fwApplied.structuredContent?.ok === true,
      `Live FW apply failed: ${JSON.stringify(fwApplied.structuredContent)}`
    );

    const fwRollback = await admin.client.callTool({
      name: 'proxmox_apply_planned_change',
      arguments: {
        target_id: 'pve-e2e',
        params: {
          plan_id: process.env.E2E_FWRB_PLAN_ID,
          approval_code: process.env.E2E_FWRB_CODE,
          verify_field: 'comment',
          verify_expected: 'never-matches-triggers-rollback',
        },
      },
    });
    assert(
      fwRollback.structuredContent?.data?.rolledBack === true,
      `Expected live firewall POST rollback=true, got ${JSON.stringify(fwRollback.structuredContent)}`
    );

    const provLive = await admin.client.callTool({
      name: 'proxmox_provision_guest',
      arguments: {
        target_id: 'pve-e2e',
        dry_run: false,
        params: {
          kind: 'lxc',
          node: 'pve-node-1',
          hostname: 'e2e-ct-live',
          storage: 'local-lvm',
          ostemplate: 'local:vztmpl/ubuntu-26.04-standard_26.04-1_amd64.tar.zst',
          network: { bridge: 'vmbr0', ip: 'dhcp' },
          ssh_public_keys: SSH_KEY,
          start: true,
          plan_id: process.env.E2E_PROV_PLAN_ID,
          approval_code: process.env.E2E_PROV_CODE,
        },
      },
    });
    assert(
      provLive.structuredContent?.ok === true && provLive.structuredContent?.data?.applied === true,
      `Live LXC provision failed: ${JSON.stringify(provLive.structuredContent)}`
    );

    const semCheck = await admin.client.callTool({
      name: 'proxmox_semaphore_run_template',
      arguments: {
        target_id: 'pve-e2e',
        dry_run: true,
        params: { template_id: 10, mode: 'check' },
      },
    });
    const dryTaskId = semCheck.structuredContent?.data?.taskId;
    assert(typeof dryTaskId === 'number' && dryTaskId > 0, 'Expected Semaphore dry_run taskId');
    const semApply = await admin.client.callTool({
      name: 'proxmox_semaphore_run_template',
      arguments: {
        target_id: 'pve-e2e',
        dry_run: false,
        params: { template_id: 10, mode: 'apply', dry_run_task_id: dryTaskId },
      },
    });
    assert(
      semApply.structuredContent?.ok === true,
      `Live Semaphore apply failed: ${JSON.stringify(semApply.structuredContent)}`
    );

    console.log(
      '✅ [E2E-WRITES] Live Safe Mode apply, live firewall POST rollback, live LXC provisioning & live Semaphore apply PASSED.'
    );
  } finally {
    await admin.close();
  }
}

async function main() {
  assert(ADMIN_TOKEN.length >= 32, 'E2E_ADMIN_TOKEN must be >= 32 chars');
  if (MODE === 'writes') {
    await runLiveWritesProbe();
  } else {
    assert(VIEWER_TOKEN.length >= 32, 'E2E_VIEWER_TOKEN must be >= 32 chars');
    await runReadOnly30ToolSweep();
  }
}

main().catch((err) => {
  console.error('❌ [E2E] Probe failed:', err);
  process.exit(1);
});
