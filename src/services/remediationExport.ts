// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { FleetTarget } from '../config/inventory.js';
import { EXIT_GUARDRAIL, ProxmoxSecurityError } from '../security/errors.js';
import { hasControlCharacters } from '../security/redactor.js';

export interface CuratedSemaphorePlaybook {
  readonly id: string;
  readonly domain: 'PVE-SEC' | 'PVE-HA' | 'PVE-STOR' | 'PBS-BAK';
  readonly title: string;
  readonly playbookFile: string;
  readonly checkModeSupported: boolean;
  readonly yaml: string;
}

export interface RemediationBundle {
  readonly ansibleInventoryYaml: string;
  readonly ansiblePlaybookYaml: string;
  readonly opentofuHcl: string;
  readonly curatedPlaybooks: readonly CuratedSemaphorePlaybook[];
}

export const CURATED_SEMAPHORE_PLAYBOOKS: readonly CuratedSemaphorePlaybook[] = Object.freeze([
  {
    id: 'pve-sec-hardening',
    domain: 'PVE-SEC',
    title: 'Proxmox VE API/SSH Firewall, Chrony & Security Patch Hardening',
    playbookFile: 'playbooks/pve-sec-hardening.yml',
    checkModeSupported: true,
    yaml: [
      '---',
      '- name: PVE Security & Firewall Baseline (PVE-SEC)',
      '  hosts: proxmox_fleet',
      '  become: true',
      '  tasks:',
      '    - name: Ensure chrony time sync is active',
      '      ansible.builtin.service: { name: chrony, state: started, enabled: true }',
      '    - name: Apply unattended security upgrades (APT)',
      '      ansible.builtin.apt: { upgrade: safe, update_cache: true }',
    ].join('\n'),
  },
  {
    id: 'pve-ha-corosync',
    domain: 'PVE-HA',
    title: 'Proxmox HA Corosync Ring & Watchdog Health Verification',
    playbookFile: 'playbooks/pve-ha-corosync.yml',
    checkModeSupported: true,
    yaml: [
      '---',
      '- name: PVE HA Quorum & Corosync Verification (PVE-HA)',
      '  hosts: proxmox_fleet',
      '  become: true',
      '  tasks:',
      '    - name: Verify corosync service active',
      '      ansible.builtin.service: { name: corosync, state: started, enabled: true }',
      '    - name: Verify pve-ha-lrm active',
      '      ansible.builtin.service: { name: pve-ha-lrm, state: started, enabled: true }',
    ].join('\n'),
  },
  {
    id: 'pve-stor-smart-zfs',
    domain: 'PVE-STOR',
    title: 'Proxmox Storage ZFS Scrub & SMART Daemon Enforcement',
    playbookFile: 'playbooks/pve-stor-smart-zfs.yml',
    checkModeSupported: true,
    yaml: [
      '---',
      '- name: PVE Storage & SMART Monitoring (PVE-STOR)',
      '  hosts: proxmox_fleet',
      '  become: true',
      '  tasks:',
      '    - name: Ensure smartmontools daemon is enabled',
      '      ansible.builtin.service: { name: smartd, state: started, enabled: true }',
    ].join('\n'),
  },
  {
    id: 'pbs-bak-verify-prune',
    domain: 'PBS-BAK',
    title: 'Proxmox Backup Server Verify, Prune & GC Schedule Check',
    playbookFile: 'playbooks/pbs-bak-verify-prune.yml',
    checkModeSupported: true,
    yaml: [
      '---',
      '- name: PBS Verify & Prune Maintenance (PBS-BAK)',
      '  hosts: proxmox_fleet',
      '  become: true',
      '  tasks:',
      '    - name: Ensure proxmox-backup-proxy service is active',
      '      ansible.builtin.service: { name: proxmox-backup-proxy, state: started, enabled: true }',
    ].join('\n'),
  },
]);

export function selectCuratedPlaybooks(
  findingIds: readonly string[]
): readonly CuratedSemaphorePlaybook[] {
  if (findingIds.length === 0) {
    return CURATED_SEMAPHORE_PLAYBOOKS;
  }
  const normalized = findingIds.map((id) => id.toUpperCase());
  const matched = CURATED_SEMAPHORE_PLAYBOOKS.filter((pb) =>
    normalized.some((fid) => fid.startsWith(pb.domain))
  );
  return matched.length > 0 ? matched : CURATED_SEMAPHORE_PLAYBOOKS;
}

const SAFE_YAML_TOKEN_RE = /^[A-Za-z0-9._:/-]{1,64}$/;

function assertSafeRemediationToken(value: string, label: string): void {
  if (hasControlCharacters(value) || !SAFE_YAML_TOKEN_RE.test(value)) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `Unsafe characters in ${label}; only [A-Za-z0-9._:/-] (1..64 chars) are permitted.`,
      EXIT_GUARDRAIL
    );
  }
}

function assertSafeRemediationInputs(
  targets: readonly FleetTarget[],
  findingIds: readonly string[]
): void {
  for (const target of targets) {
    assertSafeRemediationToken(target.id, 'target.id');
  }
  for (const fid of findingIds) {
    assertSafeRemediationToken(fid, 'finding_id');
  }
}

export function generateRemediationBundle(
  targets: readonly FleetTarget[],
  findingIds: readonly string[]
): RemediationBundle {
  assertSafeRemediationInputs(targets, findingIds);
  const hostLines = targets.map((t) => {
    const rawHost = new URL(t.host).hostname;
    const host = rawHost.startsWith('[') && rawHost.endsWith(']') ? rawHost.slice(1, -1) : rawHost;
    return `        ${t.id}:\n          ansible_host: ${host}\n          proxmox_kind: ${t.kind}`;
  });
  const ansibleInventoryYaml = [
    'all:',
    '  children:',
    '    proxmox_fleet:',
    '      hosts:',
    ...(hostLines.length > 0 ? hostLines : ['        # Add targets from 0600 inventory']),
  ].join('\n');

  const findingHeader = findingIds.length > 0 ? findingIds.join(', ') : 'baseline-hardening';
  const ansiblePlaybookYaml = [
    '---',
    `- name: Proxmox Fleet Curated Hardening (${findingHeader})`,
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
  ].join('\n');

  const opentofuHcl = [
    `# Generated by @sinfallas/mcp-proxmox-rest for findings: ${findingHeader}`,
    'terraform {',
    '  required_providers {',
    '    proxmox = {',
    '      source  = "bpg/proxmox"',
    '      version = ">= 0.70.0"',
    '    }',
    '  }',
    '}',
  ].join('\n');

  const curatedPlaybooks = selectCuratedPlaybooks(findingIds);
  return { ansibleInventoryYaml, ansiblePlaybookYaml, opentofuHcl, curatedPlaybooks };
}
