// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { EXIT_CONFIG, ProxmoxSecurityError } from '../security/errors.js';
import type { BlastRiskLevel } from './blastRadius.js';

export interface VmwareMigrationInput {
  readonly phase: 'pre_migration' | 'post_migration';
  readonly vmName: string;
  readonly diskSizeGb: number;
  readonly targetStorageFreeGb: number;
  readonly virtioDriversReady: boolean;
  readonly scsiController: string;
  readonly nicModel: string;
  readonly efiDiskConfigured: boolean;
  readonly vlanMapped: boolean;
  readonly guestAgentRunning: boolean;
  readonly initialPbsBackupVerified: boolean;
}

export interface VmwareMigrationReport {
  readonly phase: 'pre_migration' | 'post_migration';
  readonly vmName: string;
  readonly ready: boolean;
  readonly riskLevel: BlastRiskLevel;
  readonly blockers: readonly string[];
  readonly warnings: readonly string[];
}

function collectPreMigrationBlockers(input: VmwareMigrationInput): string[] {
  const blockers: string[] = [];
  if (input.targetStorageFreeGb < input.diskSizeGb * 1.2) {
    blockers.push('INSUFFICIENT_TARGET_STORAGE_HEADROOM_20PCT');
  }
  if (!input.vlanMapped) {
    blockers.push('VLAN_OR_SDN_MAPPING_MISSING');
  }
  if (!input.virtioDriversReady) {
    blockers.push('VIRTIO_DRIVERS_NOT_PREPARED');
  }
  return blockers;
}

function collectPostMigrationBlockers(input: VmwareMigrationInput): string[] {
  const blockers: string[] = [];
  if (!input.guestAgentRunning) {
    blockers.push('QEMU_GUEST_AGENT_NOT_RUNNING');
  }
  if (!input.initialPbsBackupVerified) {
    blockers.push('INITIAL_PBS_BACKUP_UNVERIFIED');
  }
  return blockers;
}

function isFiniteNumber(value: unknown): boolean {
  return typeof value === 'number' && Number.isFinite(value);
}

function isValidMigrationPhase(phase: unknown): boolean {
  return phase === 'pre_migration' || phase === 'post_migration';
}

function hasNonEmptyName(name: unknown): boolean {
  return typeof name === 'string' && name.trim().length > 0;
}

function assertRequiredMigrationNumbers(input: VmwareMigrationInput): void {
  const valid =
    isValidMigrationPhase(input.phase) &&
    hasNonEmptyName(input.vmName) &&
    isFiniteNumber(input.diskSizeGb) &&
    isFiniteNumber(input.targetStorageFreeGb);
  if (!valid) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      'VMware migration audit requires valid phase, vmName, diskSizeGb, and targetStorageFreeGb.',
      EXIT_CONFIG
    );
  }
}

function lowercaseOrEmpty(value: unknown): string {
  return typeof value === 'string' ? value.toLowerCase() : '';
}

function collectAdvisoryWarnings(input: VmwareMigrationInput): string[] {
  const warnings: string[] = [];
  if (lowercaseOrEmpty(input.scsiController) !== 'virtio-scsi-single') {
    warnings.push('Recommend virtio-scsi-single controller for optimal I/O.');
  }
  if (lowercaseOrEmpty(input.nicModel) !== 'virtio') {
    warnings.push('Recommend virtio paravirtualized NIC model.');
  }
  if (!input.efiDiskConfigured) {
    warnings.push('Verify BIOS vs OVMF EFI disk parity with source VMware guest.');
  }
  return warnings;
}

function resolveMigrationRisk(blockerCount: number): BlastRiskLevel {
  if (blockerCount >= 2) {
    return 'HIGH';
  }
  return blockerCount === 1 ? 'MEDIUM' : 'LOW';
}

export function auditVmwareMigration(input: VmwareMigrationInput): VmwareMigrationReport {
  assertRequiredMigrationNumbers(input);
  const blockers =
    input.phase === 'pre_migration'
      ? collectPreMigrationBlockers(input)
      : collectPostMigrationBlockers(input);
  const warnings = collectAdvisoryWarnings(input);
  return {
    phase: input.phase,
    vmName: input.vmName.trim(),
    ready: blockers.length === 0,
    riskLevel: resolveMigrationRisk(blockers.length),
    blockers,
    warnings,
  };
}
