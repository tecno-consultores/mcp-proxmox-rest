// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { EXIT_CONFIG, ProxmoxSecurityError } from '../security/errors.js';
import { hasProtectedTags, isIacManagedTags } from '../security/policy.js';

export type BlastRiskLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'DESTRUCTIVE';

export interface BlastRadiusInput {
  readonly action?:
    'evacuate_node' | 'upgrade_node' | 'live_migrate' | 'firewall_change' | 'storage_op';
  readonly totalVotingNodes: number;
  readonly onlineVotingNodes: number;
  readonly nodesRemovedByAction: number;
  readonly clusterRamTotalGb: number;
  readonly clusterRamUsedGb: number;
  readonly targetNodeRamTotalGb: number;
  readonly cephDegraded?: boolean;
  readonly workloadTags?: readonly string[];
}

export interface BlastRadiusReport {
  readonly riskLevel: BlastRiskLevel;
  readonly quorumSurvives: boolean;
  readonly remainingRamRatio: number;
  readonly nPlusOneSafe: boolean;
  readonly iacDriftWarning: boolean;
  readonly protectedTagHit: boolean;
  readonly blockers: readonly string[];
  readonly recommendations: readonly string[];
}

function evaluateQuorumSurvival(input: BlastRadiusInput): boolean {
  const remainingOnline = input.onlineVotingNodes - input.nodesRemovedByAction;
  if (input.totalVotingNodes <= 1) {
    return input.nodesRemovedByAction === 0 && remainingOnline >= 1;
  }
  const requiredVotes = Math.floor(input.totalVotingNodes / 2) + 1;
  return remainingOnline >= requiredVotes;
}

function computeRemainingRamRatio(input: BlastRadiusInput): number {
  const remainingTotal = Math.max(0, input.clusterRamTotalGb - input.targetNodeRamTotalGb);
  if (remainingTotal === 0) {
    return 1;
  }
  return Number((input.clusterRamUsedGb / remainingTotal).toFixed(3));
}

function classifyRisk(
  quorumSurvives: boolean,
  nPlusOneSafe: boolean,
  cephDegraded: boolean,
  protectedHit: boolean
): BlastRiskLevel {
  if (!quorumSurvives || cephDegraded) {
    return 'DESTRUCTIVE';
  }
  if (!nPlusOneSafe) {
    return 'HIGH';
  }
  if (protectedHit) {
    return 'MEDIUM';
  }
  return 'LOW';
}

function collectBlastBlockers(
  quorumSurvives: boolean,
  cephDegraded: boolean,
  nPlusOneSafe: boolean
): readonly string[] {
  const blockers: string[] = [];
  if (!quorumSurvives) {
    blockers.push('QUORUM_LOSS_PROJECTED');
  }
  if (cephDegraded) {
    blockers.push('CEPH_DEGRADED_PRE_CHANGE');
  }
  if (!nPlusOneSafe) {
    blockers.push('N_PLUS_ONE_RAM_EXCEEDED');
  }
  return blockers;
}

function collectBlastRecommendations(
  iacDriftWarning: boolean,
  protectedTagHit: boolean
): readonly string[] {
  const recommendations: string[] = [];
  if (iacDriftWarning) {
    recommendations.push('Emit bpg/proxmox HCL snippet via OpenTofu to avoid IaC state drift.');
  }
  if (protectedTagHit) {
    recommendations.push('Require explicit maintenance approval and pre-change snapshot.');
  }
  return recommendations;
}

function assertFiniteNonNegative(value: unknown, field: string): void {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `Blast radius parameter '${field}' must be a finite non-negative number.`,
      EXIT_CONFIG
    );
  }
}

function validateBlastRadiusInput(input: BlastRadiusInput): void {
  assertFiniteNonNegative(input.totalVotingNodes, 'totalVotingNodes');
  assertFiniteNonNegative(input.onlineVotingNodes, 'onlineVotingNodes');
  assertFiniteNonNegative(input.nodesRemovedByAction, 'nodesRemovedByAction');
  assertFiniteNonNegative(input.clusterRamTotalGb, 'clusterRamTotalGb');
  assertFiniteNonNegative(input.clusterRamUsedGb, 'clusterRamUsedGb');
  assertFiniteNonNegative(input.targetNodeRamTotalGb, 'targetNodeRamTotalGb');
}

export function evaluateChangeBlastRadius(input: BlastRadiusInput): BlastRadiusReport {
  validateBlastRadiusInput(input);
  const tags = input.workloadTags ?? [];
  const quorumSurvives = evaluateQuorumSurvival(input);
  const remainingRamRatio = computeRemainingRamRatio(input);
  const nPlusOneSafe = remainingRamRatio <= 0.85;
  const cephDegraded = input.cephDegraded === true;
  const iacDriftWarning = isIacManagedTags(tags);
  const protectedTagHit = hasProtectedTags(tags);

  return {
    riskLevel: classifyRisk(quorumSurvives, nPlusOneSafe, cephDegraded, protectedTagHit),
    quorumSurvives,
    remainingRamRatio,
    nPlusOneSafe,
    iacDriftWarning,
    protectedTagHit,
    blockers: collectBlastBlockers(quorumSurvives, cephDegraded, nPlusOneSafe),
    recommendations: collectBlastRecommendations(iacDriftWarning, protectedTagHit),
  };
}
