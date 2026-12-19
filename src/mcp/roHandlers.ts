// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { ToolOutputEnvelope } from './outputEnvelope.js';
import type { ToolHandlerFn } from '../server.js';
import { assertReadonlyApiQuery } from '../proxmox/readonlyGuard.js';
import { evaluateChangeBlastRadius, type BlastRadiusInput } from '../services/blastRadius.js';
import { evaluateCisAudit, type CisEvaluationInput } from '../services/cisAudit.js';
import { diffConfigAgainstBaseline, type ConfigDiffOptions } from '../services/configDiff.js';
import {
  checkFleetCves,
  type CveCheckOptions,
  type DetectedComponent,
} from '../services/cveMatcher.js';
import { run360Diagnostics, type FleetDiagnosticInput } from '../services/diagnostics.js';
import { auditVmwareMigration, type VmwareMigrationInput } from '../services/vmwareMigration.js';

export interface RoHandlersDeps {
  readonly queryReadonlyFn?: (targetId: string, apiPath: string) => Promise<unknown>;
  readonly cveOptions?: CveCheckOptions;
  readonly diffOptions?: ConfigDiffOptions;
}

function okEnvelope(
  tool: string,
  summary: string,
  data: Record<string, unknown>,
  warnings: string[] = []
): ToolOutputEnvelope {
  return { ok: true, tool, status: 'OK', summary, data, warnings };
}

function asParams(args: Record<string, unknown>): Record<string, unknown> {
  return (args.params as Record<string, unknown> | undefined) ?? {};
}

function asString(value: unknown, fallback = ''): string {
  return typeof value === 'string' ? value : fallback;
}

export function createWave2BRoHandlers(deps: RoHandlersDeps = {}): Record<string, ToolHandlerFn> {
  return {
    proxmox_query_readonly: async (args) => {
      const params = asParams(args);
      const plan = assertReadonlyApiQuery(
        asString(params.method, 'GET'),
        asString(params.path, ''),
        args.limit as number | undefined,
        args.offset as number | undefined
      );
      const targetId = asString(args.target_id, 'default');
      const payload = deps.queryReadonlyFn
        ? await deps.queryReadonlyFn(targetId, plan.apiPath)
        : null;
      return okEnvelope('proxmox_query_readonly', `Executed RO GET ${plan.apiPath}.`, {
        plan,
        payload,
      });
    },
    proxmox_run_360_diagnostics: (args) => {
      const snapshot = asParams(args).snapshot as FleetDiagnosticInput;
      const report = run360Diagnostics(
        snapshot,
        args.limit as number | undefined,
        args.offset as number | undefined
      );
      return okEnvelope('proxmox_run_360_diagnostics', 'Completed 360 fleet diagnostics.', report);
    },
    proxmox_run_cis_audit: (args) => {
      const input = asParams(args) as unknown as CisEvaluationInput;
      const report = evaluateCisAudit(input);
      return okEnvelope(
        'proxmox_run_cis_audit',
        `Evaluated ${report.totalDirectives} CIS directives (score ${report.scorePercent}%).`,
        report as unknown as Record<string, unknown>
      );
    },
    proxmox_check_fleet_cves: async (args) => {
      const components = (asParams(args).components as DetectedComponent[] | undefined) ?? [];
      const report = await checkFleetCves(components, deps.cveOptions);
      return okEnvelope(
        'proxmox_check_fleet_cves',
        `Matched ${report.matches.length} CVE(s) across ${report.checkedComponents} component(s).`,
        report as unknown as Record<string, unknown>
      );
    },
    proxmox_diff_config: (args) => {
      const params = asParams(args);
      const liveConfig = (params.live_config as Record<string, unknown> | undefined) ?? {};
      const baselinePath = asString(params.baseline_path, '');
      const report = diffConfigAgainstBaseline(liveConfig, baselinePath, deps.diffOptions);
      return okEnvelope(
        'proxmox_diff_config',
        report.drifted
          ? `Detected ${report.changes.length} config drift item(s).`
          : 'No config drift.',
        report as unknown as Record<string, unknown>
      );
    },
    proxmox_evaluate_change_blast_radius: (args) => {
      const input = asParams(args) as unknown as BlastRadiusInput;
      const report = evaluateChangeBlastRadius(input);
      return okEnvelope(
        'proxmox_evaluate_change_blast_radius',
        `Classified blast radius as ${report.riskLevel}.`,
        report as unknown as Record<string, unknown>
      );
    },
    proxmox_audit_vmware_migration: (args) => {
      const input = asParams(args) as unknown as VmwareMigrationInput;
      const report = auditVmwareMigration(input);
      return okEnvelope(
        'proxmox_audit_vmware_migration',
        `VMware migration (${report.phase}) ready=${String(report.ready)}.`,
        report as unknown as Record<string, unknown>
      );
    },
  };
}
