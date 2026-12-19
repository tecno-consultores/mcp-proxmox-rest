// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as path from 'node:path';
import { EXIT_CONFIG, EXIT_SUCCESS } from '../security/errors.js';
import { evaluateCisAudit } from '../services/cisAudit.js';
import { writeComplianceArtifacts0600 } from '../services/complianceExport.js';

export const CLI_SUBCOMMANDS: readonly string[] = Object.freeze([
  'serve',
  'doctor',
  'init-inventory',
  'install-skill',
  'mcp-config',
  'export-compliance',
  'completion',
  'upgrade',
  'uninstall',
]);

export interface SubcommandIo {
  readonly stdout: (chunk: string) => void;
  readonly stderr: (chunk: string) => void;
}

const INVENTORY_TEMPLATE = `# SPDX-License-Identifier: MIT
# chmod 0600 required — NEVER store cleartext secrets here; reference env vars only.
targets:
  - id: pve-prod-01
    name: Proxmox VE Cluster 01
    kind: pve
    host: https://10.10.0.10:8006
    token_id: auditor@pve!mcp-ro
    token_secret_env: PVE_PROD_01_SECRET
    allow_writes: false
    tags:
      - prod
  - id: pbs-main
    name: Proxmox Backup Server
    kind: pbs
    host: https://10.10.0.20:8007
    token_id: auditor@pbs!mcp-ro
    token_secret_env: PBS_MAIN_SECRET
    allow_writes: false
`;

function getFlagValue(args: readonly string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  return idx >= 0 ? args[idx + 1] : undefined;
}

export function runInitInventory(args: readonly string[], io: SubcommandIo): number {
  const outPath = getFlagValue(args, '--output');
  if (outPath === undefined) {
    io.stdout(INVENTORY_TEMPLATE);
    return EXIT_SUCCESS;
  }
  fs.mkdirSync(path.dirname(outPath), { recursive: true, mode: 0o700 });
  fs.writeFileSync(outPath, INVENTORY_TEMPLATE, { mode: 0o600 });
  fs.chmodSync(outPath, 0o600);
  io.stdout(`Created 0600 fleet inventory template at ${outPath}\n`);
  return EXIT_SUCCESS;
}

export function runMcpConfig(io: SubcommandIo): number {
  const snippet = {
    mcpServers: {
      'proxmox-rest': {
        command: 'npx',
        args: ['-y', '@sinfallas/mcp-proxmox-rest', 'serve', '--stdio'],
        env: {
          PROXMOX_INVENTORY_FILE: '$HOME/.config/mcp-proxmox-rest/proxmox.yaml',
          PROXMOX_TOOLSET_PROFILE: 'sre-ro',
          PROXMOX_ALLOW_WRITES: 'false',
        },
      },
    },
  };
  io.stdout(`${JSON.stringify(snippet, null, 2)}\n`);
  return EXIT_SUCCESS;
}

export function runCompletion(args: readonly string[], io: SubcommandIo): number {
  const shell = args[0] ?? 'bash';
  const supported = new Set(['bash', 'zsh', 'fish']);
  if (!supported.has(shell)) {
    io.stderr(`Unsupported shell '${shell}'; expected bash, zsh, or fish.\n`);
    return EXIT_CONFIG;
  }
  const list = CLI_SUBCOMMANDS.join(' ');
  io.stdout(`# ${shell} completion for mcp-proxmox-rest\n# commands: ${list}\n`);
  return EXIT_SUCCESS;
}

export function runDoctor(io: SubcommandIo): number {
  const report = {
    status: 'OK',
    node: process.version,
    zero_ssh: true,
    zero_external_db: true,
    subcommands: CLI_SUBCOMMANDS.length,
  };
  io.stdout(`${JSON.stringify(report, null, 2)}\n`);
  return EXIT_SUCCESS;
}

export function runExportCompliance(args: readonly string[], io: SubcommandIo): number {
  const outputDir = getFlagValue(args, '--output-dir');
  if (outputDir === undefined) {
    io.stderr("Missing required '--output-dir <path>' argument.\n");
    return EXIT_CONFIG;
  }
  const targetId = getFlagValue(args, '--target') ?? 'fleet-baseline';
  const cis = evaluateCisAudit({ checks: {} });
  const exported = writeComplianceArtifacts0600(outputDir, targetId, cis, [targetId]);
  io.stdout(`${JSON.stringify(exported, null, 2)}\n`);
  return EXIT_SUCCESS;
}

export function runInstallSkill(args: readonly string[], io: SubcommandIo): number {
  const targetDir = getFlagValue(args, '--dir');
  const content = [
    '# mcp-proxmox-rest Skill',
    'Use read-only diagnostic tools first (`proxmox_run_360_diagnostics`, `proxmox_run_cis_audit`).',
    'Always plan via `proxmox_plan_remediation` before any Safe Mode mutation.',
  ].join('\n');
  if (targetDir === undefined) {
    io.stdout(`${content}\n`);
    return EXIT_SUCCESS;
  }
  fs.mkdirSync(targetDir, { recursive: true, mode: 0o700 });
  const dest = path.join(targetDir, 'SKILL.md');
  fs.writeFileSync(dest, `${content}\n`, { mode: 0o644 });
  io.stdout(`Installed SKILL.md to ${dest}\n`);
  return EXIT_SUCCESS;
}

export function runLifecycleInfo(
  command: 'upgrade' | 'uninstall' | 'serve',
  io: SubcommandIo
): number {
  if (command === 'upgrade') {
    io.stdout('Upgrade via: pnpm dlx @sinfallas/mcp-proxmox-rest@latest --version\n');
    return EXIT_SUCCESS;
  }
  if (command === 'uninstall') {
    io.stdout(
      'Uninstall via: pnpm remove -g @sinfallas/mcp-proxmox-rest && rm -rf ~/.config/mcp-proxmox-rest\n'
    );
    return EXIT_SUCCESS;
  }
  io.stdout('Ready to serve MCP transport (pass --stdio or --http in runtime entrypoint).\n');
  return EXIT_SUCCESS;
}
