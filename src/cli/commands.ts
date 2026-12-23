// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  loadFleetInventoryFile,
  type FleetInventory,
  type FleetTarget,
} from '../config/inventory.js';
import { collectLiveCisInput, TargetClientPool } from '../proxmox/liveCollector.js';
import type { ProxmoxRestClientOptions } from '../proxmox/restClient.js';
import {
  EXIT_CONFIG,
  EXIT_GUARDRAIL,
  EXIT_SUCCESS,
  EXIT_TRANSPORT,
  ProxmoxSecurityError,
} from '../security/errors.js';
import {
  MAX_APIDOC_BYTES,
  assertAllowedApiDocUrl,
  safeExternalFetch,
  type DnsLookupAllFn,
} from '../security/externalFetch.js';
import { evaluateCisAudit } from '../services/cisAudit.js';
import { writeComplianceArtifacts0600 } from '../services/complianceExport.js';

export const CLI_SUBCOMMANDS: readonly string[] = Object.freeze([
  'serve',
  'doctor',
  'init-inventory',
  'install-skill',
  'mcp-config',
  'print-config',
  'export-compliance',
  'completion',
  'upgrade',
  'uninstall',
]);

export interface SubcommandIo {
  readonly stdout: (chunk: string) => void;
  readonly stderr: (chunk: string) => void;
}

export type CliEnvMap = Readonly<Record<string, string | undefined>>;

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

function getEnvTrimmed(env: CliEnvMap, key: string): string | undefined {
  const raw = new Map(Object.entries(env)).get(key)?.trim();
  return raw !== undefined && raw !== '' ? raw : undefined;
}

export function runInitInventory(args: readonly string[], io: SubcommandIo): number {
  const outPath = getFlagValue(args, '--output');
  if (outPath === undefined) {
    io.stdout(INVENTORY_TEMPLATE);
    return EXIT_SUCCESS;
  }
  const force = args.includes('--force');
  if (fs.existsSync(outPath) && !force) {
    io.stderr(
      `ERROR: File '${outPath}' already exists. Pass '--force' to overwrite existing inventory.\n`
    );
    return EXIT_CONFIG;
  }
  fs.mkdirSync(path.dirname(outPath), { recursive: true, mode: 0o700 });
  fs.writeFileSync(outPath, INVENTORY_TEMPLATE, { mode: 0o600, flag: force ? 'w' : 'wx' });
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

function renderCompletionScript(shell: 'bash' | 'zsh' | 'fish'): string {
  const words = CLI_SUBCOMMANDS.join(' ');
  if (shell === 'bash') {
    return [
      '# bash completion for mcp-proxmox-rest',
      '_mcp_proxmox_rest_completions() {',
      `  COMPREPLY=( $(compgen -W "${words}" -- "\${COMP_WORDS[COMP_CWORD]}") )`,
      '}',
      'complete -F _mcp_proxmox_rest_completions mcp-proxmox-rest',
    ].join('\n');
  }
  if (shell === 'zsh') {
    return [
      '#compdef mcp-proxmox-rest',
      '_mcp_proxmox_rest() {',
      `  local -a commands; commands=(${words})`,
      '  _describe "command" commands',
      '}',
      'compdef _mcp_proxmox_rest mcp-proxmox-rest',
    ].join('\n');
  }
  return CLI_SUBCOMMANDS.map(
    (cmd) => `complete -c mcp-proxmox-rest -f -n "__fish_use_subcommand" -a "${cmd}"`
  ).join('\n');
}

export function runCompletion(args: readonly string[], io: SubcommandIo): number {
  const shell = args[0] ?? 'bash';
  if (shell !== 'bash' && shell !== 'zsh' && shell !== 'fish') {
    io.stderr(`Unsupported shell '${shell}'; expected bash, zsh, or fish.\n`);
    return EXIT_CONFIG;
  }
  io.stdout(`${renderCompletionScript(shell)}\n`);
  return EXIT_SUCCESS;
}

interface InventoryAuditResult {
  readonly status: 'OK' | 'NOT_CONFIGURED' | 'ERROR';
  readonly inventory?: FleetInventory;
  readonly targets: number;
  readonly missingSecretEnvs: readonly string[];
  readonly error?: string;
}

function inspectInventoryForDoctor(env: CliEnvMap): InventoryAuditResult {
  const invPath = getEnvTrimmed(env, 'PROXMOX_INVENTORY_FILE');
  if (invPath === undefined) {
    return { status: 'NOT_CONFIGURED', targets: 0, missingSecretEnvs: [] };
  }
  try {
    const inventory = loadFleetInventoryFile(invPath);
    const missing = inventory.targets
      .map((t) => t.tokenSecretEnv)
      .filter((k) => getEnvTrimmed(env, k) === undefined);
    return {
      status: missing.length === 0 ? 'OK' : 'ERROR',
      inventory,
      targets: inventory.targets.length,
      missingSecretEnvs: missing,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { status: 'ERROR', targets: 0, missingSecretEnvs: [], error: msg };
  }
}

export function runDoctor(io: SubcommandIo, env: CliEnvMap = process.env): number {
  const inv = inspectInventoryForDoctor(env);
  const report = {
    status: inv.status === 'ERROR' ? 'DEGRADED' : 'OK',
    node: process.version,
    zero_ssh: true,
    zero_external_db: true,
    subcommands: CLI_SUBCOMMANDS.length,
    inventory_status: inv.status,
    targets: inv.targets,
    missing_secret_envs: inv.missingSecretEnvs,
    ...(inv.error !== undefined ? { inventory_error: inv.error } : {}),
  };
  io.stdout(`${JSON.stringify(report, null, 2)}\n`);
  return inv.status === 'ERROR' ? EXIT_GUARDRAIL : EXIT_SUCCESS;
}

interface LiveProbeEntry {
  readonly id: string;
  readonly kind: string;
  readonly reachable: boolean;
  readonly error?: string;
}

async function probeTargetVersion(
  target: FleetTarget,
  pool: TargetClientPool
): Promise<LiveProbeEntry> {
  try {
    await pool.getClient(target).getJson('/api2/json/version');
    return { id: target.id, kind: target.kind, reachable: true };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { id: target.id, kind: target.kind, reachable: false, error: msg };
  }
}

type DocsReachability = boolean | 'skipped_offline';

async function probeDocsReachability(
  offline: boolean,
  docsFetchFn?: typeof fetch,
  docsDnsLookupFn?: DnsLookupAllFn
): Promise<DocsReachability> {
  if (offline) {
    return 'skipped_offline';
  }
  try {
    const res = await safeExternalFetch(assertAllowedApiDocUrl('pve'), {
      timeoutMs: 5_000,
      maxBytes: MAX_APIDOC_BYTES,
      ...(docsFetchFn ? { fetchFn: docsFetchFn } : {}),
      ...(docsDnsLookupFn ? { dnsLookupFn: docsDnsLookupFn } : {}),
    });
    return res.status === 200;
  } catch {
    return false;
  }
}

function buildDoctorLiveReport(
  inv: InventoryAuditResult,
  probes: readonly LiveProbeEntry[],
  allReachable: boolean,
  docsReachable: DocsReachability
): Record<string, unknown> {
  return {
    status: allReachable ? 'OK' : 'DEGRADED',
    node: process.version,
    zero_ssh: true,
    zero_external_db: true,
    subcommands: CLI_SUBCOMMANDS.length,
    inventory_status: inv.status,
    targets: inv.targets,
    docs_reachable: docsReachable,
    live_probes: probes,
  };
}

function shouldRunLiveDoctor(args: readonly string[], inv: InventoryAuditResult): boolean {
  return args.includes('--live') && inv.inventory !== undefined && inv.status !== 'ERROR';
}

export interface DoctorAsyncOptions {
  readonly clientOptions?: ProxmoxRestClientOptions;
  readonly docsFetchFn?: typeof fetch;
  readonly docsDnsLookupFn?: DnsLookupAllFn;
}

function isDoctorOffline(args: readonly string[], env: CliEnvMap): boolean {
  return args.includes('--offline') || getEnvTrimmed(env, 'PROXMOX_OFFLINE') === 'true';
}

function isDoctorAsyncOptions(
  input: ProxmoxRestClientOptions | DoctorAsyncOptions
): input is DoctorAsyncOptions {
  return 'clientOptions' in input || 'docsFetchFn' in input;
}

function resolveDoctorAsyncOptions(
  input: ProxmoxRestClientOptions | DoctorAsyncOptions | undefined
): DoctorAsyncOptions {
  if (input === undefined) {
    return {};
  }
  return isDoctorAsyncOptions(input) ? input : { clientOptions: input };
}

export async function runDoctorAsync(
  args: readonly string[],
  io: SubcommandIo,
  env?: CliEnvMap,
  clientOptions?: ProxmoxRestClientOptions | DoctorAsyncOptions
): Promise<number> {
  const effectiveEnv = env ?? process.env;
  const inv = inspectInventoryForDoctor(effectiveEnv);
  if (!shouldRunLiveDoctor(args, inv)) {
    return runDoctor(io, effectiveEnv);
  }
  const resolved = resolveDoctorAsyncOptions(clientOptions);
  const pool = new TargetClientPool({
    env: effectiveEnv,
    clientOptions: resolved.clientOptions ?? {},
  });
  const [probes, docsReachable] = await Promise.all([
    Promise.all(inv.inventory!.targets.map((t) => probeTargetVersion(t, pool))),
    probeDocsReachability(
      isDoctorOffline(args, effectiveEnv),
      resolved.docsFetchFn,
      resolved.docsDnsLookupFn
    ),
  ]);
  const allReachable = probes.every((p) => p.reachable);
  io.stdout(
    `${JSON.stringify(buildDoctorLiveReport(inv, probes, allReachable, docsReachable), null, 2)}\n`
  );
  return allReachable ? EXIT_SUCCESS : EXIT_TRANSPORT;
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

function resolveComplianceTarget(
  inventory: FleetInventory,
  requestedId: string | undefined
): FleetTarget {
  const target =
    requestedId !== undefined
      ? inventory.targets.find((t) => t.id === requestedId)
      : inventory.targets[0];
  if (target === undefined) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `Target '${requestedId ?? 'default'}' was not found in inventory.`,
      EXIT_CONFIG
    );
  }
  return target;
}

async function executeLiveComplianceExport(
  invPath: string,
  outputDir: string,
  args: readonly string[],
  deps: { readonly env: CliEnvMap; readonly clientOptions: ProxmoxRestClientOptions }
): Promise<ReturnType<typeof writeComplianceArtifacts0600>> {
  const inventory = loadFleetInventoryFile(invPath);
  const target = resolveComplianceTarget(inventory, getFlagValue(args, '--target'));
  const pool = new TargetClientPool({ env: deps.env, clientOptions: deps.clientOptions });
  const cis = evaluateCisAudit(await collectLiveCisInput(pool.getClient(target), target));
  return writeComplianceArtifacts0600(outputDir, target.id, cis, [new URL(target.host).hostname]);
}

function resolveLiveComplianceInputs(
  args: readonly string[],
  env: CliEnvMap
): { readonly outputDir: string; readonly invPath: string } | null {
  const outputDir = getFlagValue(args, '--output-dir');
  const invPath = getEnvTrimmed(env, 'PROXMOX_INVENTORY_FILE');
  if (outputDir === undefined || invPath === undefined || args.includes('--offline-baseline')) {
    return null;
  }
  return { outputDir, invPath };
}

export async function runExportComplianceAsync(
  args: readonly string[],
  io: SubcommandIo,
  env?: CliEnvMap,
  clientOptions?: ProxmoxRestClientOptions
): Promise<number> {
  const effectiveEnv = env ?? process.env;
  const live = resolveLiveComplianceInputs(args, effectiveEnv);
  if (live === null) {
    return runExportCompliance(args, io);
  }
  const exported = await executeLiveComplianceExport(live.invPath, live.outputDir, args, {
    env: effectiveEnv,
    clientOptions: clientOptions ?? {},
  });
  io.stdout(`${JSON.stringify(exported, null, 2)}\n`);
  return EXIT_SUCCESS;
}

function loadBundledSkillMarkdown(): string {
  const skillPath = path.resolve(
    path.dirname(fileURLToPath(import.meta.url)),
    '../../assets/SKILL.md'
  );
  return fs.readFileSync(skillPath, 'utf8');
}

export function runInstallSkill(args: readonly string[], io: SubcommandIo): number {
  const targetDir = getFlagValue(args, '--dir');
  const content = loadBundledSkillMarkdown();
  if (targetDir === undefined) {
    io.stdout(content);
    return EXIT_SUCCESS;
  }
  fs.mkdirSync(targetDir, { recursive: true, mode: 0o700 });
  const dest = path.join(targetDir, 'SKILL.md');
  fs.writeFileSync(dest, content, { mode: 0o644 });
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
