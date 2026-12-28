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
  MAX_NPM_REGISTRY_BYTES,
  NPM_PACKAGE_LATEST_URL,
  assertAllowedApiDocUrl,
  assertAllowedNpmRegistryUrl,
  safeExternalFetch,
  type DnsLookupAllFn,
  type SafeExternalFetchOptions,
} from '../security/externalFetch.js';
import { redactString } from '../security/redactor.js';
import { validateCidrEntry } from '../security/ssrfGuard.js';
import { evaluateCisAudit } from '../services/cisAudit.js';
import {
  writeComplianceArtifacts0600,
  writeFileAtomic0600NoFollow,
} from '../services/complianceExport.js';
import { PACKAGE_VERSION } from '../version.js';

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
  const prefix = `${flag}=`;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (arg === flag) {
      return args[i + 1];
    }
    if (arg.startsWith(prefix)) {
      return arg.slice(prefix.length);
    }
  }
  return undefined;
}

function getEnvTrimmed(env: CliEnvMap, key: string): string | undefined {
  const raw = new Map(Object.entries(env)).get(key)?.trim();
  return raw !== undefined && raw !== '' ? raw : undefined;
}

function parseStrictEnvBool(env: CliEnvMap, key: string, defaultValue: boolean): boolean {
  const raw = getEnvTrimmed(env, key);
  if (raw === undefined) {
    return defaultValue;
  }
  const lower = raw.toLowerCase();
  if (lower === 'true') {
    return true;
  }
  if (lower === 'false') {
    return false;
  }
  throw new ProxmoxSecurityError(
    'INVALID_CONFIG',
    `Invalid boolean value '${raw}' for ${key}; expected 'true' or 'false'.`,
    EXIT_CONFIG
  );
}

function parseEnvAllowedCidrs(env: CliEnvMap): readonly string[] | undefined {
  const raw = getEnvTrimmed(env, 'PROXMOX_ALLOWED_CIDRS');
  if (raw === undefined) {
    return undefined;
  }
  const cidrs = raw
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
  for (const cidr of cidrs) {
    validateCidrEntry(cidr);
  }
  return cidrs.length > 0 ? cidrs : undefined;
}

function buildCliClientOptions(
  env: CliEnvMap,
  offline: boolean,
  override?: ProxmoxRestClientOptions
): ProxmoxRestClientOptions {
  const allowedCidrs = parseEnvAllowedCidrs(env);
  const envPolicy = {
    offlineMode: offline,
    ...(allowedCidrs !== undefined ? { allowedCidrs } : {}),
  };
  return {
    ...override,
    urlPolicy: { ...envPolicy, ...(override?.urlPolicy ?? {}) },
  };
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
  writeFileAtomic0600NoFollow(outPath, INVENTORY_TEMPLATE);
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
    version: PACKAGE_VERSION,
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

export interface DoctorUpdateCheck {
  readonly status: 'up_to_date' | 'update_available' | 'error' | 'skipped_offline';
  readonly current_version: string;
  readonly latest_version?: string;
  readonly update_available: boolean;
  readonly upgrade_command?: string;
  readonly error?: string;
}

const STRICT_SEMVER_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
const NPM_UPGRADE_COMMAND = 'npx -y @sinfallas/mcp-proxmox-rest@latest --version';
const DOCTOR_ASYNC_OPTION_KEYS: readonly string[] = Object.freeze([
  'clientOptions',
  'docsFetchFn',
  'docsDnsLookupFn',
  'npmFetchFn',
  'npmDnsLookupFn',
  'currentVersion',
]);

function extractErrorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

export function parseSemverTuple(raw: string): readonly [number, number, number] | null {
  const match = STRICT_SEMVER_RE.exec(raw.trim());
  if (match === null) {
    return null;
  }
  return [
    Number.parseInt(match[1]!, 10),
    Number.parseInt(match[2]!, 10),
    Number.parseInt(match[3]!, 10),
  ];
}

function compareSemverTuples(
  latest: readonly [number, number, number],
  current: readonly [number, number, number]
): number {
  for (let i = 0; i < 3; i += 1) {
    const diff = latest[i]! - current[i]!;
    if (diff !== 0) {
      return diff;
    }
  }
  return 0;
}

export function isNewerSemver(latest: string, current: string): boolean {
  const latestTuple = parseSemverTuple(latest);
  const currentTuple = parseSemverTuple(current);
  if (latestTuple === null || currentTuple === null) {
    return false;
  }
  return compareSemverTuples(latestTuple, currentTuple) > 0;
}

function buildUpdateError(currentVersion: string, rawMessage: string): DoctorUpdateCheck {
  return {
    status: 'error',
    current_version: currentVersion,
    update_available: false,
    error: redactString(rawMessage).slice(0, 200),
  };
}

function parseJsonRecord(body: string): Readonly<Record<string, unknown>> | null {
  try {
    const parsed: unknown = JSON.parse(body);
    return typeof parsed === 'object' && parsed !== null
      ? (parsed as Readonly<Record<string, unknown>>)
      : null;
  } catch {
    return null;
  }
}

function extractValidSemverField(body: string): string | null {
  const record = parseJsonRecord(body);
  const version = record?.version;
  if (typeof version !== 'string' || parseSemverTuple(version) === null) {
    return null;
  }
  return version.trim();
}

function buildUpdateComparison(currentVersion: string, latestVersion: string): DoctorUpdateCheck {
  if (isNewerSemver(latestVersion, currentVersion)) {
    return {
      status: 'update_available',
      current_version: currentVersion,
      latest_version: latestVersion,
      update_available: true,
      upgrade_command: NPM_UPGRADE_COMMAND,
    };
  }
  return {
    status: 'up_to_date',
    current_version: currentVersion,
    latest_version: latestVersion,
    update_available: false,
  };
}

function buildNpmFetchOptions(opts: DoctorAsyncOptions): SafeExternalFetchOptions {
  return {
    timeoutMs: 5_000,
    maxBytes: MAX_NPM_REGISTRY_BYTES,
    headers: { accept: 'application/json' },
    allowedRedirectValidator: assertAllowedNpmRegistryUrl,
    ...(opts.npmFetchFn !== undefined ? { fetchFn: opts.npmFetchFn } : {}),
    ...(opts.npmDnsLookupFn !== undefined ? { dnsLookupFn: opts.npmDnsLookupFn } : {}),
  };
}

function evaluateNpmRegistryResponse(
  currentVersion: string,
  status: number,
  body: string
): DoctorUpdateCheck {
  if (status !== 200) {
    return buildUpdateError(currentVersion, `npm registry returned HTTP ${status}`);
  }
  const latestVersion = extractValidSemverField(body);
  if (latestVersion === null) {
    return buildUpdateError(currentVersion, 'Invalid npm registry version metadata.');
  }
  return buildUpdateComparison(currentVersion, latestVersion);
}

async function probeNpmUpdateCheck(
  offline: boolean,
  opts: DoctorAsyncOptions
): Promise<DoctorUpdateCheck> {
  const currentVersion = opts.currentVersion ?? PACKAGE_VERSION;
  if (offline) {
    return { status: 'skipped_offline', current_version: currentVersion, update_available: false };
  }
  try {
    const res = await safeExternalFetch(
      assertAllowedNpmRegistryUrl(NPM_PACKAGE_LATEST_URL),
      buildNpmFetchOptions(opts)
    );
    return evaluateNpmRegistryResponse(currentVersion, res.status, res.body);
  } catch (err) {
    return buildUpdateError(currentVersion, extractErrorMessage(err));
  }
}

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

interface LiveDoctorChecks {
  readonly probes: readonly LiveProbeEntry[];
  readonly allReachable: boolean;
  readonly docsReachable: DocsReachability;
  readonly updateCheck: DoctorUpdateCheck;
}

function buildDoctorLiveReport(
  inv: InventoryAuditResult,
  checks: LiveDoctorChecks
): Record<string, unknown> {
  return {
    status: checks.allReachable ? 'OK' : 'DEGRADED',
    version: PACKAGE_VERSION,
    node: process.version,
    zero_ssh: true,
    zero_external_db: true,
    subcommands: CLI_SUBCOMMANDS.length,
    inventory_status: inv.status,
    targets: inv.targets,
    docs_reachable: checks.docsReachable,
    update_check: checks.updateCheck,
    live_probes: checks.probes,
  };
}

function shouldRunLiveDoctor(args: readonly string[], inv: InventoryAuditResult): boolean {
  return args.includes('--live') && inv.status !== 'ERROR';
}

export interface DoctorAsyncOptions {
  readonly clientOptions?: ProxmoxRestClientOptions;
  readonly docsFetchFn?: typeof fetch;
  readonly docsDnsLookupFn?: DnsLookupAllFn;
  readonly npmFetchFn?: typeof fetch;
  readonly npmDnsLookupFn?: DnsLookupAllFn;
  readonly currentVersion?: string;
}

function isDoctorOffline(args: readonly string[], env: CliEnvMap): boolean {
  return args.includes('--offline') || parseStrictEnvBool(env, 'PROXMOX_OFFLINE', false);
}

function isDoctorAsyncOptions(
  input: ProxmoxRestClientOptions | DoctorAsyncOptions
): input is DoctorAsyncOptions {
  return DOCTOR_ASYNC_OPTION_KEYS.some((key) => key in input);
}

function resolveDoctorAsyncOptions(
  input: ProxmoxRestClientOptions | DoctorAsyncOptions | undefined
): DoctorAsyncOptions {
  if (input === undefined) {
    return {};
  }
  return isDoctorAsyncOptions(input) ? input : { clientOptions: input };
}

async function executeLiveDoctorProbes(
  inv: InventoryAuditResult,
  env: CliEnvMap,
  offline: boolean,
  resolved: DoctorAsyncOptions
): Promise<LiveDoctorChecks> {
  const targets = inv.inventory === undefined ? [] : inv.inventory.targets;
  const clientOptions = buildCliClientOptions(env, offline, resolved.clientOptions);
  const pool = new TargetClientPool({ env, clientOptions });
  try {
    const [probes, docsReachable, updateCheck] = await Promise.all([
      Promise.all(targets.map((t) => probeTargetVersion(t, pool))),
      probeDocsReachability(offline, resolved.docsFetchFn, resolved.docsDnsLookupFn),
      probeNpmUpdateCheck(offline, resolved),
    ]);
    return {
      probes,
      allReachable: probes.every((p) => p.reachable),
      docsReachable,
      updateCheck,
    };
  } finally {
    await pool.close();
  }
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
  const checks = await executeLiveDoctorProbes(
    inv,
    effectiveEnv,
    isDoctorOffline(args, effectiveEnv),
    resolveDoctorAsyncOptions(clientOptions)
  );
  io.stdout(`${JSON.stringify(buildDoctorLiveReport(inv, checks), null, 2)}\n`);
  return checks.allReachable ? EXIT_SUCCESS : EXIT_TRANSPORT;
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
  const offline = parseStrictEnvBool(deps.env, 'PROXMOX_OFFLINE', false);
  const clientOptions = buildCliClientOptions(deps.env, offline, deps.clientOptions);
  const pool = new TargetClientPool({ env: deps.env, clientOptions });
  try {
    const cis = evaluateCisAudit(await collectLiveCisInput(pool.getClient(target), target));
    return writeComplianceArtifacts0600(outputDir, target.id, cis, [new URL(target.host).hostname]);
  } finally {
    await pool.close();
  }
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
