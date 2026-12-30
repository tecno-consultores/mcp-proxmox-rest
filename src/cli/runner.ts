// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import {
  CLI_SUBCOMMANDS,
  runCompletion,
  runDoctor,
  runDoctorAsync,
  runExportCompliance,
  runExportComplianceAsync,
  runInitInventory,
  runInstallSkill,
  runLifecycleInfo,
  runMcpConfig,
} from './commands.js';
import {
  assertHttpRuntimeReady,
  loadRuntimeConfigFromEnv,
  startMcpRuntime,
  type EnvMap,
  type RunningMcpRuntime,
  type RuntimeTransportMode,
  type StartRuntimeOptions,
} from '../runtime/bootstrap.js';
import {
  EXIT_CONFIG,
  EXIT_GUARDRAIL,
  EXIT_SUCCESS,
  ProxmoxSecurityError,
} from '../security/errors.js';
import { redactString } from '../security/redactor.js';
import { PACKAGE_VERSION } from '../version.js';

export const CLI_VERSION = PACKAGE_VERSION;

export interface CliRuntimeIo {
  readonly isTTY: boolean;
  readonly stdout: (chunk: string) => void;
  readonly stderr: (chunk: string) => void;
}

export interface ServeFlags {
  readonly mode: RuntimeTransportMode;
  readonly host?: string;
  readonly port?: number;
  readonly checkOnly: boolean;
  readonly stdioExplicit: boolean;
}

const HELP_TOKENS: ReadonlySet<string> = new Set(['--help', '-h', 'help']);
const VERSION_TOKENS: ReadonlySet<string> = new Set(['--version', '-v']);
const FORBIDDEN_SECRET_FLAGS: readonly string[] = Object.freeze([
  '--token-secret',
  '--password',
  '--api-token',
  '--secret',
]);

export function formatHelpText(): string {
  return [
    `@sinfallas/mcp-proxmox-rest v${CLI_VERSION}`,
    'Zero-trust standalone MCP server for Proxmox VE & PBS over HTTPS REST (0 SSH, 0 DB).',
    '',
    'Usage:',
    '  mcp-proxmox-rest [--help | --version]',
    `  mcp-proxmox-rest <${CLI_SUBCOMMANDS.join('|')}> [options]`,
    '',
    'Security:',
    '  Pass credentials strictly via environment variables (token_secret_env in 0600 inventory).',
    '  Never pass cleartext tokens or passwords via CLI flags.',
  ].join('\n');
}

export function assertNoSecretCliFlags(argv: readonly string[]): void {
  const flagged = argv.find((arg) =>
    FORBIDDEN_SECRET_FLAGS.some((flag) => arg === flag || arg.startsWith(`${flag}=`))
  );
  if (flagged !== undefined) {
    throw new ProxmoxSecurityError(
      'CLEARTEXT_SECRET_FORBIDDEN',
      `Cleartext secret CLI flag '${flagged.split('=')[0]}' is forbidden; use environment variables.`,
      EXIT_GUARDRAIL
    );
  }
}

export function getCliFlagValue(args: readonly string[], flag: string): string | undefined {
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

function hasCliFlag(args: readonly string[], flag: string): boolean {
  const prefix = `${flag}=`;
  return args.some((arg) => arg === flag || arg.startsWith(prefix));
}

function isValidPortString(rawPort: string | undefined): rawPort is string {
  if (rawPort === undefined || !/^\d+$/.test(rawPort)) {
    return false;
  }
  const parsed = Number(rawPort);
  return Number.isInteger(parsed) && parsed >= 0 && parsed <= 65535;
}

function parseOptionalPort(args: readonly string[]): number | undefined {
  if (!hasCliFlag(args, '--port')) {
    return undefined;
  }
  const rawPort = getCliFlagValue(args, '--port');
  if (!isValidPortString(rawPort)) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `Invalid --port value '${rawPort ?? ''}'; expected integer 0..65535.`,
      EXIT_CONFIG
    );
  }
  return Number(rawPort);
}

export function parseServeFlags(args: readonly string[]): ServeFlags {
  const host = getCliFlagValue(args, '--host');
  const port = parseOptionalPort(args);
  return {
    mode: args.includes('--http') ? 'http' : 'stdio',
    checkOnly: args.includes('--check'),
    stdioExplicit: args.includes('--stdio'),
    ...(host !== undefined ? { host } : {}),
    ...(port !== undefined ? { port } : {}),
  };
}

function buildServeConfig(env: EnvMap, flags: ServeFlags) {
  const baseConfig = loadRuntimeConfigFromEnv(env);
  return {
    ...baseConfig,
    ...(flags.host !== undefined ? { httpHost: flags.host } : {}),
    ...(flags.port !== undefined ? { httpPort: flags.port } : {}),
  };
}

function emitServeCheckSummary(
  io: CliRuntimeIo,
  flags: ServeFlags,
  config: ReturnType<typeof buildServeConfig>
): void {
  io.stdout(
    `${JSON.stringify(
      {
        status: 'READY',
        mode: flags.mode,
        profile: config.toolsetProfile,
        allow_writes: config.allowWrites,
        targets: config.inventory.targets.length,
      },
      null,
      2
    )}\n`
  );
}

function formatServeEndpoint(runtime: RunningMcpRuntime, httpHost: string): string {
  return runtime.mode === 'http' ? `http://${httpHost}:${String(runtime.port)}/mcp` : 'stdio';
}

export interface RunServeOverrides extends Pick<StartRuntimeOptions, 'deps' | 'stdioTransport'> {
  readonly onRuntimeStarted?: (runtime: RunningMcpRuntime) => void;
}

function validateServeModeConfig(
  flags: ServeFlags,
  config: ReturnType<typeof buildServeConfig>
): void {
  if (flags.mode === 'http') {
    assertHttpRuntimeReady(config);
  }
}

export async function runServeAsync(
  args: readonly string[],
  io: CliRuntimeIo,
  env: EnvMap = process.env,
  overrides: RunServeOverrides = {}
): Promise<RunningMcpRuntime | null> {
  assertNoSecretCliFlags(args);
  const flags = parseServeFlags(args);
  const config = buildServeConfig(env, flags);
  validateServeModeConfig(flags, config);
  if (flags.checkOnly) {
    emitServeCheckSummary(io, flags, config);
    return null;
  }
  const { onRuntimeStarted, ...startOverrides } = overrides;
  const runtime = await startMcpRuntime({ mode: flags.mode, config, ...startOverrides });
  onRuntimeStarted?.(runtime);
  io.stderr(
    `mcp-proxmox-rest v${CLI_VERSION} serving MCP on ${formatServeEndpoint(runtime, config.httpHost)}\n`
  );
  return runtime;
}

function hasHelpToken(args: readonly string[]): boolean {
  return args.some((token) => token === '--help' || token === '-h');
}

function isBareInteractiveServe(argv: readonly string[], isTTY: boolean): boolean {
  if (!isTTY || argv[0] !== 'serve') {
    return false;
  }
  const rest = argv.slice(1);
  return !rest.includes('--stdio') && !rest.includes('--http') && !rest.includes('--check');
}

function isExplicitHelpRequest(argv: readonly string[]): boolean {
  const first = argv[0];
  if (first !== undefined && HELP_TOKENS.has(first)) {
    return true;
  }
  return first === 'serve' && hasHelpToken(argv.slice(1));
}

function shouldShowHelp(argv: readonly string[], isTTY: boolean): boolean {
  if (isExplicitHelpRequest(argv)) {
    return true;
  }
  return (argv.length === 0 && isTTY) || isBareInteractiveServe(argv, isTTY);
}

const SUBCOMMAND_DISPATCH: Readonly<
  Record<string, (rest: readonly string[], io: CliRuntimeIo) => number>
> = Object.freeze({
  serve: (_rest, io) => runLifecycleInfo('serve', io),
  doctor: (_rest, io) => runDoctor(io),
  'init-inventory': (rest, io) => runInitInventory(rest, io),
  'install-skill': (rest, io) => runInstallSkill(rest, io),
  'mcp-config': (_rest, io) => runMcpConfig(io),
  'print-config': (_rest, io) => runMcpConfig(io),
  'export-compliance': (rest, io) => runExportCompliance(rest, io),
  completion: (rest, io) => runCompletion(rest, io),
  upgrade: (_rest, io) => runLifecycleInfo('upgrade', io),
  uninstall: (_rest, io) => runLifecycleInfo('uninstall', io),
});

function lookupSubcommand(
  first: string | undefined
): ((rest: readonly string[], io: CliRuntimeIo) => number) | undefined {
  return first === undefined ? undefined : SUBCOMMAND_DISPATCH[first];
}

function isVersionToken(first: string | undefined): boolean {
  return first !== undefined && VERSION_TOKENS.has(first);
}

function tryBuiltInAction(argv: readonly string[], io: CliRuntimeIo): number | null {
  if (isVersionToken(argv[0])) {
    io.stdout(`${CLI_VERSION}\n`);
    return EXIT_SUCCESS;
  }
  if (shouldShowHelp(argv, io.isTTY)) {
    io.stdout(`${formatHelpText()}\n`);
    return EXIT_SUCCESS;
  }
  return argv.length === 0 && !io.isTTY ? runLifecycleInfo('serve', io) : null;
}

function dispatchCommand(argv: readonly string[], io: CliRuntimeIo): number {
  const builtIn = tryBuiltInAction(argv, io);
  if (builtIn !== null) {
    return builtIn;
  }
  const sub = lookupSubcommand(argv[0]);
  if (sub !== undefined) {
    return sub(argv.slice(1), io);
  }
  io.stderr("Unknown or incomplete command. Run 'mcp-proxmox-rest --help' for usage.\n");
  return EXIT_CONFIG;
}

export function formatCliError(error: unknown): {
  readonly code: number;
  readonly message: string;
} {
  const code = error instanceof ProxmoxSecurityError ? error.exitCode : EXIT_CONFIG;
  const raw = error instanceof Error ? error.message : String(error);
  return { code, message: redactString(raw) };
}

export function runCli(argv: readonly string[], io: CliRuntimeIo): number {
  try {
    assertNoSecretCliFlags(argv);
    return dispatchCommand(argv, io);
  } catch (error) {
    const { code, message } = formatCliError(error);
    io.stderr(`ERROR: ${message}\n`);
    return code;
  }
}

function isDirectServeSubcommand(args: readonly string[], isTTY: boolean): boolean {
  if (args[0] !== 'serve') {
    return false;
  }
  return !hasHelpToken(args.slice(1)) && !isBareInteractiveServe(args, isTTY);
}

export function resolveDirectServeArgs(
  args: readonly string[],
  isTTY: boolean
): readonly string[] | null {
  if (args.length === 0 && !isTTY) {
    return ['--stdio'];
  }
  return isDirectServeSubcommand(args, isTTY) ? args.slice(1) : null;
}

async function runAsyncSubcommand(
  args: readonly string[],
  io: CliRuntimeIo,
  env: EnvMap
): Promise<number | null> {
  if (args[0] === 'doctor' && args.includes('--live')) {
    return runDoctorAsync(args.slice(1), io, env);
  }
  if (args[0] === 'export-compliance') {
    return runExportComplianceAsync(args.slice(1), io, env);
  }
  return null;
}

export type DirectCliOutcome =
  | { readonly exitCode: number; readonly runtime?: undefined }
  | { readonly runtime: RunningMcpRuntime; readonly exitCode?: undefined };

function buildServeOverrides(
  onRuntimeStarted?: (runtime: RunningMcpRuntime) => void
): RunServeOverrides {
  return onRuntimeStarted !== undefined ? { onRuntimeStarted } : {};
}

export async function dispatchDirectCli(
  args: readonly string[],
  io: CliRuntimeIo,
  env: EnvMap = process.env,
  onRuntimeStarted?: (runtime: RunningMcpRuntime) => void
): Promise<DirectCliOutcome> {
  assertNoSecretCliFlags(args);
  const serveArgs = resolveDirectServeArgs(args, io.isTTY);
  if (serveArgs !== null) {
    const runtime = await runServeAsync(serveArgs, io, env, buildServeOverrides(onRuntimeStarted));
    return runtime === null ? { exitCode: EXIT_SUCCESS } : { runtime };
  }
  const asyncExit = await runAsyncSubcommand(args, io, env);
  return { exitCode: asyncExit ?? runCli(args, io) };
}
