#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { pathToFileURL } from 'node:url';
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
} from './cli/commands.js';
import {
  loadRuntimeConfigFromEnv,
  startMcpRuntime,
  type EnvMap,
  type RunningMcpRuntime,
  type RuntimeTransportMode,
  type StartRuntimeOptions,
} from './runtime/bootstrap.js';
import {
  EXIT_CONFIG,
  EXIT_GUARDRAIL,
  EXIT_SUCCESS,
  ProxmoxSecurityError,
} from './security/errors.js';
import { PACKAGE_VERSION } from './version.js';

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

function assertNoSecretCliFlags(argv: readonly string[]): void {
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

function getFlagArg(args: readonly string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  return idx >= 0 ? args[idx + 1] : undefined;
}

function parseOptionalPort(args: readonly string[]): number | undefined {
  const rawPort = getFlagArg(args, '--port');
  if (rawPort === undefined) {
    return undefined;
  }
  const parsed = Number(rawPort);
  return Number.isInteger(parsed) ? parsed : undefined;
}

export function parseServeFlags(args: readonly string[]): ServeFlags {
  const host = getFlagArg(args, '--host');
  const port = parseOptionalPort(args);
  return {
    mode: args.includes('--http') ? 'http' : 'stdio',
    checkOnly: args.includes('--check'),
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

export async function runServeAsync(
  args: readonly string[],
  io: CliRuntimeIo,
  env: EnvMap = process.env,
  overrides: Pick<StartRuntimeOptions, 'deps' | 'stdioTransport'> = {}
): Promise<RunningMcpRuntime | null> {
  assertNoSecretCliFlags(args);
  const flags = parseServeFlags(args);
  const config = buildServeConfig(env, flags);
  if (flags.checkOnly) {
    emitServeCheckSummary(io, flags, config);
    return null;
  }
  const runtime = await startMcpRuntime({ mode: flags.mode, config, ...overrides });
  const endpoint =
    runtime.mode === 'http' ? `http://${config.httpHost}:${String(runtime.port)}/mcp` : 'stdio';
  io.stderr(`mcp-proxmox-rest v${CLI_VERSION} serving MCP on ${endpoint}\n`);
  return runtime;
}

function shouldShowHelp(argv: readonly string[], isTTY: boolean): boolean {
  const first = argv[0];
  if (first !== undefined && HELP_TOKENS.has(first)) {
    return true;
  }
  return argv.length === 0 && isTTY;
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

function dispatchCommand(argv: readonly string[], io: CliRuntimeIo): number {
  const first = argv[0];
  if (first !== undefined && VERSION_TOKENS.has(first)) {
    io.stdout(`${CLI_VERSION}\n`);
    return EXIT_SUCCESS;
  }
  if (shouldShowHelp(argv, io.isTTY)) {
    io.stdout(`${formatHelpText()}\n`);
    return EXIT_SUCCESS;
  }
  const sub = lookupSubcommand(first);
  if (sub !== undefined) {
    return sub(argv.slice(1), io);
  }
  io.stderr("Unknown or incomplete command. Run 'mcp-proxmox-rest --help' for usage.\n");
  return EXIT_CONFIG;
}

export function runCli(argv: readonly string[], io: CliRuntimeIo): number {
  try {
    assertNoSecretCliFlags(argv);
    return dispatchCommand(argv, io);
  } catch (error) {
    const code = error instanceof ProxmoxSecurityError ? error.exitCode : EXIT_CONFIG;
    const message = error instanceof Error ? error.message : String(error);
    io.stderr(`ERROR: ${message}\n`);
    return code;
  }
}

/* v8 ignore start */
// Stryker disable all: direct CLI entrypoint bootstrap
function isDirectEntrypoint(): boolean {
  const entry = process.argv[1];
  if (entry === undefined) {
    return false;
  }
  return import.meta.url === pathToFileURL(entry).href;
}

function attachShutdownSignals(runtime: RunningMcpRuntime): void {
  const shutdown = (): void => {
    void runtime.close().finally(() => process.exit(EXIT_SUCCESS));
  };
  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);
}

function reportCliFatalError(error: unknown, io: CliRuntimeIo): never {
  const code = error instanceof ProxmoxSecurityError ? error.exitCode : EXIT_CONFIG;
  const message = error instanceof Error ? error.message : String(error);
  io.stderr(`ERROR: ${message}\n`);
  process.exit(code);
}

async function runDirectServe(args: readonly string[], io: CliRuntimeIo): Promise<void> {
  try {
    const runtime = await runServeAsync(args, io);
    if (runtime === null) {
      process.exit(EXIT_SUCCESS);
    }
    attachShutdownSignals(runtime);
  } catch (error) {
    reportCliFatalError(error, io);
  }
}

async function runDirectMain(): Promise<void> {
  const args = process.argv.slice(2);
  const io: CliRuntimeIo = {
    isTTY: Boolean(process.stdin.isTTY),
    stdout: (chunk) => process.stdout.write(chunk),
    stderr: (chunk) => process.stderr.write(chunk),
  };
  if (args[0] === 'serve') {
    await runDirectServe(args.slice(1), io);
    return;
  }
  if (args[0] === 'doctor' && args.includes('--live')) {
    process.exit(await runDoctorAsync(args.slice(1), io));
  }
  if (args[0] === 'export-compliance') {
    process.exit(await runExportComplianceAsync(args.slice(1), io));
  }
  process.exit(runCli(args, io));
}

if (isDirectEntrypoint()) {
  void runDirectMain();
}
// Stryker restore all
/* v8 ignore stop */
