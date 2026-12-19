#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { pathToFileURL } from 'node:url';
import {
  EXIT_CONFIG,
  EXIT_GUARDRAIL,
  EXIT_SUCCESS,
  ProxmoxSecurityError,
} from './security/errors.js';

export const CLI_VERSION = '0.1.0';

export interface CliRuntimeIo {
  readonly isTTY: boolean;
  readonly stdout: (chunk: string) => void;
  readonly stderr: (chunk: string) => void;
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
    '  mcp-proxmox-rest serve --stdio',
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

function shouldShowHelp(argv: readonly string[], isTTY: boolean): boolean {
  const first = argv[0];
  if (first !== undefined && HELP_TOKENS.has(first)) {
    return true;
  }
  return argv.length === 0 && isTTY;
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

if (isDirectEntrypoint()) {
  const exitCode = runCli(process.argv.slice(2), {
    isTTY: Boolean(process.stdin.isTTY),
    stdout: (chunk) => process.stdout.write(chunk),
    stderr: (chunk) => process.stderr.write(chunk),
  });
  process.exit(exitCode);
}
// Stryker restore all
/* v8 ignore stop */
