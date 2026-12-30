#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import { pathToFileURL } from 'node:url';
import { dispatchDirectCli, formatCliError, type CliRuntimeIo } from './cli/runner.js';
import type { EnvMap, RunningMcpRuntime } from './runtime/bootstrap.js';
import { EXIT_SUCCESS } from './security/errors.js';

export {
  CLI_VERSION,
  formatHelpText,
  parseServeFlags,
  runCli,
  runServeAsync,
  type CliRuntimeIo,
  type ServeFlags,
} from './cli/runner.js';

export type SignalRegistrar = (sig: 'SIGINT' | 'SIGTERM', handler: () => void) => void;

export interface DirectMainOptions {
  readonly args?: readonly string[];
  readonly io?: CliRuntimeIo;
  readonly env?: EnvMap;
  readonly exitFn?: (code: number) => void;
  readonly registerSignal?: SignalRegistrar;
}

export interface ResolvedDirectMainOptions {
  readonly args: readonly string[];
  readonly io: CliRuntimeIo;
  readonly env: EnvMap;
  readonly exitFn: (code: number) => void;
  readonly registerSignal: SignalRegistrar;
}

export function isDirectEntrypoint(entry: string | undefined, metaUrl: string): boolean {
  if (!entry) {
    return false;
  }
  try {
    return metaUrl === pathToFileURL(fs.realpathSync(entry)).href;
  } catch {
    return false;
  }
}

export function attachIdempotentShutdown(
  runtime: RunningMcpRuntime,
  exitFn: (code: number) => void,
  registerSignal: SignalRegistrar
): () => void {
  let shuttingDown = false;
  const shutdown = (): void => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    void runtime
      .close()
      .catch(() => undefined)
      .finally(() => exitFn(EXIT_SUCCESS));
  };
  registerSignal('SIGINT', shutdown);
  registerSignal('SIGTERM', shutdown);
  return shutdown;
}

export function buildDefaultMainOptions(): ResolvedDirectMainOptions {
  return {
    args: process.argv.slice(2),
    io: {
      isTTY: Boolean(process.stdin.isTTY),
      stdout: (chunk) => process.stdout.write(chunk),
      stderr: (chunk) => process.stderr.write(chunk),
    },
    env: process.env,
    exitFn: process.exit.bind(process),
    registerSignal: (sig, handler) => {
      process.once(sig, handler);
    },
  };
}

export async function runDirectMain(options: DirectMainOptions = {}): Promise<void> {
  const resolved: ResolvedDirectMainOptions = { ...buildDefaultMainOptions(), ...options };
  try {
    const outcome = await dispatchDirectCli(resolved.args, resolved.io, resolved.env, (runtime) => {
      attachIdempotentShutdown(runtime, resolved.exitFn, resolved.registerSignal);
    });
    if (outcome.runtime !== undefined) {
      return;
    }
    resolved.exitFn(outcome.exitCode);
  } catch (error) {
    const { code, message } = formatCliError(error);
    resolved.io.stderr(`ERROR: ${message}\n`);
    resolved.exitFn(code);
  }
}

export function maybeRunDirectMain(
  entry: string | undefined,
  metaUrl: string,
  runner: () => Promise<void>
): boolean {
  if (!isDirectEntrypoint(entry, metaUrl)) {
    return false;
  }
  void runner();
  return true;
}

maybeRunDirectMain(process.argv[1], import.meta.url, () => runDirectMain());
