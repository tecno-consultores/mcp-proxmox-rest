// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { describe, expect, it } from 'vitest';
import { CLI_VERSION, formatHelpText, runCli } from '../src/cli.js';
import { EXIT_CONFIG, EXIT_GUARDRAIL, EXIT_SUCCESS } from '../src/security/errors.js';

function captureCli(argv: readonly string[], isTTY: boolean) {
  let out = '';
  let err = '';
  const started = Date.now();
  const code = runCli(argv, {
    isTTY,
    stdout: (chunk) => {
      out += chunk;
    },
    stderr: (chunk) => {
      err += chunk;
    },
  });
  return { code, out, err, elapsedMs: Date.now() - started };
}

describe('REQ-008 & REQ-002: CLI TTY anti-hang (QA-CLI-TTY-01) and secret-flag block', () => {
  it('REQ-008: prints exact help and exits 0 in <= 5000ms on bare interactive TTY invocation', () => {
    const expectedHelp = [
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

    expect(formatHelpText()).toBe(expectedHelp);

    const res = captureCli([], true);
    expect(res.code).toBe(EXIT_SUCCESS);
    expect(res.out).toBe(`${expectedHelp}\n`);
    expect(res.err).toBe('');
    expect(res.elapsedMs).toBeLessThanOrEqual(5000);
  });

  it('REQ-008: handles --help, --version, and unknown commands on both TTY and non-TTY', () => {
    const helpRes = captureCli(['--help'], false);
    expect(helpRes.code).toBe(EXIT_SUCCESS);
    expect(helpRes.out).toContain('mcp-proxmox-rest serve --stdio');

    const verRes = captureCli(['--version'], false);
    expect(verRes.code).toBe(EXIT_SUCCESS);
    expect(verRes.out).toBe(`${CLI_VERSION}\n`);

    const badTty = captureCli(['nonexistent'], true);
    expect(badTty.code).toBe(EXIT_CONFIG);
    expect(badTty.err).toBe(
      "Unknown or incomplete command. Run 'mcp-proxmox-rest --help' for usage.\n"
    );

    const badNonTty = captureCli(['nonexistent'], false);
    expect(badNonTty.code).toBe(EXIT_CONFIG);
  });

  it('REQ-002: blocks cleartext secret CLI flags with exit code 6 and exact flag name', () => {
    const flagRes = captureCli(['serve', '--token-secret=super-secret'], false);
    expect(flagRes.code).toBe(EXIT_GUARDRAIL);
    expect(flagRes.err).toBe(
      "ERROR: Cleartext secret CLI flag '--token-secret' is forbidden; use environment variables.\n"
    );

    const pwRes = captureCli(['--password', 'abc'], false);
    expect(pwRes.code).toBe(EXIT_GUARDRAIL);
    expect(pwRes.err).toContain("'--password'");
  });

  it('REQ-008: handles non-TTY bare invocation and unexpected IO errors cleanly', () => {
    const bareNonTty = captureCli([], false);
    expect(bareNonTty.code).toBe(EXIT_CONFIG);

    let errOut = '';
    const errCode = runCli(['--version'], {
      isTTY: false,
      stdout: () => {
        throw new Error('broken pipe');
      },
      stderr: (chunk) => {
        errOut += chunk;
      },
    });
    expect(errCode).toBe(EXIT_CONFIG);
    expect(errOut).toBe('ERROR: broken pipe\n');

    let strErr = '';
    const strCode = runCli(['--version'], {
      isTTY: false,
      stdout: () => {
        throw 'string-failure' as unknown as Error;
      },
      stderr: (chunk) => {
        strErr += chunk;
      },
    });
    expect(strCode).toBe(EXIT_CONFIG);
    expect(strErr).toBe('ERROR: string-failure\n');
  });
});
