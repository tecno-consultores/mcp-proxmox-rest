// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { CLI_SUBCOMMANDS } from '../src/cli/commands.js';
import { CLI_VERSION, formatHelpText, runCli } from '../src/cli.js';
import { EXIT_CONFIG, EXIT_GUARDRAIL, EXIT_SUCCESS } from '../src/security/errors.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-proxmox-cli-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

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

describe('REQ-008, REQ-002 & REQ-020: CLI 9 subcommands, TTY anti-hang (QA-CLI-TTY-01) and secret-flag block', () => {
  it('REQ-008: prints exact help and exits 0 in <= 5000ms on bare interactive TTY invocation', () => {
    expect(CLI_SUBCOMMANDS).toHaveLength(9);
    const expectedHelp = [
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

    expect(formatHelpText()).toBe(expectedHelp);

    const res = captureCli([], true);
    expect(res.code).toBe(EXIT_SUCCESS);
    expect(res.out).toBe(`${expectedHelp}\n`);
    expect(res.err).toBe('');
    expect(res.elapsedMs).toBeLessThanOrEqual(5000);
  });

  it('REQ-008 & REQ-020: executes all 9 CLI subcommands cleanly', () => {
    const dir = makeTempDir();
    expect(captureCli(['--help'], false).code).toBe(EXIT_SUCCESS);
    expect(captureCli(['--version'], false).out).toBe(`${CLI_VERSION}\n`);

    const docRes = captureCli(['doctor'], false);
    expect(docRes.code).toBe(EXIT_SUCCESS);
    expect(JSON.parse(docRes.out)).toEqual({
      status: 'OK',
      node: process.version,
      zero_ssh: true,
      zero_external_db: true,
      subcommands: 9,
    });

    const cfgRes = captureCli(['mcp-config'], false);
    expect(cfgRes.code).toBe(EXIT_SUCCESS);
    expect(JSON.parse(cfgRes.out)).toEqual({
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
    });
    expect(captureCli(['print-config'], false).out).toBe(cfgRes.out);

    const serveRes = captureCli(['serve', '--stdio'], false);
    expect(serveRes.code).toBe(EXIT_SUCCESS);
    expect(serveRes.out).toBe(
      'Ready to serve MCP transport (pass --stdio or --http in runtime entrypoint).\n'
    );
    expect(captureCli(['upgrade'], false).out).toBe(
      'Upgrade via: pnpm dlx @sinfallas/mcp-proxmox-rest@latest --version\n'
    );
    expect(captureCli(['uninstall'], false).out).toBe(
      'Uninstall via: pnpm remove -g @sinfallas/mcp-proxmox-rest && rm -rf ~/.config/mcp-proxmox-rest\n'
    );

    // init-inventory stdout and file 0600 (including nested parent creation)
    const invStdout = captureCli(['init-inventory'], false);
    expect(invStdout.code).toBe(EXIT_SUCCESS);
    expect(invStdout.out).toContain('token_secret_env: PVE_PROD_01_SECRET');
    const invPath = path.join(dir, 'nested', 'deep', 'proxmox.yaml');
    const invFile = captureCli(['init-inventory', '--output', invPath], false);
    expect(invFile.code).toBe(EXIT_SUCCESS);
    expect(invFile.out).toBe(`Created 0600 fleet inventory template at ${invPath}\n`);
    expect(fs.statSync(invPath).mode & 0o777).toBe(0o600);
    expect(fs.readFileSync(invPath, 'utf8')).toBe(invStdout.out);

    // install-skill stdout and file
    const expectedSkill = [
      '# mcp-proxmox-rest Skill',
      'Use read-only diagnostic tools first (`proxmox_run_360_diagnostics`, `proxmox_run_cis_audit`).',
      'Always plan via `proxmox_plan_remediation` before any Safe Mode mutation.',
    ].join('\n');
    expect(captureCli(['install-skill'], false).out).toBe(`${expectedSkill}\n`);
    const skillDir = path.join(dir, 'nested', 'skill');
    const skillRes = captureCli(['install-skill', '--dir', skillDir], false);
    expect(skillRes.code).toBe(EXIT_SUCCESS);
    const skillPath = path.join(skillDir, 'SKILL.md');
    expect(skillRes.out).toBe(`Installed SKILL.md to ${skillPath}\n`);
    expect(fs.readFileSync(skillPath, 'utf8')).toBe(`${expectedSkill}\n`);

    // completion bash/zsh/fish and unsupported shell
    const cmds = CLI_SUBCOMMANDS.join(' ');
    expect(captureCli(['completion'], false).out).toBe(
      `# bash completion for mcp-proxmox-rest\n# commands: ${cmds}\n`
    );
    expect(captureCli(['completion', 'zsh'], false).out).toBe(
      `# zsh completion for mcp-proxmox-rest\n# commands: ${cmds}\n`
    );
    expect(captureCli(['completion', 'fish'], false).out).toBe(
      `# fish completion for mcp-proxmox-rest\n# commands: ${cmds}\n`
    );
    const badShell = captureCli(['completion', 'csh'], false);
    expect(badShell.code).toBe(EXIT_CONFIG);
    expect(badShell.err).toBe("Unsupported shell 'csh'; expected bash, zsh, or fish.\n");

    // export-compliance missing flag, default target, and explicit target
    const noDir = captureCli(['export-compliance'], false);
    expect(noDir.code).toBe(EXIT_CONFIG);
    expect(noDir.err).toBe("Missing required '--output-dir <path>' argument.\n");

    const compDir = path.join(dir, 'compliance');
    const defaultExp = captureCli(['export-compliance', '--output-dir', compDir], false);
    expect(defaultExp.code).toBe(EXIT_SUCCESS);
    expect(fs.existsSync(path.join(compDir, 'fleet-baseline.sarif'))).toBe(true);
    const defaultFed = JSON.parse(
      fs.readFileSync(path.join(compDir, 'fleet-baseline.federation.json'), 'utf8')
    ) as Record<string, unknown>;
    expect(defaultFed.hostgrid_correlation_hosts).toEqual(['fleet-baseline']);

    const expRes = captureCli(
      ['export-compliance', '--output-dir', compDir, '--target', 'pve-01'],
      false
    );
    expect(expRes.code).toBe(EXIT_SUCCESS);
    const expJson = JSON.parse(expRes.out) as Record<string, unknown>;
    expect(expJson.sarifPath).toBe(path.join(compDir, 'pve-01.sarif'));
    expect(expJson.findingCount).toBe(30);
    expect(fs.statSync(path.join(compDir, 'pve-01.sarif')).mode & 0o777).toBe(0o600);

    expect(captureCli(['nonexistent'], true).code).toBe(EXIT_CONFIG);
    expect(captureCli(['nonexistent'], false).code).toBe(EXIT_CONFIG);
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
