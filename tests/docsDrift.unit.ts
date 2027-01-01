// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// 8-Vector Documentation, Governance, Manifest, Stryker, Orphan & Zero-v8-Ignore Drift Guard (REQ-077..REQ-080, REQ-123).

import * as fs from 'node:fs';
import * as path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  ALL_TOOL_DESCRIPTORS,
  MAX_MCP_TOOLS,
  MUTATION_TOOL_NAMES,
} from '../src/mcp/toolCatalog.js';
import { REDACTION_KEY_SUBSTRINGS } from '../src/security/redactor.js';
import { PACKAGE_VERSION } from '../src/version.js';

const ROOT = process.cwd();

function readText(relPath: string): string {
  return fs.readFileSync(path.join(ROOT, relPath), 'utf8');
}

function walkFiles(dir: string, ext: string): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkFiles(full, ext));
    } else if (entry.name.endsWith(ext)) {
      out.push(path.relative(ROOT, full).replaceAll('\\', '/'));
    }
  }
  return out;
}

describe('REQ-077, REQ-078, REQ-079, REQ-080, REQ-123 & REQ-126: 8-Vector Automated Documentation, Manifest, Env, CALM, Stryker & Hygiene Drift Guard', () => {
  it('REQ-123 (Vector 1): enforces exact version parity across package.json, src/version.ts, server.json, CALM, Dockerfile, SKILL & EN/ES docs', () => {
    const pkg = JSON.parse(readText('package.json')) as { version: string; name: string };
    const srv = JSON.parse(readText('server.json')) as {
      version: string;
      description: string;
      packages: Array<{ version: string }>;
    };
    const calm = JSON.parse(readText('architecture/mcp-proxmox-rest.calm.json')) as {
      metadata: Array<{ 'qa-11x': { version: string } }>;
    };

    expect(PACKAGE_VERSION).toBe(pkg.version);
    expect(srv.version).toBe(pkg.version);
    expect(srv.description.length).toBeLessThanOrEqual(100);
    expect(srv.packages[0]?.version).toBe(pkg.version);
    expect(calm.metadata[0]?.['qa-11x'].version).toBe(pkg.version);
    expect(readText('Dockerfile')).toContain(`ARG VERSION=${pkg.version}`);
    expect(readText('Dockerfile')).toMatch(/FROM node:24-slim@sha256:[a-f0-9]{64}/);

    const versionedDocs = [
      'README.md',
      'README.es.md',
      'CHANGELOG.md',
      'CHANGELOG.es.md',
      'TESTING.md',
      'TESTING.es.md',
      'ROADMAP.md',
      'ROADMAP.es.md',
      'AGENTS.md',
      'assets/SKILL.md',
      'docs/architecture/mcp-proxmox-rest-architecture.md',
      'docs/architecture/mcp-proxmox-rest-architecture.es.md',
    ];
    for (const rel of versionedDocs) {
      expect(readText(rel), `Expected version ${pkg.version} in ${rel}`).toContain(pkg.version);
    }

    expect(readText('CHANGELOG.md')).toContain('## [Unreleased]');
    expect(readText('CHANGELOG.md')).toContain(`## [${pkg.version}]`);
    expect(readText('CHANGELOG.md')).toContain('### BREAKING');
    expect(readText('CHANGELOG.es.md')).toContain('## [Unreleased]');
    expect(readText('CHANGELOG.es.md')).toContain(`## [${pkg.version}]`);
    expect(readText('CHANGELOG.es.md')).toContain('BREAKING');
  });

  it('REQ-123 & REQ-135 (Vector 2): enforces exact 30-tool, RO/mutation split, profile counts, requiredScope & redaction rule parity', () => {
    const roCount = ALL_TOOL_DESCRIPTORS.filter((t) => !t.isMutation).length;
    const mutCount = MUTATION_TOOL_NAMES.size;
    expect(ALL_TOOL_DESCRIPTORS).toHaveLength(MAX_MCP_TOOLS);
    expect(roCount).toBe(24);
    expect(mutCount).toBe(6);

    const readme = readText('README.md');
    for (const tool of ALL_TOOL_DESCRIPTORS) {
      expect(readme, `README.md missing tool ${tool.name}`).toContain(`\`${tool.name}\``);
    }
    expect(readme).toContain('| `proxmox_plan_remediation` | `proxmox:mutate` |');

    const agents = readText('AGENTS.md');
    expect(agents).toContain('24');
    expect(agents).toContain('30');
    expect(agents).toContain('6');

    const profileCounts = new Map<string, number>();
    for (const profile of ['full', 'sre-ro', 'secops-audit', 'pbs-backup', 'vmware-migration']) {
      profileCounts.set(
        profile,
        ALL_TOOL_DESCRIPTORS.filter((t) => t.profiles.includes(profile as never)).length
      );
    }
    expect(profileCounts.get('full')).toBe(30);
    expect(profileCounts.get('sre-ro')).toBe(16);
    expect(profileCounts.get('secops-audit')).toBe(13);
    expect(profileCounts.get('pbs-backup')).toBe(10);
    expect(profileCounts.get('vmware-migration')).toBe(14);

    const archEn = readText('docs/architecture/mcp-proxmox-rest-architecture.md');
    for (const [profile, count] of profileCounts.entries()) {
      expect(archEn, `Architecture doc missing count ${count} for ${profile}`).toContain(
        `\`${profile}\``
      );
      expect(archEn).toContain(`\`${count}\``);
    }

    const securityMd = readText('SECURITY.md');
    expect(securityMd).toContain(`\`${REDACTION_KEY_SUBSTRINGS.length}\``);
  });

  it('REQ-123 (Vector 3): verifies every PROXMOX_* and SEMAPHORE_* env var read by bootstrap.ts & cli/commands.ts is documented in .env.example and README EN/ES', () => {
    const combinedSrc = `${readText('src/runtime/bootstrap.ts')}\n${readText('src/cli/commands.ts')}`;
    const envMatches = [...combinedSrc.matchAll(/['"]((?:PROXMOX|SEMAPHORE)_[A-Z0-9_]+)['"]/g)];
    const codeEnvVars = [...new Set(envMatches.map((m) => m[1]!))].sort((a, b) =>
      a.localeCompare(b)
    );
    expect(codeEnvVars.length).toBeGreaterThanOrEqual(27);

    const envExample = readText('.env.example');
    const readmeEn = readText('README.md');
    const readmeEs = readText('README.es.md');
    for (const envVar of codeEnvVars) {
      expect(envExample, `.env.example missing ${envVar}`).toContain(envVar);
      expect(readmeEn, `README.md missing ${envVar}`).toContain(envVar);
      expect(readmeEs, `README.es.md missing ${envVar}`).toContain(envVar);
    }
  });

  it('REQ-123 (Vectors 4..8): verifies FINOS CALM 13/12/3, zero v8-ignore, zero orphans, executable scripts, 3-shard Stryker & 4-job CI', () => {
    // Vector 4: FINOS CALM 13/12/3 referential integrity + ADRs 0001..0009
    const calm = JSON.parse(readText('architecture/mcp-proxmox-rest.calm.json')) as {
      nodes: Array<{ 'unique-id': string }>;
      relationships: Array<{
        'unique-id': string;
        'relationship-type': {
          connects: { source: { node: string }; destination: { node: string } };
        };
      }>;
      controls: Record<string, { enabled: boolean; nodes: string[]; relationships: string[] }>;
    };

    const nodeIds = new Set(calm.nodes.map((n) => n['unique-id']));
    const relIds = new Set(calm.relationships.map((r) => r['unique-id']));
    expect(nodeIds.size).toBe(13);
    expect(relIds.size).toBe(12);
    for (const requiredNode of [
      'proxmox-pdm',
      'oidc-idp',
      'prometheus-scraper',
      'ndjson-audit-sink',
      'npm-registry',
    ]) {
      expect(nodeIds.has(requiredNode), `CALM missing node ${requiredNode}`).toBe(true);
    }
    for (const rel of calm.relationships) {
      expect(nodeIds.has(rel['relationship-type'].connects.source.node)).toBe(true);
      expect(nodeIds.has(rel['relationship-type'].connects.destination.node)).toBe(true);
    }
    for (const ctrl of Object.values(calm.controls)) {
      expect(ctrl.enabled).toBe(true);
      for (const n of ctrl.nodes) {
        expect(nodeIds.has(n)).toBe(true);
      }
      for (const r of ctrl.relationships) {
        expect(relIds.has(r)).toBe(true);
      }
    }

    const adrs = fs.readdirSync(path.join(ROOT, 'docs/adr')).sort((a, b) => a.localeCompare(b));
    for (const num of [
      '0001',
      '0002',
      '0003',
      '0004',
      '0005',
      '0006',
      '0007',
      '0008',
      '0009',
      '0010',
    ]) {
      expect(
        adrs.some((f) => f.startsWith(`${num}-`)),
        `Missing ADR ${num}`
      ).toBe(true);
    }
    expect(fs.existsSync(path.join(ROOT, 'CONTRIBUTING.md'))).toBe(true);
    expect(fs.existsSync(path.join(ROOT, 'docs/specs/README.md'))).toBe(true);

    // Vector 5: Zero /* v8 ignore */ pragmas in src/ (REQ-120)
    const srcFiles = walkFiles(path.join(ROOT, 'src'), '.ts');
    for (const rel of srcFiles) {
      expect(readText(rel), `Forbidden v8 ignore pragma found in ${rel}`).not.toMatch(
        /v8\s+ignore/i
      );
    }

    // Vector 6: Zero orphan files or unpinned legacy Compose services
    for (const orphan of [
      'src/mcp/roHandlers.ts',
      'test/load-test.mjs',
      'tests/fixtures/proxmoxFleetFixtures.ts',
    ]) {
      expect(
        fs.existsSync(path.join(ROOT, orphan)),
        `Orphan file should not exist: ${orphan}`
      ).toBe(false);
    }
    const qaCompose = readText('docker-compose.qa.yml');
    expect(qaCompose).not.toContain('zaproxy/zap');
    expect(qaCompose).not.toContain('karatelabs');
    expect(readText('Makefile')).toContain('./scripts/qa.sh');
    expect(readText('scripts/publicar-mcp.sh')).not.toMatch(/^\s*source\s+/m);

    // Vector 7: Executable permissions (QA-GIT-MODE-01) on operational scripts
    for (const execScript of [
      'scripts/qa.sh',
      'scripts/verificar-arquitectura.mjs',
      'scripts/verificar-stryker-por-archivo.mjs',
      'test/dast-audit.mjs',
      'test/run-bdd-feature.mjs',
      'test/run-promptfoo-evals.mjs',
      'test/promptfoo-mcp-provider.mjs',
    ]) {
      const mode = fs.statSync(path.join(ROOT, execScript)).mode;
      expect(mode & 0o111, `Script must be executable (+x): ${execScript}`).toBeGreaterThan(0);
    }

    // Vector 8: 3-shard Stryker config integrity + 4-job parallel CI workflow
    const shardFiles = [
      'stryker.security.config.json',
      'stryker.proxmox.config.json',
      'stryker.mcp-runtime.config.json',
    ];
    const allMutated = new Set<string>();
    for (const sf of shardFiles) {
      const cfg = JSON.parse(readText(sf)) as {
        mutate: string[];
        thresholds: { break: number };
      };
      expect(cfg.thresholds.break).toBeGreaterThanOrEqual(80);
      for (const target of cfg.mutate) {
        expect(
          fs.existsSync(path.join(ROOT, target)),
          `Missing Stryker mutate target ${target}`
        ).toBe(true);
        expect(
          allMutated.has(target),
          `Duplicate Stryker mutate target across shards: ${target}`
        ).toBe(false);
        allMutated.add(target);
      }
    }
    expect(allMutated.size).toBeGreaterThanOrEqual(28);

    const ciYml = readText('.github/workflows/qa-11x-pr.yml');
    for (const job of ['qa-fast:', 'compat-node:', 'e2e-compose:', 'mutation:']) {
      expect(ciYml, `CI workflow missing job ${job}`).toContain(job);
    }
  });
});
