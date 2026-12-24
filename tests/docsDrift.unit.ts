// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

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

describe('REQ-077, REQ-078, REQ-079 & REQ-080: Automated documentation, cleanup, manifest, env var & CALM drift guard', () => {
  it('enforces exact version parity across package.json, src/version.ts, server.json, CALM, SKILL & EN/ES docs', () => {
    const pkg = JSON.parse(readText('package.json')) as { version: string; name: string };
    const srv = JSON.parse(readText('server.json')) as {
      version: string;
      packages: Array<{ version: string }>;
    };
    const calm = JSON.parse(readText('architecture/mcp-proxmox-rest.calm.json')) as {
      metadata: Array<{ 'qa-11x': { version: string } }>;
    };

    expect(PACKAGE_VERSION).toBe(pkg.version);
    expect(srv.version).toBe(pkg.version);
    expect(srv.packages[0]?.version).toBe(pkg.version);
    expect(calm.metadata[0]?.['qa-11x'].version).toBe(pkg.version);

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

  it('enforces exact 29-tool, RO/mutation split, profile counts & redaction rule parity across docs', () => {
    const roCount = ALL_TOOL_DESCRIPTORS.filter((t) => !t.isMutation).length;
    const mutCount = MUTATION_TOOL_NAMES.size;
    expect(ALL_TOOL_DESCRIPTORS).toHaveLength(MAX_MCP_TOOLS);
    expect(roCount).toBe(23);
    expect(mutCount).toBe(6);

    const readme = readText('README.md');
    for (const tool of ALL_TOOL_DESCRIPTORS) {
      expect(readme, `README.md missing tool ${tool.name}`).toContain(`\`${tool.name}\``);
    }

    const agents = readText('AGENTS.md');
    expect(agents).toContain('23');
    expect(agents).toContain('29');
    expect(agents).toContain('6');

    const profileCounts = new Map<string, number>();
    for (const profile of ['full', 'sre-ro', 'secops-audit', 'pbs-backup', 'vmware-migration']) {
      profileCounts.set(
        profile,
        ALL_TOOL_DESCRIPTORS.filter((t) => t.profiles.includes(profile as never)).length
      );
    }
    expect(profileCounts.get('full')).toBe(29);
    expect(profileCounts.get('sre-ro')).toBe(15);
    expect(profileCounts.get('secops-audit')).toBe(12);
    expect(profileCounts.get('pbs-backup')).toBe(10);
    expect(profileCounts.get('vmware-migration')).toBe(13);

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

  it('verifies every PROXMOX_* and SEMAPHORE_* env var read by bootstrap.ts is documented in .env.example and README EN/ES', () => {
    const bootstrapSrc = readText('src/runtime/bootstrap.ts');
    const envMatches = [...bootstrapSrc.matchAll(/['"]((?:PROXMOX|SEMAPHORE)_[A-Z0-9_]+)['"]/g)];
    const codeEnvVars = [...new Set(envMatches.map((m) => m[1]!))].sort((a, b) =>
      a.localeCompare(b)
    );
    expect(codeEnvVars.length).toBeGreaterThanOrEqual(25);

    const envExample = readText('.env.example');
    const readmeEn = readText('README.md');
    const readmeEs = readText('README.es.md');
    for (const envVar of codeEnvVars) {
      expect(envExample, `.env.example missing ${envVar}`).toContain(envVar);
      expect(readmeEn, `README.md missing ${envVar}`).toContain(envVar);
      expect(readmeEs, `README.es.md missing ${envVar}`).toContain(envVar);
    }
  });

  it('verifies FINOS CALM 12/11/3 referential integrity, ADRs 0001..0008, CONTRIBUTING.md & docs/specs/README.md', () => {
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
    expect(nodeIds.size).toBe(12);
    expect(relIds.size).toBe(11);
    for (const requiredNode of [
      'proxmox-pdm',
      'oidc-idp',
      'prometheus-scraper',
      'ndjson-audit-sink',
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
    for (const num of ['0001', '0002', '0003', '0004', '0005', '0006', '0007', '0008', '0009']) {
      expect(
        adrs.some((f) => f.startsWith(`${num}-`)),
        `Missing ADR ${num}`
      ).toBe(true);
    }
    expect(fs.existsSync(path.join(ROOT, 'CONTRIBUTING.md'))).toBe(true);
    expect(fs.existsSync(path.join(ROOT, 'docs/specs/README.md'))).toBe(true);
    expect(fs.existsSync(path.join(ROOT, 'src/mcp/roHandlers.ts'))).toBe(false);
    expect(readText('Makefile')).toContain('./scripts/qa.sh');
    expect(readText('scripts/publicar-mcp.sh')).not.toMatch(/^\s*source\s+/m);
  });
});
