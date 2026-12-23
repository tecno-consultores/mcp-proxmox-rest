// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as path from 'node:path';
import { describe, expect, it } from 'vitest';
import { COLLECTOR_ENDPOINT_REGISTRY } from '../../src/proxmox/collectorEndpoints.js';
import { parseProxmoxApiDocJs } from '../../src/services/docsSchemaParser.js';

describe('REQ-070: Contract verification of all collector endpoints against Proxmox VE/PBS apidoc.js schemas', () => {
  it('verifies every PVE and PBS endpoint in COLLECTOR_ENDPOINT_REGISTRY exists with GET in captured apidoc.js', () => {
    const pveApiDoc = fs.readFileSync(
      path.resolve('tests/fixtures/captures/pve/apidoc.js'),
      'utf8'
    );
    const pbsApiDoc = fs.readFileSync(
      path.resolve('tests/fixtures/captures/pbs/apidoc.js'),
      'utf8'
    );

    const pveEntries = parseProxmoxApiDocJs(pveApiDoc, 'pve');
    const pbsEntries = parseProxmoxApiDocJs(pbsApiDoc, 'pbs');
    const pveByPath = new Map(pveEntries.map((e) => [e.path, e]));
    const pbsByPath = new Map(pbsEntries.map((e) => [e.path, e]));

    expect(COLLECTOR_ENDPOINT_REGISTRY.length).toBeGreaterThanOrEqual(40);
    for (const spec of COLLECTOR_ENDPOINT_REGISTRY) {
      const table = spec.product === 'pve' ? pveByPath : pbsByPath;
      const found = table.get(spec.schemaPath);
      expect(
        found,
        `Missing ${spec.product.toUpperCase()} apidoc.js schema entry for '${spec.schemaPath}'`
      ).toBeDefined();
      expect(
        found?.methods,
        `Endpoint '${spec.schemaPath}' missing HTTP method ${spec.method}`
      ).toContain(spec.method);
    }
  });
});
