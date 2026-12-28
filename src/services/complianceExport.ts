// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { EXIT_GUARDRAIL, ProxmoxSecurityError } from '../security/errors.js';
import { isPathEscapingBase } from '../security/fileGuard.js';
import { redactUnknown } from '../security/redactor.js';
import { PACKAGE_VERSION } from '../version.js';
import type { CisAuditReport, CisDirectiveResult, CisSeverity } from './cisAudit.js';

export function resolveDefaultExportDir(
  env: Readonly<Record<string, string | undefined>> = process.env
): string {
  const xdgState = env.XDG_STATE_HOME?.trim();
  if (xdgState) {
    return path.join(xdgState, 'mcp-proxmox-rest', 'exports');
  }
  return path.join(os.homedir(), '.local', 'state', 'mcp-proxmox-rest', 'exports');
}

export const DEFAULT_EXPORT_DIR = resolveDefaultExportDir();

export interface ComplianceExportResult {
  readonly sarifPath: string;
  readonly sarifSha256Path: string;
  readonly sarifSha256: string;
  readonly federationPath?: string;
  readonly federationSha256Path?: string;
  readonly findingCount: number;
}

function mapSarifLevel(severity: CisSeverity): 'error' | 'warning' | 'note' {
  if (severity === 'CRITICAL' || severity === 'HIGH') {
    return 'error';
  }
  return severity === 'MEDIUM' ? 'warning' : 'note';
}

function fingerprintFinding(targetId: string, finding: CisDirectiveResult): string {
  return crypto.createHash('sha256').update(`${targetId}:${finding.id}`, 'utf8').digest('hex');
}

function toSarifResult(targetId: string, finding: CisDirectiveResult): Record<string, unknown> {
  return {
    ruleId: finding.id,
    level: mapSarifLevel(finding.severity),
    message: { text: `${finding.title} (${finding.status}: ${finding.reason})` },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: `proxmox://${targetId}/${finding.domain.toLowerCase()}` },
        },
      },
    ],
    partialFingerprints: {
      primaryLocationLineHash: fingerprintFinding(targetId, finding),
    },
    properties: {
      severity: finding.severity,
      status: finding.status,
      domain: finding.domain,
    },
  };
}

export function buildSarif210Report(
  targetId: string,
  cisReport: CisAuditReport
): Record<string, unknown> {
  const findings = cisReport.results.filter(
    (r) => r.status !== 'PASS' && r.status !== 'NOT_APPLICABLE'
  );
  const rules = cisReport.results.map((r) => ({
    id: r.id,
    name: r.title,
    shortDescription: { text: r.title },
    properties: { severity: r.severity, domain: r.domain },
  }));
  const raw = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: '@sinfallas/mcp-proxmox-rest',
            version: PACKAGE_VERSION,
            rules,
          },
        },
        results: findings.map((f) => toSarifResult(targetId, f)),
      },
    ],
  };
  return redactUnknown(raw) as Record<string, unknown>;
}

export function buildFederationBundleV1(
  targetId: string,
  cisReport: CisAuditReport,
  hostFqdns: readonly string[]
): Record<string, unknown> {
  const raw = {
    schema_version: '1.0',
    producer: '@sinfallas/mcp-proxmox-rest',
    producer_version: PACKAGE_VERSION,
    target_id: targetId,
    generated_at_utc: new Date().toISOString(),
    hostgrid_correlation_hosts: [...hostFqdns],
    cis_summary: {
      total: cisReport.totalDirectives,
      passed: cisReport.passed,
      failed: cisReport.failed,
      fail_closed: cisReport.failClosed,
      score_percent: cisReport.scorePercent,
    },
  };
  return redactUnknown(raw) as Record<string, unknown>;
}

function assertNotSymlinkIfExists(filePath: string): void {
  try {
    if (fs.lstatSync(filePath).isSymbolicLink()) {
      throw new ProxmoxSecurityError(
        'SYMLINK_FORBIDDEN',
        `Refusing to write to symlink path '${filePath}'.`,
        EXIT_GUARDRAIL
      );
    }
  } catch (err) {
    if (err instanceof ProxmoxSecurityError) {
      throw err;
    }
  }
}

export function writeFileAtomic0600NoFollow(filePath: string, content: string): void {
  assertNotSymlinkIfExists(filePath);
  const tmpPath = `${filePath}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  const flags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    (fs.constants.O_NOFOLLOW ?? 0);
  const fd = fs.openSync(tmpPath, flags, 0o600);
  try {
    try {
      fs.fchmodSync(fd, 0o600);
      fs.writeFileSync(fd, content, 'utf8');
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      // Best-effort cleanup of temp artifact
    }
    throw err;
  }
}

function assertWithinBase(
  realBase: string,
  targetPath: string,
  code: 'PERMISSION_DENIED' | 'SYMLINK_FORBIDDEN',
  message: string
): void {
  const rel = path.relative(realBase, targetPath);
  if (isPathEscapingBase(rel)) {
    throw new ProxmoxSecurityError(code, message, EXIT_GUARDRAIL);
  }
}

function ensureSegmentDirNoSymlink(segmentPath: string, requestedDir: string): void {
  try {
    if (fs.lstatSync(segmentPath).isSymbolicLink()) {
      throw new ProxmoxSecurityError(
        'SYMLINK_FORBIDDEN',
        `Export output_dir '${requestedDir}' traverses a symlink outside PROXMOX_EXPORT_DIR.`,
        EXIT_GUARDRAIL
      );
    }
  } catch (err) {
    if (err instanceof ProxmoxSecurityError) {
      throw err;
    }
    fs.mkdirSync(segmentPath, { mode: 0o700 });
  }
}

function createConfinedSubdirs(realBase: string, candidate: string, requestedDir: string): void {
  const rel = path.relative(realBase, candidate);
  if (rel === '') {
    return;
  }
  let current = realBase;
  for (const segment of rel.split(path.sep)) {
    current = path.join(current, segment);
    ensureSegmentDirNoSymlink(current, requestedDir);
  }
}

export function assertConfinedExportDir(
  requestedDir: string | undefined,
  allowedBaseDir = DEFAULT_EXPORT_DIR
): string {
  assertNotSymlinkIfExists(allowedBaseDir);
  fs.mkdirSync(allowedBaseDir, { recursive: true, mode: 0o700 });
  fs.chmodSync(allowedBaseDir, 0o700);
  const realBase = fs.realpathSync(allowedBaseDir);
  if (requestedDir === undefined || requestedDir.trim() === '') {
    return realBase;
  }
  const candidate = path.isAbsolute(requestedDir)
    ? path.resolve(requestedDir)
    : path.resolve(realBase, requestedDir);
  assertWithinBase(
    realBase,
    candidate,
    'PERMISSION_DENIED',
    `Export output_dir '${requestedDir}' escapes allowed PROXMOX_EXPORT_DIR '${realBase}'.`
  );
  createConfinedSubdirs(realBase, candidate, requestedDir);
  const realTarget = fs.realpathSync(candidate);
  assertWithinBase(
    realBase,
    realTarget,
    'SYMLINK_FORBIDDEN',
    `Export output_dir '${requestedDir}' resolves via symlink outside PROXMOX_EXPORT_DIR.`
  );
  fs.chmodSync(realTarget, 0o700);
  return realTarget;
}

function write0600WithSha256(
  filePath: string,
  payload: Record<string, unknown>
): { readonly sha256Path: string; readonly sha256: string } {
  const content = `${JSON.stringify(payload, null, 2)}\n`;
  const sha256 = crypto.createHash('sha256').update(content, 'utf8').digest('hex');
  writeFileAtomic0600NoFollow(filePath, content);
  const sha256Path = `${filePath}.sha256`;
  writeFileAtomic0600NoFollow(sha256Path, `${sha256}\n`);
  return { sha256Path, sha256 };
}

export function writeComplianceArtifacts0600(
  outputDir: string,
  targetId: string,
  cisReport: CisAuditReport,
  hostFqdns?: readonly string[]
): ComplianceExportResult {
  fs.mkdirSync(outputDir, { recursive: true, mode: 0o700 });
  fs.chmodSync(outputDir, 0o700);
  const safeName = targetId.replaceAll(/[^a-zA-Z0-9_-]/g, '_');
  const sarifPath = path.join(outputDir, `${safeName}.sarif`);
  const sarif = buildSarif210Report(targetId, cisReport);
  const sarifDigest = write0600WithSha256(sarifPath, sarif);
  const findingCount = cisReport.failed + cisReport.failClosed;

  if (hostFqdns === undefined) {
    return {
      sarifPath,
      sarifSha256Path: sarifDigest.sha256Path,
      sarifSha256: sarifDigest.sha256,
      findingCount,
    };
  }
  const federationPath = path.join(outputDir, `${safeName}.federation.json`);
  const bundle = buildFederationBundleV1(targetId, cisReport, hostFqdns);
  const fedDigest = write0600WithSha256(federationPath, bundle);
  return {
    sarifPath,
    sarifSha256Path: sarifDigest.sha256Path,
    sarifSha256: sarifDigest.sha256,
    federationPath,
    federationSha256Path: fedDigest.sha256Path,
    findingCount,
  };
}
