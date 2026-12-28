// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { parse as parseYaml } from 'yaml';
import { z } from 'zod';
import { EXIT_CONFIG, EXIT_GUARDRAIL, ProxmoxSecurityError } from '../security/errors.js';
import { readSecureFileUtf8Sync, type SecureFileReadOptions } from '../security/fileGuard.js';
import { normalizeTlsFingerprint, validateTargetUrl } from '../security/ssrfGuard.js';

export type ProxmoxTargetKind = 'pve' | 'pbs' | 'pdm';

export interface FleetTarget {
  readonly id: string;
  readonly name: string;
  readonly kind: ProxmoxTargetKind;
  readonly host: string;
  readonly port: number;
  readonly tokenId: string;
  readonly tokenSecretEnv: string;
  readonly tlsFingerprintSha256?: string;
  readonly tlsCaFile?: string;
  readonly allowWrites: boolean;
  readonly tags: readonly string[];
}

export interface FleetInventory {
  readonly targets: readonly FleetTarget[];
}

const ENV_VAR_RE = /^[A-Z_][A-Z0-9_]*$/;
const FORBIDDEN_CLEARTEXT_KEYS: ReadonlySet<string> = new Set([
  'token_secret',
  'tokensecret',
  'password',
  'passwd',
  'secret',
  'api_token',
  'apitoken',
  'private_key',
  'privatekey',
]);

const RawTargetSchema = z
  .object({
    id: z.string().min(1).max(64),
    name: z.string().min(1).max(128).optional(),
    kind: z.enum(['pve', 'pbs', 'pdm']),
    host: z.string().min(1),
    port: z.number().int().min(1).max(65535).optional(),
    token_id: z.string().min(3).max(128),
    token_secret_env: z.string().regex(ENV_VAR_RE, 'Must be an uppercase ENV variable name'),
    tls_fingerprint_sha256: z.string().optional(),
    tls_ca_file: z.string().min(1).optional(),
    allow_writes: z.boolean().optional(),
    tags: z.array(z.string().min(1).max(64)).optional(),
  })
  .strict();

const RawInventorySchema = z
  .object({
    targets: z.array(RawTargetSchema).min(1),
  })
  .strict();

function assertObjectEntriesClean(record: Record<string, unknown>, pointer: string): void {
  for (const [key, value] of Object.entries(record)) {
    if (FORBIDDEN_CLEARTEXT_KEYS.has(key.toLowerCase())) {
      throw new ProxmoxSecurityError(
        'CLEARTEXT_SECRET_FORBIDDEN',
        `Cleartext secret field '${key}' is forbidden at ${pointer}; use 'token_secret_env'.`,
        EXIT_GUARDRAIL
      );
    }
    assertNoCleartextKeys(value, `${pointer}.${key}`);
  }
}

function assertNoCleartextKeys(node: unknown, pointer = 'root'): void {
  if (Array.isArray(node)) {
    node.forEach((item, idx) => assertNoCleartextKeys(item, `${pointer}[${idx}]`));
    return;
  }
  if (node !== null && typeof node === 'object') {
    assertObjectEntriesClean(node as Record<string, unknown>, pointer);
  }
}

const DEFAULT_PORTS: Readonly<Record<ProxmoxTargetKind, number>> = Object.freeze({
  pve: 8006,
  pbs: 8007,
  pdm: 8443,
});

function assertNoPortConflict(explicitPort: number | undefined, urlPort: string): void {
  if (explicitPort !== undefined && urlPort !== '' && Number(urlPort) !== explicitPort) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `Conflicting explicit port (${explicitPort}) vs host URL port (${urlPort}).`,
      EXIT_CONFIG
    );
  }
}

function resolveTargetPort(
  kind: ProxmoxTargetKind,
  explicitPort: number | undefined,
  urlPort: string
): number {
  assertNoPortConflict(explicitPort, urlPort);
  if (explicitPort !== undefined) {
    return explicitPort;
  }
  return urlPort !== '' ? Number(urlPort) : DEFAULT_PORTS[kind];
}

function assertPdmReadOnly(kind: ProxmoxTargetKind, allowWrites: boolean): void {
  if (kind === 'pdm' && allowWrites) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      "Proxmox Datacenter Manager (kind: 'pdm') targets are strictly read-only; allow_writes must be false.",
      EXIT_GUARDRAIL
    );
  }
}

const EXPLICIT_URL_PORT_RE = /^https:\/\/(?:\[[^\]]+\]|[^/:]+):(\d+)(?:\/|$)/i;

function extractRawUrlPort(rawHost: string, parsedPort: string): string {
  if (parsedPort !== '') {
    return parsedPort;
  }
  const match = EXPLICIT_URL_PORT_RE.exec(rawHost.trim());
  return match?.[1] ?? '';
}

function pickOptionalTargetTls(
  raw: z.infer<typeof RawTargetSchema>
): Pick<FleetTarget, 'tlsFingerprintSha256' | 'tlsCaFile'> {
  return {
    ...(raw.tls_fingerprint_sha256 !== undefined
      ? { tlsFingerprintSha256: normalizeTlsFingerprint(raw.tls_fingerprint_sha256) }
      : {}),
    ...(raw.tls_ca_file !== undefined ? { tlsCaFile: raw.tls_ca_file.trim() } : {}),
  };
}

function buildFleetTarget(raw: z.infer<typeof RawTargetSchema>): FleetTarget {
  const allowWrites = raw.allow_writes ?? false;
  assertPdmReadOnly(raw.kind, allowWrites);
  const parsedUrl = validateTargetUrl(raw.host);
  const rawUrlPort = extractRawUrlPort(raw.host, parsedUrl.port);
  return {
    id: raw.id,
    name: raw.name ?? raw.id,
    kind: raw.kind,
    host: parsedUrl.origin,
    port: resolveTargetPort(raw.kind, raw.port, rawUrlPort),
    tokenId: raw.token_id,
    tokenSecretEnv: raw.token_secret_env,
    ...pickOptionalTargetTls(raw),
    allowWrites,
    tags: Object.freeze([...(raw.tags ?? [])]),
  };
}

function assertUniqueTargetIds(targets: readonly z.infer<typeof RawTargetSchema>[]): void {
  const seen = new Set<string>();
  for (const target of targets) {
    if (seen.has(target.id)) {
      throw new ProxmoxSecurityError(
        'INVALID_CONFIG',
        `Duplicate target id '${target.id}' in fleet inventory.`,
        EXIT_CONFIG
      );
    }
    seen.add(target.id);
  }
}

export function parseFleetInventoryContent(rawContent: string): FleetInventory {
  let parsed: unknown;
  try {
    parsed = parseYaml(rawContent);
  } catch {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      'Failed to parse inventory YAML/JSON.',
      EXIT_CONFIG
    );
  }
  assertNoCleartextKeys(parsed);
  const validated = RawInventorySchema.safeParse(parsed);
  if (!validated.success) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `Invalid fleet inventory schema: ${validated.error.issues[0]?.message ?? 'unknown'}`,
      EXIT_CONFIG
    );
  }
  assertUniqueTargetIds(validated.data.targets);
  return { targets: Object.freeze(validated.data.targets.map(buildFleetTarget)) };
}

export function loadFleetInventoryFile(
  filePath: string,
  options: SecureFileReadOptions = {}
): FleetInventory {
  const rawContent = readSecureFileUtf8Sync(filePath, options);
  return parseFleetInventoryContent(rawContent);
}

export function resolveTargetSecret(
  target: FleetTarget,
  env: NodeJS.ProcessEnv = process.env
): string {
  const secret = env[target.tokenSecretEnv];
  if (secret === undefined || secret.trim() === '') {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `Missing secret in environment variable '${target.tokenSecretEnv}' for target '${target.id}'.`,
      EXIT_CONFIG
    );
  }
  return secret;
}
